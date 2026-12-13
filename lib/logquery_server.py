#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""node 日志检索器（服务器端，仅标准库）。

由看板通过 SSH 调用，不对外监听：

    python3 /opt/llm-gateway/logquery.py <base64(JSON)>

请求字段：
    source     子模块 id（见 SOURCES）
    since      起始时间 'YYYY-MM-DD HH:MM:SS'（含），空 = 不限
    until      结束时间（含），空 = 不限
    q          关键字（不区分大小写），空 = 不限
    exclude    排除关键字（不区分大小写），如 filebeat
    level      最低级别 INFO / WARN / ERROR
    limit      最多返回行数，默认 300
    order      desc（默认，最新在前）/ asc
    files      最多读取几个轮转文件（覆盖子模块默认）
    max_bytes  最多扫描字节（覆盖子模块默认）

输出（stdout 一行 JSON）：
    {"ok":1,"rows":[{"ts","level","program","msg","extra"}],
     "hits":N,"scanned":B,"truncated":0|1,"elapsed_ms":N,
     "files":["...abs path"],"source":"..."}

设计要点：
  * 时间统一换算成本地时区 'YYYY-MM-DD HH:MM:SS'，用字符串比较过滤，避免逐行 strptime
  * 先按字节预算从「文件尾部」倒着取，保证默认查当天只读最近一段
  * desc 模式用 deque 只留最后 limit 条；asc 模式收满即止
  * 有 deadline，绝不把看板请求拖死
"""
import base64
import glob
import gzip
import json
import os
import re
import sys
import time
from collections import deque
from datetime import datetime, timedelta, timezone

TZ = timezone(timedelta(hours=8))
MB = 1024 * 1024
LV = {"INFO": 1, "WARN": 2, "ERROR": 3}

MON = {"Jan": "01", "Feb": "02", "Mar": "03", "Apr": "04", "May": "05",
       "Jun": "06", "Jul": "07", "Aug": "08", "Sep": "09", "Oct": "10",
       "Nov": "11", "Dec": "12"}
NOW = datetime.now()
YEAR = NOW.year
NOW_MON = NOW.month

ERR_WORDS = ("error", "failed", "failure", "fatal", "panic", "critical",
             "denied", "refused", "segfault", "oom", "killed", "exception",
             "traceback", "unavailable", "timeout")
WARN_WORDS = ("warn", "retry", "backoff", "deprecated", "slow", "high ",
              "degraded", "reset by peer")


# ------------------------------------------------------------------ 子模块定义
SOURCES = {
    "gateway": {
        "name": "网关访问",
        "desc": "模型 API 调用明细：来源 IP、路径、状态码、耗时、Key 指纹、UA",
        "paths": ["/var/log/nginx/llm-gateway.access.log"],
        "parser": "nginx_access", "files": 4, "max_bytes": 32 * MB,
        "max_seconds": 20,
    },
    "gateway_err": {
        "name": "网关错误",
        "desc": "nginx error_log：请求体缓冲、上游超时、鉴权失败等告警",
        "paths": ["/var/log/nginx/llm-gateway.error.log",
                  "/var/log/nginx/error.log"],
        "parser": "nginx_error", "files": 6, "max_bytes": 16 * MB,
        "max_seconds": 15,
    },
    "auth": {
        "name": "登录审计",
        "desc": "sshd 登录成功/失败、sudo、会话，含 fail2ban 命中",
        "paths": ["/var/log/auth.log", "/var/log/fail2ban.log"],
        "parser": "auth", "files": 4, "max_bytes": 64 * MB,
        "max_seconds": 20,
    },
    "syslog": {
        "name": "系统日志",
        "desc": "rsyslog 汇总：systemd、cron、各服务输出（默认隐藏 filebeat 噪音）",
        "paths": ["/var/log/syslog"],
        "parser": "syslog", "files": 3, "max_bytes": 320 * MB,
        "max_seconds": 25, "default_exclude": "filebeat",
    },
    "kernel": {
        "name": "内核日志",
        "desc": "kern.log：硬件、驱动、OOM、网络栈异常",
        "paths": ["/var/log/kern.log"],
        "parser": "syslog", "files": 3, "max_bytes": 32 * MB,
        "max_seconds": 15,
    },
    "audit": {
        "name": "auditd 审计",
        "desc": "命令执行、文件访问、鉴权事件（type=SYSCALL/EXECVE/AVC）",
        "paths": ["/var/log/audit/audit.log"],
        "parser": "audit", "files": 3, "max_bytes": 128 * MB,
        "max_seconds": 20,
    },
    "container": {
        "name": "容器日志",
        "desc": "vLLM 推理容器 stdout/stderr：启动加载、请求、异常",
        "paths": ["/var/lib/docker/containers/*/*-json.log"],
        "parser": "docker", "files": 2, "max_bytes": 96 * MB,
        "max_seconds": 20,
    },
    "metrics": {
        "name": "运行指标",
        "desc": "控制台每 60 秒采集的 GPU / 请求快照（metrics.jsonl）",
        "paths": ["/opt/llm-gateway/metrics.jsonl"],
        "parser": "metrics", "files": 1, "max_bytes": 64 * MB,
        "max_seconds": 15,
    },
}


# ------------------------------------------------------------------ 小工具
def level_of(text):
    low = text.lower()
    for w in ERR_WORDS:
        if w in low:
            return "ERROR"
    for w in WARN_WORDS:
        if w in low:
            return "WARN"
    return "INFO"


def year_of(mon):
    """syslog 没有年份：按当前年补，跨年回退一年。"""
    try:
        m = int(MON.get(mon, "0"))
    except ValueError:
        return YEAR
    return YEAR - 1 if (m - NOW_MON) > 6 else YEAR


def epoch_ts(sec):
    try:
        return datetime.fromtimestamp(float(sec), TZ).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


def expand_files(paths, max_files):
    out = []
    for p in paths:
        try:
            fs = [f for f in glob.glob(p + "*") if os.path.isfile(f)]
            fs.sort(key=lambda x: os.path.getmtime(x))
        except Exception:
            continue
        out.extend(fs[-max_files:] if max_files > 0 else fs)
    # 跨 paths 去重，保持旧 → 新
    seen, uniq = set(), []
    for f in out:
        if f in seen:
            continue
        seen.add(f)
        uniq.append(f)
    return uniq


def read_lines(files, max_bytes):
    """按字节预算从尾部倒取文件，返回 (生成器, 实际文件列表)。"""
    picks, left = [], max_bytes
    for f in reversed(files):
        try:
            sz = os.path.getsize(f)
        except OSError:
            continue
        if sz <= 0:
            continue
        if sz >= left:
            picks.append((f, sz - left))
            left = 0
            break
        picks.append((f, 0))
        left -= sz
    picks.reverse()

    def gen():
        for path, skip in picks:
            try:
                if path.endswith(".gz"):
                    with gzip.open(path, "rb") as fh:
                        for raw in fh:
                            yield raw
                else:
                    with open(path, "rb") as fh:
                        if skip:
                            fh.seek(skip)
                            fh.readline()
                        for raw in fh:
                            yield raw
            except Exception:
                continue

    return gen(), [f for f, _ in picks]


# ------------------------------------------------------------------ 各格式解析
LINE_NGX = re.compile(
    r'^(?P<ip>\S+) - \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+)'
    r'(?: (?P<proto>[^"]*))?" (?P<status>\d{3}) '
    r'(?:reqlen=(?P<req>\d+) sent=(?P<sent>\d+) )?'
    r'(?:rt=(?P<rt>[\d.]+) urt=(?P<urt>[\d.]+|-) )?'
    r'ua="(?P<ua>[^"]*)"(?: key=(?P<key>\S+))?')
LINE_NGX_OLD = re.compile(
    r'^(?P<ip>\S+) - - \[(?P<time>[^\]]+)\] "(?P<method>\S+) (?P<uri>\S+)'
    r'(?: (?P<proto>[^"]*))?" (?P<status>\d{3}) (?P<sent>\d+)')
AUD = re.compile(r"audit\((\d+)(?:\.\d+)?:(\d+)\)")
AUD_FIELDS = re.compile(r'\b(comm|exe|key|res|auid|addr|acct|terminal)="?([^"\s]*)"?')
F2B = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)[,\d]*\s+(\S+)\s+\[(\d+)\]:\s+"
                 r"([A-Z]+)\s+(.*)$")


def p_nginx_access(line, y):
    m = LINE_NGX.match(line) or LINE_NGX_OLD.match(line)
    if not m:
        return None
    g = m.groupdict()
    ts = ""
    try:
        d, t = g["time"].split(":", 1)
        day, mon, yr = d.split("/")
        ts = "%s-%s-%s %s" % (yr, MON.get(mon, "01"), day.zfill(2), t[:8])
    except Exception:
        pass
    st = int(g["status"])
    lv = "ERROR" if st >= 500 else ("WARN" if st >= 400 else "INFO")
    key = (g.get("key") or "").strip()
    if key in ("-", "null"):
        key = ""
    extra = {
        "ip": g["ip"], "method": g["method"], "uri": g["uri"],
        "status": st, "rt": g.get("rt") or "", "key": key,
        "ua": (g.get("ua") or "")[:80],
        "sent": g.get("sent") or "", "reqlen": g.get("req") or "",
    }
    msg = "%s %s → %s  %ss  %s" % (g["ip"], g["method"], st,
                                   g.get("rt") or "-", g["uri"])
    return ts, lv, "nginx", msg, extra


def p_nginx_error(line, y):
    if len(line) < 21 or line[4] != "/":
        return None
    ts = line[:19].replace("/", "-", 2)
    m = re.search(r"\[(emerg|alert|crit|error|warn|notice|info|debug)\]", line)
    lv = "INFO"
    if m:
        lv = {"emerg": "ERROR", "alert": "ERROR", "crit": "ERROR",
              "error": "ERROR", "warn": "WARN"}.get(m.group(1), "INFO")
    return ts, lv, "nginx", line[20:].strip()[:600], {}


def p_syslog(line, y):
    if len(line) < 16:
        return None
    mon = MON.get(line[:3])
    if not mon:
        return None
    day = line[4:6].strip()
    tm = line[7:15]
    if len(tm) != 8 or tm[2] != ":" or not day.isdigit():
        return None
    ts = "%d-%s-%s %s" % (year_of(line[:3]), mon, day.zfill(2), tm)
    # 'MMM DD HH:MM:SS host program[pid]: msg'
    rest = line[16:]
    host, _, body = rest.partition(" ")
    i = body.find(":")
    if i > 0:
        head, msg = body[:i], body[i + 1:].strip()
    else:
        head, msg = body, ""
    prog = re.sub(r"\[\d+\]$", "", head.strip())
    return ts, level_of(msg), prog, msg[:800], {"host": host}


def p_auth(line, y):
    m = F2B.match(line)
    if m:
        ts, prog, _pid, lv, msg = m.groups()
        lv = {"INFO": "INFO", "WARNING": "WARN", "ERROR": "ERROR"}.get(lv, "INFO")
        if " Found " in msg or " Ban " in msg:
            lv = "WARN"
        return ts, lv, "fail2ban", msg.strip()[:600], {"tag": "fail2ban"}
    return p_syslog(line, y)


def p_audit(line, y):
    m = AUD.search(line)
    ts = epoch_ts(m.group(1)) if m else ""
    typ = ""
    if line.startswith("type="):
        typ = line[5:line.find(" ")] if " " in line else line[5:]
    lv = "INFO"
    if "denied" in line or "res=failed" in line or typ == "AVC":
        lv = "ERROR"
    prog = "audit:" + (typ or "?")
    # 一次扫描取全部字段（5 次 search 会把 10 万行拖到 2.6 秒）
    e = {}
    for mm in AUD_FIELDS.finditer(line):
        e.setdefault(mm.group(1), mm.group(2))
    return ts, lv, prog, line[:800], e


def p_docker(line, y):
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        obj = json.loads(line)
    except Exception:
        return None
    t = obj.get("time") or ""
    ts = ""
    try:
        ts = (datetime.strptime(t[:19], "%Y-%m-%dT%H:%M:%S")
              + timedelta(hours=8)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        pass
    txt = obj.get("log") or ""
    for piece in txt.splitlines():
        if piece.strip():
            txt = piece
            break
    txt = txt.strip()
    return ts, level_of(txt), "vllm", txt[:800], {"stream": obj.get("stream", "")}


def p_metrics(line, y):
    line = line.strip()
    if not line.startswith("{"):
        return None
    try:
        o = json.loads(line)
    except Exception:
        return None
    ts = epoch_ts(o.get("ts", 0))
    msg = ("GPU %s%% 显存 %sMB 温度 %s℃ 功耗 %sW 运行 %s 排队 %s "
           "KV %s%% 生成 %s tok/s QPS %s") % (
        o.get("gpu_util"), o.get("gpu_mem"), o.get("gpu_temp"),
        o.get("gpu_power"), o.get("running"), o.get("waiting"),
        o.get("kv"), o.get("gen_tps"), o.get("qps"))
    return ts, "INFO", "console", msg, {k: o.get(k) for k in
                                       ("gpu_util", "kv", "qps", "running", "waiting")}


PARSERS = {
    "nginx_access": p_nginx_access, "nginx_error": p_nginx_error,
    "syslog": p_syslog, "auth": p_auth, "audit": p_audit,
    "docker": p_docker, "metrics": p_metrics,
}


# ------------------------------------------------------------------ 主流程
def search(req):
    t0 = time.time()
    sid = req.get("source") or "syslog"
    cfg = SOURCES.get(sid)
    if not cfg:
        return {"ok": 0, "error": "未知子模块：%s" % sid}

    since = (req.get("since") or "").strip()
    until = (req.get("until") or "").strip()
    q = (req.get("q") or "").strip()
    exclude = (req.get("exclude") or "").strip()
    key_any = [k for k in (req.get("key_any") or []) if k][:50]
    want_lv = LV.get((req.get("level") or "").upper(), 0)
    try:
        limit = max(1, min(int(req.get("limit") or 300), 2000))
    except ValueError:
        limit = 300
    order = "asc" if (req.get("order") or "").lower() == "asc" else "desc"
    try:
        nfiles = int(req.get("files") or cfg["files"])
    except ValueError:
        nfiles = cfg["files"]
    try:
        max_bytes = int(req.get("max_bytes") or cfg["max_bytes"])
    except ValueError:
        max_bytes = cfg["max_bytes"]
    try:
        max_bytes = int(max_bytes * float(req.get("byte_scale") or 1))
    except ValueError:
        pass
    max_bytes = max(MB, min(max_bytes, 4096 * MB))

    files = expand_files(cfg["paths"], nfiles)
    if not files:
        return {"ok": 1, "rows": [], "hits": 0, "scanned": 0, "truncated": 0,
                "elapsed_ms": int((time.time() - t0) * 1000), "files": [],
                "source": sid, "note": "未找到日志文件"}

    gen, used = read_lines(files, max_bytes)
    parser = PARSERS.get(cfg["parser"] or "syslog", p_syslog)
    ql = q.lower()
    exl = exclude.lower()

    hits = 0
    scanned = 0
    truncated = 0
    oldest = ""
    rows = deque(maxlen=limit) if order == "desc" else []
    deadline = t0 + float(cfg.get("max_seconds", 20))

    for raw in gen:
        scanned += len(raw)
        if scanned & 0xFFFFF == 0 and time.time() > deadline:
            truncated = 1
            break
        line = raw.decode("utf-8", "replace").rstrip("\r\n")
        if not line:
            continue
        if exl and exl in line.lower():
            continue
        try:
            got = parser(line, YEAR)
        except Exception:
            continue
        if not got:
            continue
        ts, lv, prog, msg, extra = got
        if ts and not oldest:
            oldest = ts
        if since and ts and ts < since:
            continue
        if until and ts and ts > until:
            continue
        if ql or key_any:
            low = line.lower()
            if not ((ql and ql in low) or (key_any and any(k in line for k in key_any))):
                continue
        if want_lv and LV.get(lv, 1) < want_lv:
            continue
        hits += 1
        if order == "asc":
            if len(rows) < limit:
                rows.append({"ts": ts, "level": lv, "program": prog,
                             "msg": msg, "extra": extra})
            elif not truncated:
                truncated = 1
                break
        else:
            rows.append({"ts": ts, "level": lv, "program": prog,
                         "msg": msg, "extra": extra})

    out_rows = list(rows) if order == "asc" else list(rows)[::-1]
    return {
        "ok": 1, "source": sid, "rows": out_rows, "hits": hits,
        "scanned": scanned, "truncated": truncated, "oldest": oldest,
        "elapsed_ms": int((time.time() - t0) * 1000),
        "files": used, "order": order,
    }


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"ok": 0, "error": "缺少参数"}))
        return
    try:
        req = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
    except Exception as e:
        print(json.dumps({"ok": 0, "error": "参数解析失败：%s" % e}))
        return
    try:
        res = search(req)
    except Exception as e:
        res = {"ok": 0, "error": "%s: %s" % (type(e).__name__, e)}
    sys.stdout.write(json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    main()
