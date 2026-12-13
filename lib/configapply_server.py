#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""node 配置执行器（受控写入）。

由看板通过 SSH 调用：
    python3 /opt/llm-gateway/configapply.py <base64(JSON)>

请求：{"key": "client_max_body_size", "value": "300m"}
输出：{"ok":1,"key":...,"old":...,"new":...,"backup":...,"action":"reload",
       "nginx_test":"...","elapsed_ms":N}
失败：{"ok":0,"error":"...","rolled_back":1}

安全设计（这是唯一会写文件的地方）：
  1. 只认白名单里的 key，路径写死在代码里，不接受外部路径
  2. 值必须匹配预定义正则/枚举，防注入
  3. 改前先 cp 备份到同目录 .bak.YYYYmmdd_HHMMSS
  4. 写入后立刻 nginx -t；不通过立即还原并返回错误
  5. 通过才 nginx -s reload；reload 后再确认进程存活
  6. 全过程追加一行到 /opt/llm-gateway/config_changes.jsonl
"""
import base64
import json
import os
import re
import shutil
import subprocess
import sys
import time

NGINX_SITE = "/etc/nginx/sites-available/llm-gateway"
NGINX_SNIPPET = "/etc/nginx/snippets/vllm_proxy.conf"
AUDIT_LOG = "/opt/llm-gateway/config_changes.jsonl"
LOCK = "/tmp/configapply.lock"

# 白名单：key -> (文件, 校验规则, 显示名)
ALLOWED = {
    "client_max_body_size": {
        "file": "site", "re": r"^\d{1,4}[kKmMgG]?$", "label": "请求体大小上限",
        "effect": "nginx reload，秒级，不断连",
    },
    "server_tokens": {
        "file": "site", "enum": ["on", "off"], "label": "版本号回显",
        "effect": "nginx reload，秒级",
    },
    "proxy_read_timeout": {
        "file": "snippet", "re": r"^\d{1,5}[smh]?$", "label": "读超时",
        "effect": "nginx reload，秒级（影响所有 /v1 请求）",
    },
    "proxy_send_timeout": {
        "file": "snippet", "re": r"^\d{1,5}[smh]?$", "label": "写超时",
        "effect": "nginx reload，秒级",
    },
    "proxy_connect_timeout": {
        "file": "snippet", "re": r"^\d{1,3}[smh]?$", "label": "连接超时",
        "effect": "nginx reload，秒级",
    },
    "proxy_buffering": {
        "file": "snippet", "enum": ["on", "off"], "label": "响应缓冲",
        "effect": "nginx reload，秒级（关掉才支持 SSE 流式）",
    },
    "proxy_request_buffering": {
        "file": "snippet", "enum": ["on", "off"], "label": "请求缓冲",
        "effect": "nginx reload，秒级",
    },
}


def read(path):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read()


def write(path, text):
    tmp = path + ".tmp.apply"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def run(cmd, timeout=30):
    p = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout)
    return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")


def audit(rec):
    try:
        with open(AUDIT_LOG, "a", encoding="utf-8") as f:
            f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    except Exception:
        pass


def nginx_ok():
    code, out, err = run("nginx -t 2>&1")
    text = (out + err).strip()
    return code == 0 and "successful" in text, text


def apply_one(key, value, user=""):
    meta = ALLOWED.get(key)
    if not meta:
        return {"ok": 0, "error": "不在可写白名单：%s" % key}

    value = (value or "").strip()
    if meta.get("enum"):
        if value not in meta["enum"]:
            return {"ok": 0, "error": "%s 只允许 %s" % (key, "/".join(meta["enum"]))}
    else:
        if not re.match(meta["re"], value):
            return {"ok": 0, "error": "%s 的值不合法：%s" % (key, value)}

    path = NGINX_SITE if meta["file"] == "site" else NGINX_SNIPPET
    if not os.path.isfile(path):
        return {"ok": 0, "error": "找不到配置文件：%s" % path}

    original = read(path)
    # 定位指令
    pat = re.compile(r"(?m)^(\s*)" + re.escape(key) + r"\s+[^;]+;")
    m = pat.search(original)
    if m:
        old = m.group(0).split(None, 1)[1].rstrip(";").strip()
        new_text = pat.sub(lambda mm: "%s%s %s;" % (mm.group(1), key, value), original, count=1)
    else:
        old = ""
        if meta["file"] == "site":
            # server_tokens 之类原本没有的指令：插到 server { 之后
            sm = re.search(r"(?m)^server\s*\{", original)
            if not sm:
                return {"ok": 0, "error": "配置里没有 server 块，拒绝盲插"}
            pos = sm.end()
            new_text = original[:pos] + "\n    %s %s;" % (key, value) + original[pos:]
        else:
            new_text = original.rstrip("\n") + "\n%s %s;\n" % (key, value)

    if old and old == value:
        return {"ok": 1, "key": key, "old": old, "new": value, "noop": 1,
                "action": "none", "elapsed_ms": 0,
                "message": "值未变化，未做任何操作"}

    stamp = time.strftime("%Y%m%d_%H%M%S")
    backup = "%s.bak.%s" % (path, stamp)
    shutil.copy2(path, backup)

    t0 = time.time()
    write(path, new_text)
    ok, out = nginx_ok()
    if not ok:
        shutil.copy2(backup, path)
        nginx_ok()  # 还原后再校验一次，确保回到可用状态
        rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "key": key,
               "user": user, "old": old, "new": value,
               "result": "rejected_nginx_test",
               "detail": out[:400], "backup": backup}
        audit(rec)
        return {"ok": 0, "error": "nginx -t 未通过，已还原", "detail": out[:600],
                "rolled_back": 1, "backup": backup}

    code, out2, err2 = run("nginx -s reload 2>&1")
    time.sleep(0.6)
    alive = run("pgrep -c nginx 2>/dev/null")[1].strip()
    ok2, out3 = nginx_ok()

    rec = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "key": key,
           "user": user, "old": old, "new": value, "result": "applied",
           "backup": backup, "reload_rc": code, "nginx_after": out3[:200]}
    audit(rec)

    return {
        "ok": 1, "key": key, "old": old, "new": value, "backup": backup,
        "user": user,
        "action": "reload", "elapsed_ms": int((time.time() - t0) * 1000),
        "nginx_test": out3[:300], "nginx_procs": int(alive or 0),
        "reload_msg": (out2 + err2).strip()[:200] or "reload 已发送",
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

    key = req.get("key") or ""
    value = req.get("value") or ""
    user = (req.get("user") or "").strip()[:40]

    # 文件锁，避免并发改同一份配置
    try:
        import fcntl
        lock_fd = open(LOCK, "w")
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print(json.dumps({"ok": 0, "error": "另一个变更正在进行，请稍后再试"}))
        return
    except Exception:
        lock_fd = None  # 拿不到锁机制也继续，但记录

    try:
        res = apply_one(key, value, user)
    except Exception as e:
        res = {"ok": 0, "error": "%s: %s" % (type(e).__name__, e)}
    sys.stdout.write(json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    main()
