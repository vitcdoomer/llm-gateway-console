#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""node 文件存储与备份检查。

两个模式：
    --mode storage   检查各处配置是否可能记录用户输入/上下文
    --mode backup    列出需备份的文件清单（含是否存在、大小、修改时间）

输出（stdout 单行 JSON）：
    storage: {"ok":true,"mode":"storage","items":[{"id","name","path","records","risk","evidence"}]}
    backup:  {"ok":true,"mode":"backup","items":[{"id","name","path","exists","size","mtime","group","priority"}]}
"""
import glob
import json
import os
import subprocess
import sys
import time


def sh(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, text=True,
                           timeout=timeout, errors="replace")
        return (p.stdout or "") + (p.stderr or "")
    except Exception as exc:
        return "ERR:%s" % str(exc)[:80]


def read(path, limit=200000):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except Exception:
        return ""


def fsize(path):
    try:
        return os.path.getsize(path)
    except Exception:
        return 0


def fmtime(path):
    try:
        return time.strftime("%Y-%m-%d %H:%M", time.localtime(os.path.getmtime(path)))
    except Exception:
        return ""


# ------------------------------------------------------------------ 存储检查
def check_storage():
    items = []

    # 1. nginx 访问日志格式：是否含 $request_body
    ngx = "/etc/nginx/sites-available/llm-gateway"
    txt = read(ngx)
    has_body = "$request_body" in txt
    has_req = "log_format gateway" in txt
    ev = ""
    for line in txt.splitlines():
        if "log_format gateway" in line:
            ev = line.strip()[:160]
            break
    items.append({
        "id": "nginx_logfmt",
        "name": "nginx 访问日志格式",
        "path": ngx,
        "records": "yes" if has_body else "no",
        "risk": "bad" if has_body else ("ok" if has_req else "warn"),
        "evidence": ev or "未找到 log_format gateway 定义",
        "expect": "只记元数据，不含 $request_body",
    })

    # 2. nginx error 日志级别
    err_lv = ""
    for line in txt.splitlines():
        if "error_log" in line and not line.strip().startswith("#"):
            err_lv = line.strip()[:120]
            break
    items.append({
        "id": "nginx_errlog",
        "name": "nginx 错误日志级别",
        "path": ngx,
        "records": "yes" if "debug" in err_lv.lower() else "no",
        "risk": "warn" if "debug" in err_lv.lower() else "ok",
        "evidence": err_lv or "默认（未显式配置）",
        "expect": "不应为 debug（会记录更多上下文）",
    })

    # 3. vLLM 请求日志开关
    cmd = sh("docker inspect llm-gateway --format '{{json .Config.Cmd}}' 2>/dev/null").strip()
    disabled = "--disable-log-requests" in cmd
    enabled = "--enable-log-requests" in cmd
    items.append({
        "id": "vllm_logreq",
        "name": "vLLM 请求日志开关",
        "path": "docker inspect llm-gateway → Config.Cmd",
        "records": "yes" if enabled else "no",
        "risk": "bad" if enabled else ("ok" if disabled else "warn"),
        "evidence": ("含 --disable-log-requests" if disabled
                     else ("含 --enable-log-requests" if enabled else "未见相关开关（默认不打印正文）")),
        "expect": "应为 --disable-log-requests",
    })

    # 4. vLLM 环境变量里是否有日志级别放开
    env = sh("docker inspect llm-gateway --format '{{json .Config.Env}}' 2>/dev/null")
    env_hit = [x for x in ("VLLM_LOGGING_LEVEL", "LOG_LEVEL", "DEBUG") if x in env]
    dbg = "DEBUG" in env.upper()
    items.append({
        "id": "vllm_env",
        "name": "vLLM 日志环境变量",
        "path": "docker inspect → Config.Env",
        "records": "yes" if dbg else "no",
        "risk": "warn" if dbg else "ok",
        "evidence": ("命中: " + ",".join(env_hit)) if env_hit else "无调试级别环境变量",
        "expect": "不应存在 DEBUG 级别",
    })

    # 5. docker 日志驱动与体积
    drv = sh("docker inspect llm-gateway --format '{{.HostConfig.LogConfig.Type}}|{{json .HostConfig.LogConfig.Config}}' 2>/dev/null").strip()
    logpath = sh("docker inspect llm-gateway --format '{{.LogPath}}' 2>/dev/null").strip()
    lsize = fsize(logpath) if logpath else 0
    items.append({
        "id": "docker_log",
        "name": "容器日志驱动与体积",
        "path": logpath or "(未获取)",
        "records": "no",
        "risk": "ok" if lsize < 500 * 1024 * 1024 else "warn",
        "evidence": "%s，当前 %.1f MB" % (drv or "unknown", lsize / 1048576.0),
        "expect": "json-file 且有轮转；内容不应含请求正文",
    })

    # 6. filebeat 采集范围
    fb = read("/etc/filebeat/filebeat.yml")
    paths = []
    in_paths = False
    for line in fb.splitlines():
        s = line.strip()
        if s.startswith("paths:"):
            in_paths = True
            continue
        if in_paths:
            if s.startswith("- "):
                paths.append(s[2:].strip())
            elif s and not s.startswith("#"):
                in_paths = False
    hit_acc = [p for p in paths if "access" in p or "nginx" in p]
    items.append({
        "id": "filebeat",
        "name": "filebeat 采集范围",
        "path": "/etc/filebeat/filebeat.yml",
        "records": "yes" if hit_acc else "no",
        "risk": "warn" if hit_acc else "ok",
        "evidence": "采集: " + (", ".join(paths) if paths else "未配置"),
        "expect": "不应采集 nginx access_log",
    })

    # 7. rsyslog 远程转发
    remote = []
    for f in glob.glob("/etc/rsyslog.d/*.conf") + ["/etc/rsyslog.conf"]:
        try:
            for line in open(f, encoding="utf-8", errors="replace"):
                s = line.strip()
                if s.startswith("#") or not s:
                    continue
                if "@@" in s or ("@1" in s and ".log" not in s):
                    remote.append("%s: %s" % (os.path.basename(f), s[:100]))
        except Exception:
            pass
    items.append({
        "id": "rsyslog",
        "name": "系统日志远程转发",
        "path": "/etc/rsyslog.d/*.conf",
        "records": "yes" if remote else "no",
        "risk": "warn" if remote else "ok",
        "evidence": "; ".join(remote[:2]) if remote else "未配置远程转发",
        "expect": "不应向外部转发",
    })

    # 8. swap 与 core dump
    sw = sh("swapon --show --noheadings 2>/dev/null").strip()
    sw_used = sh("free -m | awk '/Swap:/{print $3}' 2>/dev/null").strip()
    core = read("/proc/sys/kernel/core_pattern").strip()
    crash_empty = not (os.path.isdir("/var/crash") and os.listdir("/var/crash"))
    items.append({
        "id": "mem_dump",
        "name": "内存换出与崩溃转储",
        "path": "/proc/sys/kernel/core_pattern",
        "records": "yes" if (sw_used not in ("0", "", "0.0")) else "no",
        "risk": "warn" if sw_used not in ("0", "") else "ok",
        "evidence": "swap 已用 %s MB；crash 目录%s；core_pattern=%s" % (
            sw_used or "0", "为空" if crash_empty else "有文件", core[:40]),
        "expect": "swap 无使用、crash 目录为空",
    })

    # 9. model-console 输出方式
    unit = sh("systemctl cat model-console.service 2>/dev/null")
    std_out = ""
    for line in unit.splitlines():
        if line.strip().startswith("StandardOutput"):
            std_out = line.strip()
    items.append({
        "id": "console_out",
        "name": "鉴权服务输出去向",
        "path": "/etc/systemd/system/model-console.service",
        "records": "no",
        "risk": "ok" if ("journal" in std_out or "null" in std_out) else "warn",
        "evidence": std_out or "未显式配置（默认 journal）",
        "expect": "journal 或 null，且不记录请求体",
    })

    bad = sum(1 for x in items if x["risk"] == "bad")
    warn = sum(1 for x in items if x["risk"] == "warn")
    return {"ok": True, "mode": "storage", "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "items": items, "summary": {"total": len(items), "bad": bad, "warn": warn,
                                        "ok": len(items) - bad - warn}}


# ------------------------------------------------------------------ 备份清单
BACKUP_TARGETS = [
    # (id, 名称, 路径, 分组, 优先级)
    ("apikeys", "API Key 清单", "/srv/llm-gateway/api_keys.json", "鉴权", "P0"),
    ("ngx_site", "网关站点配置", "/etc/nginx/sites-available/llm-gateway", "网关", "P0"),
    ("ngx_conf", "nginx 主配置", "/etc/nginx/nginx.conf", "网关", "P1"),
    ("ssh_main", "sshd 主配置", "/etc/ssh/sshd_config", "SSH", "P0"),
    ("ssh_dropin", "sshd 附加端口配置", "/etc/ssh/sshd_config.d/99-extra-port.conf", "SSH", "P0"),
    ("console_py", "鉴权服务代码", "/opt/llm-gateway/model-console.py", "应用", "P0"),
    ("console_unit", "鉴权服务 unit", "/etc/systemd/system/model-console.service", "应用", "P1"),
    ("logquery", "日志检索脚本", "/opt/llm-gateway/logquery.py", "应用", "P1"),
    ("sectrace", "登录审计采集脚本", "/opt/llm-gateway/sectrace.py", "应用", "P1"),
    ("loginips", "登录 IP 聚合脚本", "/opt/llm-gateway/loginips.py", "应用", "P1"),
    ("configdump", "配置盘点脚本", "/opt/llm-gateway/configdump.py", "应用", "P1"),
    ("filebeat", "filebeat 配置", "/etc/filebeat/filebeat.yml", "日志", "P2"),
    ("docker_daemon", "Docker 守护配置", "/etc/docker/daemon.json", "容器", "P2"),
]


def check_backup():
    items = []
    for tid, name, path, group, prio in BACKUP_TARGETS:
        ex = os.path.exists(path)
        items.append({
            "id": tid, "name": name, "path": path, "group": group, "priority": prio,
            "exists": ex, "size": fsize(path) if ex else 0,
            "mtime": fmtime(path) if ex else "",
        })

    # 容器启动参数导出（等价于 compose 文件的替代品）
    cmd_json = sh("docker inspect llm-gateway 2>/dev/null")
    items.append({
        "id": "docker_inspect", "name": "容器完整定义（inspect 导出）",
        "path": "docker inspect llm-gateway → JSON", "group": "容器", "priority": "P0",
        "exists": bool(cmd_json.strip()), "size": len(cmd_json), "mtime": "",
    })

    # 镜像信息（用于重建参考，不做 tar 备份）
    img = sh("docker inspect llm-gateway --format '{{.Config.Image}}' 2>/dev/null").strip()
    items.append({
        "id": "docker_image", "name": "容器镜像版本",
        "path": "docker image: %s" % (img or "unknown"), "group": "容器", "priority": "P1",
        "exists": bool(img), "size": 0, "mtime": "",
    })

    return {"ok": True, "mode": "backup", "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "items": items,
            "summary": {"total": len(items), "exists": sum(1 for x in items if x["exists"])}}


def main():
    mode = "storage"
    for i, a in enumerate(sys.argv[1:]):
        if a == "--mode" and i + 2 <= len(sys.argv) - 1:
            mode = sys.argv[i + 2]
    if mode == "backup":
        print(json.dumps(check_backup(), ensure_ascii=False))
    else:
        print(json.dumps(check_storage(), ensure_ascii=False))


if __name__ == "__main__":
    main()
