#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""node 配置盘点器（纯只读）。

由看板通过 SSH 调用：python3 /opt/llm-gateway/configdump.py

只做读取与结构化，**不写任何文件、不执行 docker compose、不 reload nginx**。
返回单行 JSON。

结构：
{
  "ok": 1,
  "files":  {path: {size, mtime, mode, exists}},
  "env":    {KEY: VALUE},              # /srv/llm-gateway/.env
  "compose":{IMAGE: ..., ...},         # 从 compose 里提取 ${VAR:-default} 的默认值
  "nginx":  {listen: [...], ...},      # 关键指令
  "snippet":{proxy_read_timeout: ...},
  "unit":   {"Type": ..., "TimeoutStartSec": ...},
  "sys":    {"shmmax": ..., "somaxconn": ...},
  "runtime":{"container": {...}, "cmd": [...], "listen": [...], "docker_version": ...}
}
"""
import json
import os
import re
import subprocess
import sys
import time

DEPLOY = "/srv/llm-gateway"
ENV_PATH = os.path.join(DEPLOY, ".env")
COMPOSE_PATH = os.path.join(DEPLOY, "docker-compose.yml")
PRESET_DIR = os.path.join(DEPLOY, "presets")
NGINX_SITE = "/etc/nginx/sites-available/llm-gateway"
NGINX_SNIPPET = "/etc/nginx/snippets/vllm_proxy.conf"
UNIT_PATH = "/etc/systemd/system/llm-gateway.service"
CONTAINER = "llm-gateway"
CHANGE_LOG = "/opt/llm-gateway/config_changes.jsonl"

# 关键端口：这些要显眼，其余（容器随机端口等）折叠
KEY_PORTS = {
    22: "SSH", 8001: "vLLM", 28164: "网关", 35971: "控制台",
    10050: "Zabbix", 49100: "node_exporter", 49400: "dcgm-exporter",
    49401: "cgroup-exporter", 49402: "nginx-exporter",
    49403: "disk-health", 49404: "vllm-metrics",
}


def read_text(path, limit=400000):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.read(limit)
    except Exception:
        return ""


def run(cmd, timeout=20):
    try:
        p = subprocess.run(cmd, shell=True, capture_output=True, timeout=timeout)
        return p.stdout.decode("utf-8", "replace")
    except Exception:
        return ""


def file_meta(path):
    try:
        st = os.stat(path)
        return {"exists": True, "size": st.st_size,
                "mtime": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(st.st_mtime)),
                "mode": oct(st.st_mode & 0o777)[2:].rjust(4, "0")}
    except Exception:
        return {"exists": False, "size": 0, "mtime": "", "mode": ""}


def parse_env(text):
    d = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        d[k.strip()] = v.strip()
    return d


def parse_compose_defaults(text):
    """从 compose 里取 ${VAR:-默认值}，用于说明「不填时用多少」。"""
    d = {}
    for m in re.finditer(r"\$\{([A-Z0-9_]+):-([^}]*)\}", text):
        d[m.group(1)] = m.group(2)
    for m in re.finditer(r"\$\{([A-Z0-9_]+)\}", text):
        d.setdefault(m.group(1), "")
    return d


def one(text, key, flags=0):
    m = re.search(r"(?m)^\s*" + key + r"\s+([^;]+);", text, flags)
    return m.group(1).strip() if m else ""


def parse_nginx(text):
    d = {}
    d["listen"] = [x.strip() for x in re.findall(r"(?m)^\s*listen\s+([^;]+);", text)]
    d["client_max_body_size"] = one(text, "client_max_body_size")
    d["auth_request"] = len(re.findall(r"auth_request\s+/\S+;", text))
    d["health_no_auth"] = bool(re.search(r"location = /health", text)) and \
        not re.search(r"location = /health\s*\{[^}]*auth_request", text, re.S)
    # CORS：map 的 default 值
    m = re.search(r"map\s+\$http_origin\s+\$cors_origin\s*\{(.*?)\}", text, re.S)
    cors = ""
    if m:
        mm = re.search(r'default\s+"?([^";]+)"?;', m.group(1))
        cors = mm.group(1).strip() if mm else ""
    d["cors_default"] = cors
    d["cors_echo_origin"] = "$http_origin" in text
    d["allow_query_key"] = "$arg_api_key" in text
    d["log_key_fp"] = "key=$key_fp" in text
    d["log_request_body"] = "$request_body" in text
    d["stub_status_local"] = bool(re.search(r"location = /stub_status\s*\{(.*?)\}", text, re.S)) and \
        "allow 127.0.0.1" in re.search(r"location = /stub_status\s*\{(.*?)\}", text, re.S).group(1)
    d["tls"] = bool(re.search(r"listen\s+[^;]*ssl", text))
    d["hard_max_model_len"] = [int(x) for x in re.findall(r'"max_model_len"\s*:\s*(\d+)', text)]
    d["locations"] = re.findall(r"(?m)^\s*location\s+([^\{]+)\{", text)
    d["upstream"] = re.findall(r"server\s+([\d.]+:\d+);", text)
    d["proxy_pass"] = re.findall(r"proxy_pass\s+http://([^;]+);", text)
    d["server_tokens"] = one(text, "server_tokens")
    d["ssl_protocols"] = ""
    return d


def parse_snippet(text):
    keys = ("proxy_read_timeout", "proxy_send_timeout", "proxy_connect_timeout",
            "proxy_buffering", "proxy_cache", "proxy_request_buffering",
            "proxy_http_version")
    d = {}
    for k in keys:
        d[k] = one(text, k)
    d["drop_authorization"] = "是" if (
        'proxy_set_header Authorization     "";' in text
        or re.search(r'proxy_set_header\s+Authorization\s+""\s*;', text)) else "否"
    return d


def parse_unit(text):
    d = {}
    sec = ""
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("[") and line.endswith("]"):
            sec = line[1:-1]
            continue
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        d[k.strip()] = v.strip()
        if k.strip() in ("Description",):
            d["_section_" + k.strip()] = sec
    return d


def sysctl_val(name):
    out = run("sysctl -n %s 2>/dev/null" % name, timeout=8).strip()
    return out


def main():
    env_text = read_text(ENV_PATH)
    compose_text = read_text(COMPOSE_PATH)
    site_text = read_text(NGINX_SITE)
    snip_text = read_text(NGINX_SNIPPET)
    unit_text = read_text(UNIT_PATH)

    files = {}
    for p in (ENV_PATH, COMPOSE_PATH, NGINX_SITE, NGINX_SNIPPET, UNIT_PATH):
        files[p] = file_meta(p)

    presets = []
    if os.path.isdir(PRESET_DIR):
        try:
            presets = sorted(x[:-4] for x in os.listdir(PRESET_DIR) if x.endswith(".env"))
        except Exception:
            pass

    # 运行态：容器真实收到的命令行（判断「改了有没有重建」）
    runtime = {"container": {}, "cmd": [], "listen": [], "presets": presets}
    seen_ports = set()
    raw = run("docker inspect %s 2>/dev/null" % CONTAINER, timeout=20).strip()
    if raw.startswith("["):
        try:
            ins = json.loads(raw)[0]
            st = ins.get("State") or {}
            cfg = ins.get("Config") or {}
            runtime["container"] = {
                "running": bool(st.get("Running")),
                "status": st.get("Status", ""),
                "started_at": (st.get("StartedAt") or "")[:19].replace("T", " "),
                "restart_count": ins.get("RestartCount", 0),
                "image": cfg.get("Image", ""),
                "host_network": bool((ins.get("HostConfig") or {}).get("NetworkMode") == "host"),
                "memory": ((ins.get("HostConfig") or {}).get("Memory") or 0),
            }
            runtime["cmd"] = cfg.get("Cmd") or []
        except Exception as e:
            runtime["container"] = {"error": "%s: %s" % (type(e).__name__, e)}

    for line in run("ss -lntp 2>/dev/null", timeout=10).splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 4:
            local = parts[3]
            port = local.rsplit(":", 1)[-1]
            if port.isdigit():
                addr = local.rsplit(":", 1)[0]
                seen_ports.add((int(port), addr))
    # 同一端口可能绑在多个地址上（0.0.0.0 + 各容器 IP），只保留最“公开”的一个
    def _rank(a):
        if a in ("0.0.0.0", "*"):
            return 0
        if a in ("127.0.0.1", "::1"):
            return 2
        return 1
    by_port = {}
    for port, addr in sorted(seen_ports):
        cur = by_port.get(port)
        if not cur:
            by_port[port] = {"port": port, "addr": addr, "n": 1}
        else:
            cur["n"] += 1
            if _rank(addr) < _rank(cur["addr"]):
                cur["addr"] = addr
    for port in sorted(by_port):
        item = by_port[port]
        item["key"] = KEY_PORTS.get(port, "")
        runtime["listen"].append(item)
    # 关键端口排前面，其余按端口号
    runtime["listen"].sort(key=lambda x: (0 if x["key"] else 1, x["port"]))
    runtime["docker"] = run("docker --version 2>/dev/null", timeout=8).strip()
    runtime["nginx_version"] = run("nginx -v 2>&1", timeout=8).strip()
    runtime["nginx_test"] = run("nginx -t 2>&1", timeout=15).strip()

    sysinfo = {
        "kernel.shmmax": sysctl_val("kernel.shmmax"),
        "kernel.shmall": sysctl_val("kernel.shmall"),
        "kernel.somaxconn": sysctl_val("net.core.somaxconn"),
        "fs.file-max": sysctl_val("fs.file-max"),
        "vm.swappiness": sysctl_val("vm.swappiness"),
        "memlock": "",
    }
    try:
        with open("/etc/security/limits.conf", encoding="utf-8", errors="replace") as f:
            for line in f:
                if "memlock" in line and not line.strip().startswith("#"):
                    sysinfo["memlock"] = (sysinfo["memlock"] + " " + line.strip()).strip()
    except Exception:
        pass

    # 变更历史（最近 300 条，供卡片右侧展示「谁在什么时候改过」）
    changes = []
    try:
        with open(CHANGE_LOG, "r", encoding="utf-8", errors="replace") as f:
            for line in f.readlines()[-300:]:
                line = line.strip()
                if not line:
                    continue
                try:
                    changes.append(json.loads(line))
                except ValueError:
                    continue
    except Exception:
        pass
    changes.sort(key=lambda x: x.get("ts") or "")

    res = {
        "ok": 1,
        "changes": changes,
        "collected_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "host": os.uname().nodename if hasattr(os, "uname") else "",
        "files": files,
        "env": parse_env(env_text),
        "compose_defaults": parse_compose_defaults(compose_text),
        "nginx": parse_nginx(site_text),
        "snippet": parse_snippet(snip_text),
        "unit": parse_unit(unit_text),
        "sys": sysinfo,
        "runtime": runtime,
    }
    sys.stdout.write(json.dumps(res, ensure_ascii=False))


if __name__ == "__main__":
    main()
