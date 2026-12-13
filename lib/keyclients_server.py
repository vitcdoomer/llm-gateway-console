#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""按「Key + UA + IP」聚合客户端接入情况。

供看板 Key 管理页展示：每个 Key 有哪几种客户端在调、分别从哪个 IP、多少次。
数据源是 nginx 的 llm-gateway.access.log 及其轮转文件。

输出（stdout 单行 JSON）：
    {"ok":true,"days":7,"scanned":123456,"items":[
      {"key":"sk-xxxxxxxx","ua":"openai-python/1.40 ...","fp":"openai-python",
       "ip":"203.0.113.1","count":5091,"first":"2026-11-14 10:00:00",
       "last":"2026-11-16 18:00:00","kind":"client"}]}

kind 判定：
    interface  接口接入（hertz / AsyncOpenAI / Go-http-client / Java / httpx ...）
    client     桌面/对话客户端（open-webui / lobe-chat / chatbox / Chrome ...）
    cli        命令行（curl / wget / PowerShell）
    unknown    未知
"""
import glob
import gzip
import json
import os
import re
import sys
import time

LOG_GLOB = "/var/log/nginx/llm-gateway.access.log*"

# 203.0.113.1 - [16/Nov/2026:18:00:00 +0800] "POST /v1/... HTTP/1.1" 200 ... ua="..." key=sk-xxxx
RE_LINE = re.compile(
    r'(?P<ip>[0-9a-fA-F.:]+) - \[(?P<ts>[^\]]+)\] '
    r'"[^"]*" (?P<status>\d{3}) .*?ua="(?P<ua>[^"]*)" key=(?P<key>\S+)'
)
RE_TS = re.compile(r'(\d{2})/([A-Za-z]{3})/(\d{4}):(\d{2}:\d{2}:\d{2})')
MONTHS = {m: i for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"], 1)}

INTERFACE_HINTS = (
    "hertz", "asyncopenai", "openai/python", "go-http-client", "java-http-client",
    "python-httpx", "httpx", "python-requests", "requests/", "okhttp",
    "axios", "node-fetch", "undici", "libcurl", "apache-httpclient",
)
CLIENT_HINTS = (
    "open-webui", "lobe-chat", "chatbox", "cherry-studio",
    "chrome/", "electron", "safari/", "firefox/", "cursor", "chatbox",
    "cherry", "lobechat", "nextchat", "open-webui", "anythingllm",
)
CLI_HINTS = ("curl/", "wget/", "powershell", "httpie", "python-urllib")


def ua_fingerprint(ua):
    """取第一个 token 的 / 前部分，作为跨版本稳定的指纹。"""
    if not ua:
        return "(空)"
    tok = ua.split(" ")[0]
    if "/" in tok:
        tok = tok.split("/")[0]
    return tok[:40] or "(空)"


def classify(ua):
    low = (ua or "").lower()
    if any(h in low for h in INTERFACE_HINTS):
        return "interface"
    if any(h in low for h in CLIENT_HINTS):
        return "client"
    if any(h in low for h in CLI_HINTS):
        return "cli"
    return "unknown"


def parse_ts(s):
    m = RE_TS.search(s or "")
    if not m:
        return ""
    d, mon, y, hms = m.groups()
    mo = MONTHS.get(mon[:3].capitalize())
    if not mo:
        return ""
    return "%s-%02d-%s %s" % (y, mo, d, hms)


def iter_lines(days):
    cutoff = time.time() - days * 86400 if days > 0 else 0
    for path in sorted(glob.glob(LOG_GLOB)):
        # 超过 3 天的轮转文件基本无用，但仍按 cutoff 过滤内容
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            continue
        if cutoff and mtime < cutoff - 86400 * 2:
            continue
        opener = gzip.open if path.endswith(".gz") else open
        try:
            with opener(path, "rt", encoding="utf-8", errors="replace") as f:
                for line in f:
                    yield line
        except Exception:
            continue


def main():
    days = 7
    for i, a in enumerate(sys.argv[1:]):
        if a == "--days" and i + 2 <= len(sys.argv) - 1:
            try:
                days = int(sys.argv[i + 2])
            except ValueError:
                pass

    agg = {}
    scanned = 0
    for line in iter_lines(days):
        if "key=" not in line or 'ua="' not in line:
            continue
        m = RE_LINE.search(line)
        if not m:
            continue
        scanned += 1
        ts = parse_ts(m.group("ts"))
        key = m.group("key").strip()
        ip = m.group("ip")
        ua = m.group("ua")
        fp = ua_fingerprint(ua)
        k = (key, fp, ip)
        rec = agg.get(k)
        if not rec:
            agg[k] = {"key": key, "ua": ua[:120], "fp": fp, "ip": ip,
                      "count": 1, "first": ts, "last": ts}
        else:
            rec["count"] += 1
            if ts and (not rec["first"] or ts < rec["first"]):
                rec["first"] = ts
            if ts and ts > rec["last"]:
                rec["last"] = ts
                rec["ua"] = ua[:120]

    items = []
    for rec in agg.values():
        rec["kind"] = classify(rec["ua"])
        items.append(rec)
    items.sort(key=lambda x: (x["key"], -x["count"]))

    print(json.dumps({"ok": True, "days": days, "scanned": scanned,
                      "items": items}, ensure_ascii=False))


if __name__ == "__main__":
    main()
