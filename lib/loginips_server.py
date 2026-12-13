#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""node 登录 IP 聚合。

按 IP 汇总 auth.log 里的登录情况（成功 / 失败 / 无效用户），供看板「登录 IP」视图使用。
与 sectrace.py 的区别：sectrace 是增量采集（喂告警），本脚本是任意时间段的**全量聚合**（供人看）。

用法：
    python3 loginips.py --hours 24
    python3 loginips.py --hours 168        # 7 天
    python3 loginips.py --hours 0          # 全部可用日志

输出（stdout 单行 JSON）：
    {"ok":true,"hours":24,"scanned":1234,"files":["auth.log"],
     "items":[{"ip":"...","ok":3,"fail":0,"invalid":0,"users":{"root":3},
               "first":"2026-11-16 09:00:00","last":"2026-11-16 14:00:00",
               "last_kind":"login_ok"}],
     "totals":{"ok":3,"fail":0,"invalid":0,"ips":1}}
"""
import glob
import gzip
import json
import os
import re
import sys
import datetime

RE_TS = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})")
RE_ACCEPTED = re.compile(r"Accepted\s+\S+\s+for\s+(\S+)\s+from\s+([0-9a-fA-F.:]+)")
RE_FAILED = re.compile(r"Failed\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+([0-9a-fA-F.:]+)")
RE_INVALID = re.compile(r"Invalid user\s+(\S+)\s+from\s+([0-9a-fA-F.:]+)")

# RFC 5737 文档/测试专用网段，现实中不存在。用于标记人为构造的测试记录，
# 避免和真实攻击混淆（日志本身不改，保持审计完整性）。
TEST_NETS = ("192.0.2.", "198.51.100.", "203.0.113.")


def is_test_ip(ip):
    return bool(ip) and any(ip.startswith(p) for p in TEST_NETS)


def parse_ts(line):
    m = RE_TS.match(line)
    if not m:
        return None
    mon, day, hms = m.group(1), m.group(2), m.group(3)
    now = datetime.datetime.now()
    for year in (now.year, now.year - 1):
        try:
            dt = datetime.datetime.strptime("%d %s %s %s" % (year, mon, day, hms),
                                            "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        if dt <= now + datetime.timedelta(days=1):
            return dt
    return None


def iter_files():
    """按新到旧返回可用日志文件。"""
    for pat in ("/var/log/auth.log", "/var/log/auth.log.1",
                "/var/log/auth.log.2.gz", "/var/log/auth.log.3.gz"):
        if os.path.exists(pat):
            yield pat


def open_file(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def main():
    hours = 24
    for i, a in enumerate(sys.argv[1:]):
        if a == "--hours" and i + 2 <= len(sys.argv) - 1:
            try:
                hours = int(sys.argv[i + 2])
            except ValueError:
                pass

    cutoff = None
    if hours > 0:
        cutoff = datetime.datetime.now() - datetime.timedelta(hours=hours)

    agg = {}
    scanned = 0
    used = []

    for path in iter_files():
        if not os.path.exists(path):
            continue
        # 超过 24 小时才读 .gz（避免无谓解压）
        if path.endswith(".gz") and 0 < hours <= 48:
            continue
        used.append(os.path.basename(path))
        try:
            with open_file(path) as f:
                for line in f:
                    if "sshd" not in line and "Invalid user" not in line:
                        continue
                    dt = parse_ts(line)
                    if not dt:
                        continue
                    if cutoff and dt < cutoff:
                        continue
                    scanned += 1
                    ts = dt.strftime("%Y-%m-%d %H:%M:%S")

                    m = RE_ACCEPTED.search(line)
                    if m:
                        user, ip, kind = m.group(1), m.group(2), "login_ok"
                    else:
                        m = RE_FAILED.search(line)
                        if m:
                            user, ip, kind = m.group(1), m.group(2), "login_fail"
                        else:
                            m = RE_INVALID.search(line)
                            if m:
                                user, ip, kind = m.group(1), m.group(2), "invalid_user"
                            else:
                                continue

                    rec = agg.get(ip)
                    if not rec:
                        rec = agg[ip] = {"ip": ip, "ok": 0, "fail": 0, "invalid": 0,
                                         "users": {}, "first": ts, "last": ts,
                                         "last_kind": kind}
                    if kind == "login_ok":
                        rec["ok"] += 1
                    elif kind == "login_fail":
                        rec["fail"] += 1
                    else:
                        rec["invalid"] += 1
                    if user:
                        rec["users"][user] = rec["users"].get(user, 0) + 1
                    if ts < rec["first"]:
                        rec["first"] = ts
                    if ts >= rec["last"]:
                        rec["last"] = ts
                        rec["last_kind"] = kind
        except Exception as exc:
            sys.stderr.write("read %s failed: %s\n" % (path, exc))

    items = sorted(agg.values(),
                   key=lambda x: (-(x["ok"] + x["fail"] + x["invalid"]), x["ip"]))
    for it in items:
        it["test"] = is_test_ip(it["ip"])
    totals = {
        "ok": sum(x["ok"] for x in items),
        "fail": sum(x["fail"] for x in items),
        "invalid": sum(x["invalid"] for x in items),
        "ips": len(items),
    }
    print(json.dumps({"ok": True, "hours": hours, "scanned": scanned,
                      "files": used, "items": items, "totals": totals},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
