#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""node 登录审计增量采集器。

由看板通过 SSH 调用，增量读取 /var/log/auth.log，输出结构化登录事件。

游标：/var/lib/llm-gateway/cursor.json
    {"<日志路径>": {"inode": 123, "offset": 45678}}

增量策略：
    - inode 不变  → 从 offset 继续读
    - inode 变化（日志轮转）→ 新文件从头读
    - 游标不存在（首次运行）→ seek 到末尾，只建立游标、不产出事件
      （避免第一次接入就把几万行历史刷成告警）

输出（stdout 单行 JSON）：
    {"ok":true,"events":[...],"scanned":N,"skipped":N,"first_run":false,"rotated":false}

事件：
    {"ts":"2026-11-16 12:04:26","kind":"login_ok","user":"root","ip":"198.51.100.1","detail":"..."}
    kind: login_ok | login_fail | invalid_user | user_change
"""
import json
import os
import re
import sys
import datetime

LOG = "/var/log/auth.log"
CURSOR = "/var/lib/llm-gateway/cursor.json"
MAX_LINES = 5000          # 单次最多处理行数，防止日志暴涨时卡住
FIRST_RUN_TAIL = 300      # 首次运行时从末尾保留的行数（仅用于定位，不产出事件）

RE_TS = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2})\s+(\d{2}:\d{2}:\d{2})")
RE_ACCEPTED = re.compile(r"Accepted\s+\S+\s+for\s+(\S+)\s+from\s+([0-9a-fA-F.:]+)")
RE_FAILED = re.compile(r"Failed\s+\S+\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+([0-9a-fA-F.:]+)")
RE_INVALID = re.compile(r"Invalid user\s+(\S+)\s+from\s+([0-9a-fA-F.:]+)")
RE_USERCHG = re.compile(r"(useradd|usermod|userdel|groupadd|gpasswd)\[\d+\]:\s*(.+)$")


def parse_ts(line):
    """syslog 时间无年份，按当前年推断；若比现在晚 1 天以上，视为上一年。"""
    m = RE_TS.match(line)
    if not m:
        return None
    mon, day, hms = m.group(1), m.group(2), m.group(3)
    now = datetime.datetime.now()
    for year in (now.year, now.year - 1):
        try:
            dt = datetime.datetime.strptime(
                "%d %s %s %s" % (year, mon, day, hms), "%Y %b %d %H:%M:%S")
        except ValueError:
            continue
        if dt <= now + datetime.timedelta(days=1):
            return dt.strftime("%Y-%m-%d %H:%M:%S")
    return None


def classify(line, ts):
    """把一行日志归类成事件，无法识别返回 None。"""
    m = RE_ACCEPTED.search(line)
    if m:
        return {"ts": ts, "kind": "login_ok", "user": m.group(1), "ip": m.group(2),
                "detail": "登录成功"}
    m = RE_FAILED.search(line)
    if m:
        return {"ts": ts, "kind": "login_fail", "user": m.group(1), "ip": m.group(2),
                "detail": "密码错误"}
    m = RE_INVALID.search(line)
    if m:
        return {"ts": ts, "kind": "invalid_user", "user": m.group(1), "ip": m.group(2),
                "detail": "用户不存在"}
    m = RE_USERCHG.search(line)
    if m:
        return {"ts": ts, "kind": "user_change", "user": "", "ip": "",
                "detail": "%s %s" % (m.group(1), m.group(2).strip()[:120])}
    return None


def load_cursor():
    try:
        with open(CURSOR, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_cursor(c):
    try:
        os.makedirs(os.path.dirname(CURSOR), exist_ok=True)
        tmp = CURSOR + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(c, f)
        os.replace(tmp, CURSOR)
    except Exception as exc:
        sys.stderr.write("cursor save failed: %s\n" % exc)


def main():
    if not os.path.exists(LOG):
        print(json.dumps({"ok": False, "error": "no auth.log", "events": []}, ensure_ascii=False))
        return

    st = os.stat(LOG)
    inode, size = st.st_ino, st.st_size
    cur = load_cursor()
    prev = cur.get(LOG) or {}
    first_run = not prev
    rotated = bool(prev) and prev.get("inode") != inode

    events, scanned, skipped = [], 0, 0
    offset = 0

    if first_run:
        # 首次：定位到末尾附近，只建游标不产事件
        with open(LOG, "rb") as f:
            if size > 0:
                back = min(size, 64 * 1024)
                f.seek(size - back)
                tail = f.read().decode("utf-8", "replace").splitlines()
                keep = tail[-FIRST_RUN_TAIL:] if len(tail) > FIRST_RUN_TAIL else tail
                offset = size - sum(len(x.encode("utf-8")) + 1 for x in keep)
                offset = max(0, min(offset, size))
        cur[LOG] = {"inode": inode, "offset": offset}
        save_cursor(cur)
        print(json.dumps({"ok": True, "events": [], "scanned": 0, "skipped": 0,
                          "first_run": True, "rotated": False}, ensure_ascii=False))
        return

    if rotated:
        offset = 0        # 轮转后新文件从头读
    else:
        offset = int(prev.get("offset") or 0)
        if offset > size:  # 文件被截断
            offset = 0

    try:
        with open(LOG, "rb") as f:
            f.seek(offset)
            new_offset = offset
            while scanned < MAX_LINES:
                raw = f.readline()
                if not raw:
                    break
                scanned += 1
                if not raw.endswith(b"\n"):
                    # 最后一行可能正在写，回退，下轮再读
                    break
                new_offset = f.tell()
                line = raw.decode("utf-8", "replace").rstrip()
                ts = parse_ts(line)
                if not ts:
                    continue
                ev = classify(line, ts)
                if ev:
                    events.append(ev)
                else:
                    skipped += 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": str(exc)[:150], "events": []}, ensure_ascii=False))
        return

    cur[LOG] = {"inode": inode, "offset": new_offset}
    save_cursor(cur)

    print(json.dumps({"ok": True, "events": events, "scanned": scanned,
                      "skipped": skipped, "first_run": False, "rotated": rotated},
                     ensure_ascii=False))


if __name__ == "__main__":
    main()
