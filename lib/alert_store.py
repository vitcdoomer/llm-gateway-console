# -*- coding: utf-8 -*-
"""告警事件存储。

设计要点：
- **追加式 JSONL**：每天一个文件 data/alerts/YYYY-MM-DD.jsonl，只 append，不原地改
- **一条事件两次写入**：触发时写完整记录（status=firing），恢复时追加同 id 的
  状态变更记录（status=resolved），查询时按 id 合并取最后状态
- **为什么不用数据库**：告警量级很低（每天几十条），JSONL 可读、可 grep、可直接备份，
  引入 SQLite 反而多一个文件和迁移问题
- **保留期**：默认 90 天，超出自动清理

事件模型：
    {
      "id": "20261116103000-gpu_temp",
      "ts": "2026-11-16 10:30:00",
      "type": "resource" | "security" | "channel",
      "rule_id": "gpu_temp",
      "name": "GPU 温度过高",
      "level": "P0" | "P1" | "P2",
      "status": "firing" | "resolved",
      "metric": "gpu_temp_max",
      "actual": 87.5,
      "threshold": 85,
      "op": ">",
      "detail": "8 张卡最高 87.5℃，阈值 85℃",
      "source": "prometheus",
      "notified": false,
      "resolved_ts": "",
      "duration_sec": 0,
      "ack": false
    }
"""
import json
import os
import threading
import time
import datetime

KEEP_DAYS = 90


class EventStore(object):
    def __init__(self, base_dir):
        self.dir = base_dir
        self._lock = threading.Lock()
        os.makedirs(self.dir, exist_ok=True)

    # ------------------------------------------------------------ 路径
    def _path(self, day):
        return os.path.join(self.dir, "%s.jsonl" % day)

    @staticmethod
    def _day_of(ts):
        return (ts or time.strftime("%Y-%m-%d %H:%M:%S"))[:10]

    # ------------------------------------------------------------ 写入
    def append(self, event):
        """追加一条事件记录，返回写入后的记录（含 id）。"""
        ev = dict(event)
        ev.setdefault("ts", time.strftime("%Y-%m-%d %H:%M:%S"))
        ev.setdefault("status", "firing")
        ev.setdefault("notified", False)
        ev.setdefault("ack", False)

        with self._lock:
            day = self._day_of(ev["ts"])
            path = self._path(day)
            if not ev.get("id"):
                ev["id"] = self._make_id(day, ev.get("rule_id", "x"))
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(ev, ensure_ascii=False) + "\n")
        return ev

    def _make_id(self, day, rule_id):
        base = "%s%s" % (day.replace("-", ""), time.strftime("%H%M%S"))
        eid = "%s-%s" % (base, rule_id)
        # 同一秒同一规则重复写时加序号，避免 id 冲突
        path = self._path(day)
        if not os.path.exists(path):
            return eid
        n = 1
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    if '"id": "%s"' % eid in line:
                        n += 1
        except Exception:
            pass
        return eid if n == 1 else "%s-%d" % (eid, n)

    def resolve(self, event_id, ts=None, detail="", day=None):
        """追加一条恢复记录（同 id，status=resolved）。"""
        ts = ts or time.strftime("%Y-%m-%d %H:%M:%S")
        rec = {"id": event_id, "status": "resolved", "ts": ts,
               "resolved_ts": ts, "type": "_update"}
        if detail:
            rec["detail"] = detail
        with self._lock:
            path = self._path(day or self._day_of(ts))
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        return rec

    # ------------------------------------------------------------ 读取
    def _read_day(self, day):
        path = self._path(day)
        out = []
        if not os.path.exists(path):
            return out
        try:
            with open(path, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        out.append(json.loads(line))
                    except ValueError:
                        continue
        except Exception:
            pass
        return out

    @staticmethod
    def _merge(records):
        """同 id 的多条记录合并。

        firing 打底；后续的恢复记录**只改状态**，不覆盖触发时间与触发证据——
        否则列表里显示的时间会变成恢复时间、detail 变成"已恢复"，看不出何时开始出事。
        恢复时间和恢复说明分别落到 resolved_ts / resolve_detail。
        """
        by_id = {}
        order = []
        for r in records:
            eid = r.get("id")
            if not eid:
                continue
            if eid not in by_id:
                by_id[eid] = dict(r)
                order.append(eid)
                continue
            base = by_id[eid]
            for k, v in r.items():
                if k == "type" and v == "_update":
                    continue
                if k == "ts" and base.get("ts"):
                    # 无条件覆盖：同一 id 若出现多次恢复，时间与随后的
                    # duration_sec 计算必须取同一次，否则会不自洽
                    base["resolved_ts"] = v
                    continue
                if k == "detail":
                    if base.get("detail"):
                        base["resolve_detail"] = v
                    else:
                        # 触发记录没写证据时，退而用恢复说明兜底，避免两边都空
                        base["detail"] = v
                    continue
                base[k] = v

        out = []
        for eid in order:
            e = by_id[eid]
            if e.get("type") == "_update":
                continue
            # 补算持续时长（恢复时间 - 触发时间）
            if e.get("resolved_ts") and not e.get("duration_sec"):
                try:
                    a = datetime.datetime.strptime(e["ts"], "%Y-%m-%d %H:%M:%S")
                    b = datetime.datetime.strptime(e["resolved_ts"], "%Y-%m-%d %H:%M:%S")
                    e["duration_sec"] = int((b - a).total_seconds())
                except Exception:
                    pass
            out.append(e)
        return out

    def query(self, start=None, end=None, level=None, etype=None,
              status=None, keyword=None, limit=200, offset=0):
        """按条件查询事件，返回 (rows, total)。

        start/end 为 "YYYY-MM-DD" 或 "YYYY-MM-DD HH:MM:SS"。
        """
        days = self._days_between(start, end)
        records = []
        for d in days:
            records.extend(self._read_day(d))
        rows = self._merge(records)

        s = (start or "")[:19]
        e = (end or "")[:19]

        def hit(r):
            if r.get("type") == "_update":
                return False
            ts = (r.get("ts") or "")[:19]
            if s and ts < s:
                return False
            if e and ts > e:
                return False
            if level and level != "all" and r.get("level") != level:
                return False
            if etype and etype != "all" and r.get("type") != etype:
                return False
            if status and status != "all" and r.get("status") != status:
                return False
            if keyword:
                blob = " ".join(str(r.get(k) or "") for k in
                                ("name", "detail", "rule_id", "metric", "source"))
                if keyword.lower() not in blob.lower():
                    return False
            return True

        rows = [r for r in rows if hit(r)]
        rows.sort(key=lambda x: x.get("ts") or "", reverse=True)
        total = len(rows)
        rows = rows[offset:offset + limit] if limit else rows[offset:]
        return rows, total

    def _days_between(self, start, end):
        today = datetime.date.today()
        try:
            d1 = datetime.date(*map(int, (start or "")[:10].split("-")))
        except Exception:
            d1 = today - datetime.timedelta(days=7)
        try:
            d2 = datetime.date(*map(int, (end or "")[:10].split("-")))
        except Exception:
            d2 = today
        if d1 > d2:
            d1, d2 = d2, d1
        days = []
        cur = d1
        while cur <= d2:
            days.append(cur.strftime("%Y-%m-%d"))
            cur += datetime.timedelta(days=1)
        return days

    # ------------------------------------------------------ 状态机支持
    def open_events(self, rule_id=None, days_back=7):
        """返回当前仍处于 firing 的事件（按 rule_id 索引）。"""
        today = datetime.date.today()
        start = (today - datetime.timedelta(days=days_back)).strftime("%Y-%m-%d")
        rows, _ = self.query(start=start, end=today.strftime("%Y-%m-%d") + " 23:59:59",
                             limit=0)
        opened = {}
        for r in rows:
            if r.get("status") != "firing":
                continue
            rid = r.get("rule_id")
            if rule_id and rid != rule_id:
                continue
            # 同一规则只保留最新一条
            if rid not in opened or (r.get("ts") or "") > (opened[rid].get("ts") or ""):
                opened[rid] = r
        return opened

    # ------------------------------------------------------------ 统计
    def stats(self, start=None, end=None):
        rows, total = self.query(start=start, end=end, limit=0)
        by_level = {"P0": 0, "P1": 0, "P2": 0}
        by_type = {}
        firing = 0
        resolved = 0
        for r in rows:
            lv = r.get("level") or "P2"
            by_level[lv] = by_level.get(lv, 0) + 1
            tp = r.get("type") or "resource"
            by_type[tp] = by_type.get(tp, 0) + 1
            if r.get("status") == "firing":
                firing += 1
            else:
                resolved += 1
        return {"total": total, "by_level": by_level, "by_type": by_type,
                "firing": firing, "resolved": resolved}

    # ------------------------------------------------------------ 清理
    def purge(self, keep_days=KEEP_DAYS):
        cutoff = datetime.date.today() - datetime.timedelta(days=keep_days)
        removed = []
        try:
            for fn in os.listdir(self.dir):
                if not fn.endswith(".jsonl"):
                    continue
                try:
                    d = datetime.date(*map(int, fn[:-6].split("-")))
                except Exception:
                    continue
                if d < cutoff:
                    os.remove(os.path.join(self.dir, fn))
                    removed.append(fn)
        except Exception:
            pass
        return removed
