# -*- coding: utf-8 -*-
"""nginx access.log 解析与按 Key 聚合。

支持的日志格式（log_format gateway）：
  旧：<ip> - [<time>] "<method> <uri> <proto>" <status> reqlen=N sent=N rt=N urt=N ua="..."
  新：同上，末尾追加 key=<指纹>

聚合维度：按 Key / 按时间桶（每个 Key 一条迷你趋势序列）/ 按小时 / 按状态码 / 按 UA。
"""
import datetime
import re
from collections import defaultdict, deque

MONTHS = {m: "%02d" % (i + 1) for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
     "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}

# 198.51.100.1 - [12/Nov/2026:23:44:10 +0800] "POST /v1/chat/completions HTTP/1.1" 200 reqlen=319 sent=798 rt=0.226 urt=0.224 ua="curl/7.81.0" key=sk-d3a1234
LINE_RE = re.compile(
    r'^(?P<ip>\S+) - \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<uri>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) '
    r'reqlen=(?P<reqlen>\d+) sent=(?P<sent>\d+) '
    r'rt=(?P<rt>[\d.]+) urt=(?P<urt>[\d.]+|-) '
    r'ua="(?P<ua>[^"]*)"'
    r'(?: key=(?P<key>\S+))?'
)

# 兼容没有 reqlen 等字段的旧行（如 11-07 之前的日志）
LINE_OLD_RE = re.compile(
    r'^(?P<ip>\S+) - - \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<uri>\S+)(?: (?P<proto>[^"]*))?" '
    r'(?P<status>\d{3}) (?P<sent>\d+)(?: "(?P<ref>[^"]*)" "(?P<ua>[^"]*)")?'
)

SKIP_URI = ("/health", "/_authcheck")


def parse_time(s):
    """12/Nov/2026:23:44:10 +0800 -> '2026-11-12 23:44:10'，失败返回 ''。"""
    try:
        date_part, _, _tz = s.partition(" ")
        d, t = date_part.split(":", 1)
        day, mon, year = d.split("/")
        return "%s-%s-%s %s" % (year, MONTHS.get(mon, "01"), day.zfill(2), t)
    except Exception:
        return ""


def parse_line(line):
    """解析单行，返回 dict 或 None（无法解析/应跳过）。"""
    line = line.rstrip("\n")
    if not line or " - " not in line:
        return None

    m = LINE_RE.match(line)
    legacy = False
    if not m:
        m = LINE_OLD_RE.match(line)
        legacy = True
    if not m:
        return None

    g = m.groupdict()
    uri = (g.get("uri") or "")
    if uri in SKIP_URI:
        return None

    try:
        status = int(g["status"])
    except Exception:
        return None

    rec = {
        "ip": g.get("ip") or "",
        "time": parse_time(g.get("time") or ""),
        "method": g.get("method") or "",
        "uri": uri,
        "status": status,
        "sent": _int(g.get("sent")),
        "reqlen": _int(g.get("reqlen")),
        "rt": _float(g.get("rt")),
        "ua": (g.get("ua") or "")[:60],
        "key": _norm_key(g.get("key")),
        "legacy": legacy,
    }
    return rec


def _norm_key(v):
    """规范化 Key 指纹：nginx 的 $key_fp 未命中时记 '-'，应视为无 Key。"""
    k = (v or "").strip()
    if k in ("-", "null", "None", "none", '""'):
        return ""
    return k


def _int(v):
    try:
        return int(v)
    except Exception:
        return 0


def _float(v):
    try:
        return float(v)
    except Exception:
        return 0.0


def _pct(values, p):
    if not values:
        return 0.0
    s = sorted(values)
    idx = min(len(s) - 1, max(0, int(round((p / 100.0) * (len(s) - 1)))))
    return round(s[idx], 3)


def bucket_key(t, step):
    """把 'YYYY-MM-DD HH:MM:SS' 按 step 秒向下取整，返回 (排序键, 显示标签)。

    step>=86400 按天；>=3600 按 N 小时；否则按 N 分钟。
    """
    if not t or len(t) < 16:
        return "", ""
    day, hm = t[:10], t[11:16]
    try:
        hh, mm = int(hm[:2]), int(hm[3:5])
    except Exception:
        return "", ""
    if step >= 86400:
        return day, day[5:]
    if step >= 3600:
        n = max(1, step // 3600)
        h = (hh // n) * n
        return "%s %02d" % (day, h), "%s %02d:00" % (day[5:], h)
    n = max(1, step // 60)
    m = (mm // n) * n
    return "%s %02d:%02d" % (day, hh, m), "%s %02d:%02d" % (day[5:], hh, m)


def gen_buckets(start, end, step, limit=480):
    """生成连续时间桶 [(key, label)]，保证迷你趋势图的横轴不缺格。"""
    out = []
    try:
        t0 = datetime.datetime.strptime(start, "%Y-%m-%d %H:%M:%S")
        t1 = datetime.datetime.strptime(end, "%Y-%m-%d %H:%M:%S")
    except Exception:
        return out
    if step >= 86400:
        t0 = t0.replace(hour=0, minute=0, second=0, microsecond=0)
    elif step >= 3600:
        n = max(1, step // 3600)
        t0 = t0.replace(hour=(t0.hour // n) * n, minute=0, second=0, microsecond=0)
    else:
        n = max(1, step // 60)
        t0 = t0.replace(minute=(t0.minute // n) * n, second=0, microsecond=0)
    if t1 < t0:
        t1 = t0
    while t0 <= t1 and len(out) < limit:
        out.append(bucket_key(t0.strftime("%Y-%m-%d %H:%M:%S"), step))
        t0 += datetime.timedelta(seconds=step)
    return out


def aggregate(lines, key_names=None, hours=24, key_cats=None,
              since=None, cat=None, bucket_step=3600, until=None):
    """聚合统计。

    key_names:   {指纹: 名称} 映射，用于把日志里的 key 指纹翻译成可读名称。
    key_cats:    {指纹: 分类} 映射，category 取 personal / app。
    since:       起始时间 'YYYY-MM-DD HH:MM:SS'，早于它的记录被丢弃。
    cat:         'personal' / 'app' / None（全部）。按 Key 所属分类过滤。
    bucket_step: 每个 Key 趋势序列的时间桶宽度（秒）。
    until:       终点时间，用于把趋势补齐到「现在」。
    """
    key_names = key_names or {}
    key_cats = key_cats or {}
    by_day = defaultdict(lambda: {"hour": "", "requests": 0, "fail": 0})
    total = {"requests": 0, "ok": 0, "fail": 0, "tx_bytes": 0, "rx_bytes": 0,
             "rt_list": [], "legacy": 0, "unkeyed": 0}
    by_key = defaultdict(lambda: {"key": "", "name": "", "category": "",
                                  "requests": 0, "ok": 0,
                                  "fail": 0, "tx_bytes": 0, "rx_bytes": 0,
                                  "rt_list": [], "last": ""})
    by_hour = defaultdict(lambda: {"hour": "", "requests": 0, "fail": 0})
    by_status = defaultdict(int)
    by_ua = defaultdict(int)
    # 每 Key：桶 -> 请求数 / 失败数；桶 -> 状态码分布
    key_series = defaultdict(lambda: defaultdict(int))
    key_fail_series = defaultdict(lambda: defaultdict(int))
    key_status = defaultdict(lambda: defaultdict(int))
    key_ua = defaultdict(lambda: defaultdict(int))
    # 每 Key 的更细维度（供「Key 明细」下钻）
    key_method = defaultdict(lambda: defaultdict(int))
    key_uri = defaultdict(lambda: defaultdict(int))
    key_ip = defaultdict(lambda: defaultdict(int))
    key_hours = defaultdict(lambda: [0] * 24)
    key_bytes = defaultdict(lambda: {"req": 0, "sent": 0, "max_req": 0,
                                     "slow": 0, "big": 0, "first": ""})
    key_recent = defaultdict(lambda: deque(maxlen=12))
    t_min = ""
    t_max = ""

    for line in lines:
        rec = parse_line(line)
        if not rec:
            continue

        if since and rec["time"] and rec["time"] < since:
            continue
        if cat and cat != "all":
            fp0 = rec["key"]
            if not fp0 or key_cats.get(fp0, "app") != cat:
                continue

        tm = rec["time"]
        if tm:
            if not t_min or tm < t_min:
                t_min = tm
            if not t_max or tm > t_max:
                t_max = tm

        st = rec["status"]
        ok = 200 <= st < 400
        total["requests"] += 1
        total["tx_bytes"] += rec["sent"]
        total["rx_bytes"] += rec["reqlen"]
        total["rt_list"].append(rec["rt"])
        if ok:
            total["ok"] += 1
        else:
            total["fail"] += 1
        if rec["legacy"]:
            total["legacy"] += 1

        by_status[str(st)] += 1
        if rec["ua"]:
            by_ua[rec["ua"][:40]] += 1

        hour = tm[:13] if tm else ""
        if hour:
            by_hour[hour]["hour"] = hour
            by_hour[hour]["requests"] += 1
            if not ok:
                by_hour[hour]["fail"] += 1
            day = tm[:10]
            by_day[day]["hour"] = day
            by_day[day]["requests"] += 1
            if not ok:
                by_day[day]["fail"] += 1

        fp = rec["key"]
        if not fp:
            total["unkeyed"] += 1
            continue
        b = by_key[fp]
        b["key"] = fp
        b["name"] = key_names.get(fp, fp)
        b["category"] = key_cats.get(fp, "")
        b["requests"] += 1
        if ok:
            b["ok"] += 1
        else:
            b["fail"] += 1
        b["tx_bytes"] += rec["sent"]
        b["rx_bytes"] += rec["reqlen"]
        b["rt_list"].append(rec["rt"])
        if tm and tm > b["last"]:
            b["last"] = tm

        bk, _ = bucket_key(tm, bucket_step)
        if bk:
            key_series[fp][bk] += 1
            if not ok:
                key_fail_series[fp][bk] += 1
        key_status[fp][str(st)] += 1
        if rec["ua"]:
            key_ua[fp][rec["ua"][:40]] += 1

        # 明细维度
        key_method[fp][rec["method"] or "?"] += 1
        key_uri[fp][rec["uri"][:70]] += 1
        key_ip[fp][rec["ip"]] += 1
        kb = key_bytes[fp]
        kb["req"] += rec["reqlen"]
        kb["sent"] += rec["sent"]
        if rec["reqlen"] > kb["max_req"]:
            kb["max_req"] = rec["reqlen"]
        if rec["rt"] >= 30:
            kb["slow"] += 1
        if rec["reqlen"] >= 102400:
            kb["big"] += 1
        if tm and not kb["first"]:
            kb["first"] = tm
        if tm:
            try:
                key_hours[fp][int(tm[11:13])] += 1
            except ValueError:
                pass
            key_recent[fp].append({
                "ts": tm, "st": st, "rt": round(rec["rt"], 3),
                "uri": rec["uri"][:60], "ip": rec["ip"],
                "len": rec["reqlen"], "sent": rec["sent"],
                "ua": rec["ua"][:24],
            })

    # 连续时间桶：从 since（或首条记录）补到 until（或最后一条记录）
    start = since or t_min
    end = until or t_max
    bins = gen_buckets(start, end, bucket_step) if (start and end) else []
    bin_keys = [k for k, _ in bins]
    if not bins:
        seen = sorted({k for m in key_series.values() for k in m})
        bins = [(k, k[5:]) for k in seen]
        bin_keys = seen

    keys_out = []
    for fp, b in by_key.items():
        rts = b.pop("rt_list")
        b["avg_rt"] = round(sum(rts) / len(rts), 3) if rts else 0.0
        b["p50_rt"] = _pct(rts, 50)
        b["p90_rt"] = _pct(rts, 90)
        b["p95_rt"] = _pct(rts, 95)
        b["p99_rt"] = _pct(rts, 99)
        b["max_rt"] = round(max(rts), 3) if rts else 0.0
        b["fail_rate"] = round(b["fail"] / b["requests"] * 100, 1) if b["requests"] else 0.0
        if bin_keys:
            b["series"] = [key_series[fp].get(k, 0) for k in bin_keys]
            b["series_fail"] = [key_fail_series[fp].get(k, 0) for k in bin_keys]
        else:
            b["series"] = []
            b["series_fail"] = []
        b["by_status"] = dict(sorted(key_status[fp].items()))
        cls = {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0}
        for code, n in b["by_status"].items():
            c0 = code[:1]
            key_c = c0 + "xx"
            if key_c in cls:
                cls[key_c] += n
        b["by_class"] = cls
        b["by_method"] = dict(sorted(key_method[fp].items(), key=lambda kv: -kv[1]))
        b["by_uri"] = dict(sorted(key_uri[fp].items(), key=lambda kv: -kv[1])[:6])
        b["by_ip"] = dict(sorted(key_ip[fp].items(), key=lambda kv: -kv[1])[:5])
        b["top_ua"] = dict(sorted(key_ua[fp].items(), key=lambda kv: -kv[1])[:5])
        kbb = key_bytes[fp]
        n0 = b["requests"] or 1
        b["avg_reqlen"] = int(kbb["req"] / n0)
        b["avg_sent"] = int(kbb["sent"] / n0)
        b["max_reqlen"] = kbb["max_req"]
        b["slow"] = kbb["slow"]
        b["big"] = kbb["big"]
        b["first"] = kbb["first"]
        b["hour_hist"] = key_hours[fp]
        b["recent"] = list(key_recent[fp])[::-1]
        keys_out.append(b)
    keys_out.sort(key=lambda x: -x["requests"])

    rts = total.pop("rt_list")
    total["avg_rt"] = round(sum(rts) / len(rts), 3) if rts else 0.0
    total["p95_rt"] = _pct(rts, 95)
    total["max_rt"] = round(max(rts), 3) if rts else 0.0
    total["fail_rate"] = round(total["fail"] / total["requests"] * 100, 1) if total["requests"] else 0.0

    hours_out = sorted(by_hour.values(), key=lambda x: x["hour"])[-hours:]
    days_out = sorted(by_day.values(), key=lambda x: x["hour"])

    # 时间跨度超过 2 天就按天展示，否则按小时
    grain = "day" if len(days_out) > 2 else "hour"
    trend = days_out if grain == "day" else hours_out

    return {
        "total": total,
        "by_key": keys_out,
        "by_hour": hours_out,
        "by_day": days_out,
        "trend": trend,
        "grain": grain,
        "buckets": [{"t": k, "label": l} for k, l in bins],
        "bucket_step": bucket_step,
        "by_status": dict(sorted(by_status.items())),
        "by_ua": dict(sorted(by_ua.items(), key=lambda kv: -kv[1])[:10]),
    }
