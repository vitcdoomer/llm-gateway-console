# -*- coding: utf-8 -*-
"""验证：时间桶趋势序列、每 Key 状态码分布、today 范围、连续补零。"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import usage  # noqa: E402


def mk(ip, t, uri, st, sent, rt, ua, key):
    return ('%s - [%s] "POST %s HTTP/1.1" %s reqlen=100 sent=%s '
            'rt=%s urt=%s ua="%s" key=%s') % (ip, t, uri, st, sent, rt, rt, ua, key)


LINES = [
    mk("203.0.113.23", "13/Nov/2026:09:05:10 +0800", "/v1/chat/completions", 200, 800, 1.2, "python/3.12", "sk-test-a"),
    mk("203.0.113.23", "13/Nov/2026:09:35:10 +0800", "/v1/chat/completions", 200, 900, 1.4, "python/3.12", "sk-test-a"),
    mk("203.0.113.23", "13/Nov/2026:10:15:10 +0800", "/v1/chat/completions", 500, 300, 2.1, "python/3.12", "sk-test-a"),
    mk("203.0.113.24", "13/Nov/2026:10:45:10 +0800", "/v1/chat/completions", 200, 700, 0.9, "curl/7.81.0", "sk-test-b"),
    mk("203.0.113.24", "13/Nov/2026:11:02:10 +0800", "/v1/models", 404, 120, 0.01, "curl/7.81.0", "sk-test-b"),
    mk("203.0.113.24", "13/Nov/2026:11:03:10 +0800", "/health", 200, 10, 0.01, "curl/7.81.0", "sk-test-b"),
]

KEY_NAMES = {"sk-test-a": "Alice", "sk-test-b": "client-13"}
KEY_CATS = {"sk-test-a": "personal", "sk-test-b": "app"}

agg = usage.aggregate(LINES, key_names=KEY_NAMES, key_cats=KEY_CATS,
                      since="2026-11-13 00:00:00",
                      bucket_step=3600, until="2026-11-13 12:00:00")

print("buckets:", len(agg["buckets"]), agg["buckets"][0], agg["buckets"][-1])
assert len(agg["buckets"]) == 13, len(agg["buckets"])   # 00:00 ~ 12:00 共 13 个整点
assert agg["buckets"][0]["t"] == "2026-11-13 00"

k = {x["name"]: x for x in agg["by_key"]}
print("Alice series:", k["Alice"]["series"])
print("Alice fail  :", k["Alice"]["series_fail"])
print("Alice status:", k["Alice"]["by_status"])
print("client-13 series:", k["client-13"]["series"])
print("客户端:", k["client-13"]["top_ua"])

assert len(k["Alice"]["series"]) == 13
assert sum(k["Alice"]["series"]) == 3
assert k["Alice"]["series"][9] == 2 and k["Alice"]["series"][10] == 1
assert k["Alice"]["series_fail"][10] == 1
assert k["Alice"]["by_status"] == {"200": 2, "500": 1}
# /health 被跳过，所以 client-13 只有 2 条
assert sum(k["client-13"]["series"]) == 2
assert k["client-13"]["by_status"] == {"200": 1, "404": 1}

# ---- 明细字段（Key 下钻用）----
wj = k["Alice"]
assert wj["p50_rt"] <= wj["p90_rt"] <= wj["p99_rt"] <= wj["max_rt"], (
    wj["p50_rt"], wj["p90_rt"], wj["p99_rt"], wj["max_rt"])
assert wj["by_method"] == {"POST": 3}, wj["by_method"]
assert wj["by_uri"] == {"/v1/chat/completions": 3}, wj["by_uri"]
assert wj["by_ip"] == {"203.0.113.23": 3}, wj["by_ip"]
assert wj["by_class"] == {"2xx": 2, "3xx": 0, "4xx": 0, "5xx": 1}, wj["by_class"]
assert wj["avg_reqlen"] == 100 and wj["max_reqlen"] == 100
assert wj["slow"] == 0 and wj["big"] == 0
assert wj["first"] == "2026-11-13 09:05:10" and wj["last"] == "2026-11-13 10:15:10", (
    wj["first"], wj["last"])
assert wj["hour_hist"][9] == 2 and wj["hour_hist"][10] == 1, wj["hour_hist"][:12]
assert sum(wj["hour_hist"]) == 3
assert len(wj["recent"]) == 3
assert wj["recent"][0]["ts"] == "2026-11-13 10:15:10", wj["recent"][0]
assert wj["recent"][0]["st"] == 500
assert wj["recent"][1]["st"] == 200
assert wj["top_ua"] == {"python/3.12": 3}, wj["top_ua"]

# 分类过滤 + 更细的桶
agg2 = usage.aggregate(LINES, key_names=KEY_NAMES, key_cats=KEY_CATS,
                       since="2026-11-13 08:00:00", cat="personal",
                       bucket_step=300, until="2026-11-13 11:00:00")
assert [x["name"] for x in agg2["by_key"]] == ["Alice"]
assert len(agg2["buckets"]) == 37, len(agg2["buckets"])  # 08:00~11:00，5 分钟一格
print("personal buckets:", len(agg2["buckets"]), agg2["buckets"][0], agg2["buckets"][-1])

# 按天桶
agg3 = usage.aggregate(LINES, key_names=KEY_NAMES,
                       since="2026-11-10 00:00:00", bucket_step=86400,
                       until="2026-11-13 12:00:00")
assert len(agg3["buckets"]) == 4
print("day buckets:", [b["label"] for b in agg3["buckets"]])

print("ALL OK")
