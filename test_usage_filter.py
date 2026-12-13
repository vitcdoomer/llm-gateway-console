# -*- coding: utf-8 -*-
"""验证使用统计的时间/分类过滤"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import usage

ok = 0
bad = 0


def check(name, cond, extra=""):
    global ok, bad
    if cond:
        ok += 1
        print("  PASS  %s" % name)
    else:
        bad += 1
        print("  FAIL  %s  %s" % (name, extra))


# 三个人用 Key、两个应用 Key
NAMES = {"sk-user-1": "Alice", "sk-user-2": "Bob", "sk-app-1": "生产环境"}
CATS = {"sk-user-1": "personal", "sk-user-2": "personal", "sk-app-1": "app"}


def line(day, hour, minute, key, status=200, rt=1.0, reqlen=1000, sent=2000):
    return ('198.51.100.1 - [%s/Nov/2026:%02d:%02d:00 +0800] "POST /v1/chat/completions '
            'HTTP/1.1" %d reqlen=%d sent=%d rt=%.3f urt=%.3f ua="test" key=%s'
            % (day, hour, minute, status, reqlen, sent, rt, rt, key))


LINES = [
    # 11-13 今天
    line("13", 9, 0, "sk-user-1"),
    line("13", 9, 30, "sk-user-1", status=400),
    line("13", 10, 0, "sk-app-1"),
    line("13", 10, 30, "sk-user-2"),
    # 11-12 昨天
    line("12", 10, 0, "sk-user-1"),
    line("12", 11, 0, "sk-app-1"),
    line("12", 12, 0, "sk-app-1"),
    # 11-09 四天前
    line("09", 9, 0, "sk-user-2"),
    line("09", 10, 0, "sk-app-1"),
    # 无 Key 的请求（$key_fp 未命中时记 key=-）
    '1.2.3.4 - [13/Nov/2026:11:00:00 +0800] "GET /v1/models HTTP/1.1" 401 '
    'reqlen=0 sent=100 rt=0.010 urt=- ua="-" key=-',
]

print("=== 1. 不过滤（全部）===")
a = usage.aggregate(LINES, key_names=NAMES, key_cats=CATS)
check("总请求 10 条", a["total"]["requests"] == 10, a["total"]["requests"])
check("按 Key 分组 3 个", len(a["by_key"]) == 3, len(a["by_key"]))
check("含 1 条无 Key", a["total"]["unkeyed"] == 1, a["total"]["unkeyed"])
check("按天 3 天（11-09 / 11-12 / 11-13）", len(a["by_day"]) == 3,
      [x["hour"] for x in a["by_day"]])
check("跨度>2 天时 grain=day", a["grain"] == "day", a["grain"])

print("\n=== 2. 时间过滤：最近 24 小时 ===")
a2 = usage.aggregate(LINES, key_names=NAMES, key_cats=CATS,
                     since="2026-11-12 11:00:00")
check("11-12 11:00 起共 7 条（含边界那条无 Key）", a2["total"]["requests"] == 7,
      a2["total"]["requests"])
check("按天 2 天", len(a2["by_day"]) == 2, [x["hour"] for x in a2["by_day"]])
check("grain=hour（跨度≤2 天）", a2["grain"] == "hour", a2["grain"])

print("\n=== 3. 分类过滤：个人 ===")
a3 = usage.aggregate(LINES, key_names=NAMES, key_cats=CATS, cat="personal")
names = {x["name"] for x in a3["by_key"]}
check("只有个人 Key", names == {"Alice", "Bob"}, names)
check("请求数 = Alice3 + Bob2 = 5", a3["total"]["requests"] == 5,
      a3["total"]["requests"])
check("无 Key 请求被排除", a3["total"]["unkeyed"] == 0, a3["total"]["unkeyed"])

print("\n=== 4. 分类过滤：应用 ===")
a4 = usage.aggregate(LINES, key_names=NAMES, key_cats=CATS, cat="app")
names = {x["name"] for x in a4["by_key"]}
check("只有应用 Key", names == {"生产环境"}, names)
check("请求数 = 4", a4["total"]["requests"] == 4, a4["total"]["requests"])

print("\n=== 5. 时间 + 分类组合 ===")
a5 = usage.aggregate(LINES, key_names=NAMES, key_cats=CATS,
                     since="2026-11-12 11:00:00", cat="personal")
# 11-12 11:00 之后：11-12 12:00(app)、13 日 4 条 → personal 只有 13 日 3 条
check("个人 + 24h = 3 条", a5["total"]["requests"] == 3, a5["total"]["requests"])
check("Alice 2 条（含 1 条 400）", any(
    x["name"] == "Alice" and x["requests"] == 2 for x in a5["by_key"]),
    a5["by_key"])

print("\n=== 6. 边界 ===")
a6 = usage.aggregate([], key_names=NAMES, key_cats=CATS)
check("空输入不报错", a6["total"]["requests"] == 0)
check("空输入 by_key 为空", a6["by_key"] == [])
check("空输入 grain=hour", a6["grain"] == "hour")

a7 = usage.aggregate(LINES, key_names=NAMES, key_cats=CATS, since="2030-01-01 00:00:00")
check("未来时间过滤后为 0", a7["total"]["requests"] == 0, a7["total"]["requests"])

print("\n" + "=" * 46)
print("  通过 %d / 失败 %d" % (ok, bad))
sys.exit(1 if bad else 0)
