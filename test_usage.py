# -*- coding: utf-8 -*-
"""usage 解析单元测试（本地运行，不依赖网络）"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import usage

SAMPLES = [
    # 新格式：带 key
    '198.51.100.1 - [12/Nov/2026:23:44:10 +0800] "POST /v1/chat/completions HTTP/1.1" 200 '
    'reqlen=319 sent=798 rt=0.226 urt=0.224 ua="curl/7.81.0" key=sk-redacted-0003',
    # 新格式：成功，大请求
    '198.51.100.1 - [12/Nov/2026:23:31:59 +0800] "POST /v1/chat/completions HTTP/1.1" 200 '
    'reqlen=1332814 sent=3227 rt=2.286 urt=2.284 ua="open-webui/0.4.1" key=sk-redacted-0004',
    # 新格式：失败
    '198.51.100.1 - [12/Nov/2026:23:45:00 +0800] "POST /v1/chat/completions HTTP/1.1" 400 '
    'reqlen=44080 sent=0 rt=8.212 urt=- ua="open-webui/0.4.1" key=sk-redacted-0003',
    # 无 key（新版但客户端未带，或改造前的记录）
    '198.51.100.1 - [12/Nov/2026:23:50:00 +0800] "POST /v1/chat/completions HTTP/1.1" 200 '
    'reqlen=1000 sent=2000 rt=0.5 urt=0.5 ua="curl/7.81.0" key=-',
    # 旧格式（改造前，无 reqlen 字段）
    '127.0.0.1 - - [07/Nov/2026:21:40:06 +0800] "GET /v1/models?api_key=xxx HTTP/1.1" 401 106 '
    '"-" "curl/7.81.0"',
    # 健康检查，应被跳过
    '127.0.0.1 - [12/Nov/2026:23:00:00 +0800] "GET /health HTTP/1.1" 200 '
    'reqlen=10 sent=20 rt=0.001 urt=0.001 ua="curl/7.81.0" key=-',
    # 无法解析的垃圾行
    'garbage line without structure',
]


def main():
    print("=" * 60)
    print("1) 单行解析")
    ok_cnt = 0
    for i, s in enumerate(SAMPLES, 1):
        rec = usage.parse_line(s)
        if rec is None:
            print("  [%d] SKIP（预期：health 或垃圾行）" % i)
        else:
            ok_cnt += 1
            print("  [%d] %s %s status=%s rt=%s key=%r legacy=%s"
                  % (i, rec["method"], rec["uri"][:28], rec["status"],
                     rec["rt"], rec["key"], rec["legacy"]))
    print("  可解析行数：%d / %d" % (ok_cnt, len(SAMPLES)))

    print("=" * 60)
    print("2) 聚合")
    fp = {"sk-redacted-0003": "default", "sk-redacted-0004": "client-1"}
    agg = usage.aggregate(SAMPLES, key_names=fp)
    t = agg["total"]
    print("  总请求=%s 成功=%s 失败=%s 失败率=%s%% 平均耗时=%s"
          % (t["requests"], t["ok"], t["fail"], t["fail_rate"], t["avg_rt"]))
    print("  上行=%s 下行=%s 无Key=%s 旧格式=%s"
          % (t["rx_bytes"], t["tx_bytes"], t["unkeyed"], t["legacy"]))
    print("  状态码：", agg["by_status"])
    print("  按 Key：")
    for k in agg["by_key"]:
        print("    %-10s 请求=%s 成功=%s 失败=%s 平均=%ss P95=%ss 最后=%s"
              % (k["name"], k["requests"], k["ok"], k["fail"],
                 k["avg_rt"], k["p95_rt"], k["last"]))
    print("  按小时：", [(h["hour"], h["requests"]) for h in agg["by_hour"]])

    print("=" * 60)
    print("3) 断言")
    checks = [
        ("总请求数 = 5（跳过 health 与垃圾行）", t["requests"] == 5),
        ("成功 3 条", t["ok"] == 3),
        ("失败 2 条（400 + 旧格式 401）", t["fail"] == 2),
        ("无 Key 统计 = 2（key=- 与旧格式）", t["unkeyed"] == 2),
        ("按 Key 聚合出 2 个名称（不含 '-'）", len(agg["by_key"]) == 2),
        ("default 请求数 = 2", any(k["name"] == "default" and k["requests"] == 2 for k in agg["by_key"])),
        ("client-1 请求数 = 1", any(k["name"] == "client-1" and k["requests"] == 1 for k in agg["by_key"])),
        ("不存在名为 '-' 的 Key", not any(k["name"] == "-" for k in agg["by_key"])),
    ]
    all_pass = True
    for name, cond in checks:
        print("  %s %s" % ("PASS" if cond else "FAIL", name))
        all_pass = all_pass and cond

    print("=" * 60)
    print("结果：", "全部通过" if all_pass else "存在失败项")
    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
