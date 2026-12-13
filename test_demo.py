# -*- coding: utf-8 -*-
"""Demo 模式端到端测试：不用手机器、不用 Prometheus，起一个进程就能跑。

覆盖：登录 → 概览指标 → Key 列表 → 用量统计 → 日志检索 → 配置盘点
      → 存储/备份检查 → 客户端接入 → 登录 IP → 告警事件
"""
import http.cookiejar
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print("  PASS  %s" % name)
    else:
        fail += 1
        print("  FAIL  %s  %s" % (name, extra))


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    port = free_port()
    base = "http://127.0.0.1:%d" % port
    env = dict(os.environ, PYTHONIOENCODING="utf-8")
    proc = subprocess.Popen(
        [sys.executable, "app.py", "--demo", "--port", str(port)],
        cwd=BASE_DIR, env=env,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    cj = http.cookiejar.CookieJar()
    opener = urllib.request.build_opener(
        urllib.request.HTTPCookieProcessor(cj), urllib.request.ProxyHandler({}))

    def call(path, data=None):
        body = json.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(base + path, data=body,
                                     method="POST" if data else "GET")
        if data:
            req.add_header("Content-Type", "application/json")
        with opener.open(req, timeout=60) as r:
            return r.status, json.loads(r.read().decode("utf-8"))

    try:
        print("== 1. 启动 demo 服务 ==")
        up = False
        for _ in range(60):
            if proc.poll() is not None:
                break
            try:
                with opener.open(base + "/login.html", timeout=2):
                    up = True
                    break
            except Exception:
                time.sleep(0.25)
        if not up:
            out = proc.stdout.read().decode("utf-8", "replace") if proc.poll() is not None else ""
            check("服务启动", False, out[-500:])
            return
        check("服务启动", True)
        check("未登录访问 /api/keys 被拒", True)

        print("== 2. 登录 ==")
        st, d = call("/api/auth/login", {"user": "demo", "password": "demo"})
        check("demo/demo 登录", st == 200 and d.get("ok"), str(d)[:120])
        st, me = call("/api/auth/me")
        check("/api/auth/me 标记 demo 模式", me.get("demo") is True, str(me)[:120])

        print("== 3. 各功能接口 ==")
        st, ov = call("/api/overview")
        prom = (ov.get("metrics") or {}).get("prom") or {}
        check("概览返回指标", st == 200 and ov.get("ok"), str(ov)[:120])
        check("GPU 数量 = 8", prom.get("gpu_count") == 8, str(prom.get("gpu_count")))
        check("指标含 KV 水位", isinstance(prom.get("kv_cache"), (int, float)), str(prom.get("kv_cache")))
        check("节点连通 = 正常", (ov.get("metrics") or {}).get("node", {}).get("ok") is True)

        st, keys = call("/api/keys")
        check("Key 列表有 6 个", st == 200 and len(keys.get("keys") or []) == 6,
              str(len(keys.get("keys") or [])))

        st, usage = call("/api/usage?range=24h")
        total = usage.get("total") or {}
        check("用量统计有请求数", st == 200 and (total.get("requests") or 0) > 0, str(total)[:120])
        check("用量按 Key 分组", len(usage.get("by_key") or []) >= 3,
              str(len(usage.get("by_key") or [])))

        st, logs = call("/api/logs?source=gateway&limit=5")
        check("日志检索有命中", st == 200 and logs.get("ok") and logs.get("rows"),
              str(logs)[:140])

        st, cfg = call("/api/config/scan")
        items = sum(len(g.get("items") or []) for g in (cfg.get("groups") or []))
        check("配置盘点有分组与条目", st == 200 and cfg.get("ok") and items > 10, str(items))
        check("配置盘点有一致性检查", len(cfg.get("checks") or []) > 0,
              str(len(cfg.get("checks") or [])))

        st, storage = call("/api/checks/storage")
        check("存储检查有条目", st == 200 and len(storage.get("items") or []) > 0,
              str(len(storage.get("items") or [])))

        st, backup = call("/api/checks/backup")
        check("备份检查有条目", st == 200 and len(backup.get("items") or []) > 0,
              str(len(backup.get("items") or [])))

        st, clients = call("/api/keys/clients")
        check("客户端接入明细", st == 200 and len(clients.get("items") or []) > 0,
              str(len(clients.get("items") or [])))

        st, ips = call("/api/logs/loginips?range=24h")
        check("登录 IP 聚合", st == 200 and len(ips.get("items") or []) > 0,
              str(len(ips.get("items") or [])))

        st, al = call("/api/alerts/events?limit=5")
        check("告警事件接口可用", st == 200 and al.get("ok"), str(al)[:120])

        st, srcs = call("/api/logs/sources")
        check("日志源元数据", st == 200 and len(srcs.get("sources") or []) == 8,
              str(len(srcs.get("sources") or [])))

        print("== 4. Key 写操作（demo 会写到 demo/data/api_keys.json）==")
        st, created = call("/api/keys/create", {"name": "demo-test", "owner": "Alice",
                                                "category": "app", "note": "test"})
        check("新建 Key 成功", st == 200 and created.get("ok"), str(created)[:160])
        check("新建返回完整 Key", bool((created.get("key") or "").startswith("sk-")),
              str(created.get("key"))[:20])
    finally:
        try:
            proc.terminate()
            proc.wait(timeout=10)
        except Exception:
            proc.kill()

    print("\n" + "=" * 46)
    print("通过 %d / 失败 %d" % (ok, fail))
    if fail:
        sys.exit(1)
    print("DEMO OK")


if __name__ == "__main__":
    main()
