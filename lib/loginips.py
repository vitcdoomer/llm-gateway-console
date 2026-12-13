# -*- coding: utf-8 -*-
"""登录 IP 聚合查询：调用 node 的 loginips.py，按 IP 汇总登录情况。

与 sectrace 的区别：
    sectrace  → 增量采集，喂给告警，只关心"刚发生的事"
    loginips  → 全量聚合，供人查看"这个时间段谁从哪些 IP 登录过"
"""
import json

SCRIPT = "/opt/llm-gateway/loginips.py"

# 前端 range → 小时数（0 表示全部日志）
RANGE_HOURS = {
    "1h": 1, "6h": 6, "24h": 24, "3d": 72, "7d": 168, "all": 0,
}


class LoginIPs(object):
    def __init__(self, client, script=SCRIPT):
        self.client = client
        self.script = script
        self.last_error = ""

    def fetch(self, range_key="24h", timeout=45):
        hours = RANGE_HOURS.get(range_key)
        if hours is None:
            # today：按当前时刻距 0 点的小时数 + 1，避免跨天漏算
            import time as _t
            hours = int(_t.localtime().tm_hour) + 1
        cmd = "python3 %s --hours %d 2>/dev/null" % (self.script, hours)
        try:
            out, err, code = self.client.exec(cmd, timeout=timeout)
        except Exception as exc:
            self.last_error = "SSH 执行失败：%s" % str(exc)[:120]
            return {"ok": False, "error": self.last_error, "items": []}

        text = (out or "").strip()
        if not text:
            self.last_error = "无输出（exit=%s）%s" % (code, (err or "")[:80])
            return {"ok": False, "error": self.last_error, "items": []}

        try:
            data = json.loads(text.splitlines()[-1])
        except ValueError:
            self.last_error = "返回非 JSON：%s" % text[:120]
            return {"ok": False, "error": self.last_error, "items": []}

        self.last_error = "" if data.get("ok") else str(data.get("error") or "")
        data.setdefault("items", [])
        data["range"] = range_key
        return data
