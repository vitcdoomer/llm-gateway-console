# -*- coding: utf-8 -*-
"""Key 客户端接入明细：调 node 的 keyclients.py 聚合结果。

数据源是 nginx 访问日志，按 (key, UA 指纹, IP) 聚合，用于回答
「这个 Key 被哪几种客户端在什么 IP 上使用」。
"""
import json
import time

SCRIPT = "/opt/llm-gateway/keyclients.py"

KIND_LABEL = {
    "interface": "接口接入",
    "client": "客户端工具",
    "cli": "命令行",
    "unknown": "未知",
}


class KeyClients(object):
    def __init__(self, client, script=SCRIPT):
        self.client = client
        self.script = script
        self._cache = {"ts": 0, "days": 0, "data": None}
        self.last_error = ""

    def fetch(self, days=7, force=False, ttl=60):
        if (not force and self._cache["data"] is not None
                and self._cache["days"] == days
                and time.time() - self._cache["ts"] < ttl):
            return self._cache["data"]

        cmd = "python3 %s --days %d 2>/dev/null" % (self.script, days)
        try:
            out, err, code = self.client.exec(cmd, timeout=150)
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

        for it in data.get("items") or []:
            it["kind_label"] = KIND_LABEL.get(it.get("kind"), "未知")
        data["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        self.last_error = ""
        self._cache = {"ts": time.time(), "days": days, "data": data}
        return data
