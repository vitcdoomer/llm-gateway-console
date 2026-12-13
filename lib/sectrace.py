# -*- coding: utf-8 -*-
"""登录审计：通过 SSH 调用 node 上的 sectrace.py 增量拉取登录事件。

设计说明：
- 增量与去重都在 node 侧完成（游标按 inode+offset），看板只负责消费
- 脚本输出单行 JSON，取最后一行解析（防止前面混入 Python 警告）
- 每次调用最多返回 5000 行内的事件，正常情况下每 60 秒只有个位数
"""
import json

SCRIPT = "/opt/llm-gateway/sectrace.py"


class SecTrace(object):
    def __init__(self, client, script=SCRIPT):
        self.client = client
        self.script = script
        self.last_error = ""

    def fetch(self, timeout=35):
        """拉取增量事件。

        返回 {"ok":bool, "events":[...], "first_run":bool, "rotated":bool, "scanned":int}
        失败时 ok=False，不抛异常（由调用方决定是否记录）。
        """
        cmd = "python3 %s 2>/dev/null" % self.script
        try:
            out, err, code = self.client.exec(cmd, timeout=timeout)
        except Exception as exc:
            self.last_error = "SSH 执行失败：%s" % str(exc)[:120]
            return {"ok": False, "events": [], "error": self.last_error}

        text = (out or "").strip()
        if not text:
            self.last_error = "sectrace 无输出（exit=%s，%s）" % (code, (err or "")[:80])
            return {"ok": False, "events": [], "error": self.last_error}

        line = text.splitlines()[-1]
        try:
            data = json.loads(line)
        except ValueError:
            self.last_error = "返回非 JSON：%s" % line[:120]
            return {"ok": False, "events": [], "error": self.last_error}

        if not data.get("ok"):
            self.last_error = str(data.get("error") or "unknown")[:120]
        else:
            self.last_error = ""
        data.setdefault("events", [])
        return data
