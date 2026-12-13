# -*- coding: utf-8 -*-
"""日志审计：调用 node 上的 logquery.py 做检索。

原始日志留在服务器上，只把命中行（≤ limit 条）传回来；
时间格式差异（syslog 无年份、docker 用 UTC、audit 用 epoch）全部在服务器端处理。
"""
import base64
import json

SCRIPT = "/opt/llm-gateway/logquery.py"

# 子模块元数据（与 logquery.py 的 SOURCES 保持一致，前端直接用）
SOURCES = [
    {"id": "gateway", "name": "网关访问",
     "desc": "模型 API 调用明细：使用人 / 应用、IP、路径、状态码、耗时、Key、UA",
     "cols": "gateway"},
    {"id": "gateway_err", "name": "网关错误",
     "desc": "nginx error_log：请求体缓冲、上游超时等", "cols": "plain"},
    {"id": "auth", "name": "登录审计",
     "desc": "sshd 登录成功/失败、sudo、fail2ban 命中", "cols": "plain"},
    {"id": "syslog", "name": "系统日志",
     "desc": "rsyslog 汇总（默认隐藏 filebeat 噪音）", "cols": "plain",
     "default_exclude": "filebeat"},
    {"id": "kernel", "name": "内核日志",
     "desc": "kern.log：硬件、驱动、OOM、网络栈", "cols": "plain"},
    {"id": "audit", "name": "auditd 审计",
     "desc": "命令执行、文件访问、AVC 拒绝", "cols": "plain"},
    {"id": "container", "name": "容器日志",
     "desc": "vLLM 容器 stdout/stderr", "cols": "plain"},
    {"id": "metrics", "name": "运行指标",
     "desc": "控制台每 60 秒的 GPU/请求快照", "cols": "plain"},
]

SOURCE_IDS = {s["id"] for s in SOURCES}


class LogError(Exception):
    pass


class LogSearcher:
    def __init__(self, client, script=SCRIPT):
        self.client = client
        self.script = script

    def available(self):
        out, _err, code = self.client.exec("test -f %s && echo yes" % self.script,
                                           timeout=10)
        return code == 0 and "yes" in out

    def install_hint(self):
        return ("服务器端检索脚本未部署：%s\n"
                "请执行 deploy/deploy_logquery.py 上传。" % self.script)

    def search(self, source, since="", until="", q="", exclude="",
               level="", limit=300, order="desc", files=None, max_bytes=None,
               byte_scale=1, key_any=None):
        if source not in SOURCE_IDS:
            raise LogError("未知子模块：%s" % source)
        req = {
            "source": source, "since": since, "until": until,
            "q": q[:120], "exclude": exclude[:60], "level": level,
            "limit": int(limit), "order": order, "byte_scale": float(byte_scale),
        }
        if key_any:
            req["key_any"] = list(key_any)[:50]
        if files:
            req["files"] = int(files)
        if max_bytes:
            req["max_bytes"] = int(max_bytes)

        payload = base64.b64encode(
            json.dumps(req, ensure_ascii=False).encode("utf-8")).decode("ascii")
        cmd = "python3 %s %s 2>/dev/null" % (self.script, payload)
        # 服务器端自带 deadline，SSH 超时留出余量
        out, err, code = self.client.exec(cmd, timeout=90)
        text = (out or "").strip()
        if not text:
            raise LogError("检索无返回（exit=%s）：%s"
                           % (code, (err or "").strip()[:200] or "脚本可能未部署"))
        try:
            data = json.loads(text)
        except ValueError:
            raise LogError("返回非 JSON：%s" % text[:200])
        if not data.get("ok"):
            raise LogError(data.get("error") or "检索失败")
        return data

    def sizes(self):
        """各子模块日志的当前大小，用于界面提示与「是不是真有数据」。"""
        out = {}
        for sid, path in (("gateway", "/var/log/nginx/llm-gateway.access.log"),
                          ("gateway_err", "/var/log/nginx/llm-gateway.error.log"),
                          ("auth", "/var/log/auth.log"),
                          ("syslog", "/var/log/syslog"),
                          ("kernel", "/var/log/kern.log"),
                          ("audit", "/var/log/audit/audit.log"),
                          ("metrics", "/opt/llm-gateway/metrics.jsonl")):
            try:
                o, _e, c = self.client.exec(
                    "stat -c %%s %s 2>/dev/null" % path, timeout=8)
                out[sid] = int(o.strip()) if c == 0 and o.strip().isdigit() else 0
            except Exception:
                out[sid] = 0
        try:
            o, _e, c = self.client.exec(
                "du -sb /var/lib/docker/containers/*/*-json.log 2>/dev/null "
                "| awk '{s+=$1} END {print s+0}'", timeout=10)
            out["container"] = int(o.strip()) if c == 0 and o.strip().isdigit() else 0
        except Exception:
            out["container"] = 0
        return out
