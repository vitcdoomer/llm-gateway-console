# -*- coding: utf-8 -*-
"""本地校验服务器端日志检索器（不连 node，用合成日志）。"""
import importlib.util
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "logquery_server", os.path.join(HERE, "lib", "logquery_server.py"))
lq = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lq)

TMP = tempfile.mkdtemp(prefix="lq_")


def w(name, lines):
    p = os.path.join(TMP, name)
    with open(p, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return p


syslog = w("syslog", [
    "Nov 13 09:00:01 node systemd[1]: Started Session 1 of user root.",
    "Nov 13 09:05:00 node filebeat[407929]: 2026-11-13T09:05:00.1+0800#011INFO#011[publisher]#011retryer: send wait signal to consumer",
    "Nov 13 09:05:01 node filebeat[407929]: Connection to backoff(elasticsearch) established",
    "Nov 13 09:10:00 node kernel: [123.4] audit: type=1300 audit(1794540613.918:1981): comm=\"systemctl\" key=\"command_exec\"",
    "Nov 13 09:20:00 node CRON[123]: (root) CMD (run-parts /etc/cron.hourly)",
    "Nov 12 23:59:00 node sshd[1]: error: kex_exchange_identification: Connection closed",
])
auth = w("auth.log", [
    "Nov 13 10:00:24 node sshd[850130]: Accepted password for root from 203.0.113.18 port 60636 ssh2",
    "Nov 13 10:01:02 node sshd[850200]: Failed password for invalid user test from 1.2.3.4 port 5000 ssh2",
    "2026-11-13 10:00:24,833 fail2ban.filter         [2171607]: INFO    [sshd] Found 203.0.113.18 - 2026-11-13 10:00:24",
])
ngx = w("llm-gateway.access.log", [
    '127.0.0.1 - [13/Nov/2026:11:30:25 +0800] "POST /v1/chat/completions HTTP/1.1" 200 reqlen=246865 sent=220000 rt=7.811 urt=7.807 ua="Go-http-client/1.1" key=sk-redacted-0001',
    '198.51.100.1 - [13/Nov/2026:11:31:27 +0800] "GET /v1/cockpit/connection HTTP/1.1" 404 reqlen=205 sent=22 rt=0.003 urt=0.000 ua="Go-http-client/1.1" key=sk-redacted-0002',
])
ngerr = w("llm-gateway.error.log", [
    "2026/11/13 11:00:01 [warn] 2333676#2333676: *8387 a client request body is buffered",
    "2026/11/13 11:02:01 [error] 2333676#2333676: *8390 upstream timed out",
])
docker = w("c-json.log", [
    '{"log":"INFO:     127.0.0.1:39230 - \\"GET /metrics HTTP/1.1\\" 200 OK\\n","stream":"stdout","time":"2026-11-13T03:32:19.753161846Z"}',
    '{"log":"ERROR 11-13 11:30:00 engine.py:123] Engine core failed\\n","stream":"stderr","time":"2026-11-13T03:33:00.000000000Z"}',
])
audit = w("audit.log", [
    'type=SYSCALL msg=audit(1794540614.922:1982): arch=c000003e syscall=59 success=yes comm="systemctl" exe="/usr/bin/systemctl" key="command_exec"',
    'type=AVC msg=audit(1794540700.100:1990): avc:  denied  { read } for  comm="cat"',
])
metrics = w("metrics.jsonl", [
    '{"ts": 1794540760, "gpu_util": 12.5, "gpu_mem": 639928.0, "gpu_temp": 35.0, "gpu_power": 954.0, "running": 1, "waiting": 0, "kv": 3.2, "gen_tps": 0.0, "prompt_tps": 0.0, "qps": 0.1}',
])

lq.SOURCES["syslog"]["paths"] = [syslog]
lq.SOURCES["auth"]["paths"] = [auth]
lq.SOURCES["gateway"]["paths"] = [ngx]
lq.SOURCES["gateway_err"]["paths"] = [ngerr]
lq.SOURCES["container"]["paths"] = [docker]
lq.SOURCES["audit"]["paths"] = [audit]
lq.SOURCES["metrics"]["paths"] = [metrics]
lq.SOURCES["kernel"]["paths"] = [syslog]


def run(**kw):
    kw.setdefault("limit", 50)
    return lq.search(kw)


# 1. syslog 默认排除 filebeat
r = run(source="syslog", exclude="filebeat", since="2026-11-13 00:00:00")
print("syslog(hide filebeat):", len(r["rows"]), [x["program"] for x in r["rows"]])
assert len(r["rows"]) == 3, r["rows"]
assert all("filebeat" not in x["program"] for x in r["rows"])
assert r["rows"][0]["ts"].startswith("2026-11-13")

# 2. 不排除时 filebeat 的 WARN 能识别
r = run(source="syslog", since="2026-11-13 00:00:00")
lv = {x["program"]: x["level"] for x in r["rows"]}
print("syslog(all) levels:", lv)
assert lv.get("filebeat") in ("WARN", "INFO")

# 3. 今天之前的行被 since 过滤（11-12 23:59 那条）
assert all(x["ts"] >= "2026-11-13 00:00:00" for x in r["rows"]), [x["ts"] for x in r["rows"]]

# 4. 级别过滤
r = run(source="syslog", exclude="filebeat", since="2026-11-13 00:00:00", level="ERROR")
print("syslog ERROR:", [(x["program"], x["level"]) for x in r["rows"]])
assert all(x["level"] == "ERROR" for x in r["rows"])

# 5. 关键字
r = run(source="syslog", exclude="filebeat", q="cron")
assert len(r["rows"]) == 1 and r["rows"][0]["program"] == "CRON", r["rows"]

# 6. auth：sshd + fail2ban 两种格式
r = run(source="auth", since="2026-11-13 00:00:00")
print("auth:", [(x["program"], x["level"]) for x in r["rows"]])
assert {x["program"] for x in r["rows"]} == {"sshd", "fail2ban"}
assert any(x["level"] == "ERROR" for x in r["rows"])       # Failed password
assert any(x["level"] == "WARN" for x in r["rows"])        # fail2ban Found

# 7. gateway 结构化字段
r = run(source="gateway")
g = r["rows"][0]["extra"]
print("gateway extra:", g)
assert g["status"] == 404 and g["key"] == "sk-redacted-0002"
assert r["rows"][0]["level"] == "WARN"                     # 404
assert r["rows"][1]["level"] == "INFO"                     # 200

# 8. nginx error
r = run(source="gateway_err")
print("ngerr:", [(x["ts"], x["level"]) for x in r["rows"]])
assert [x["level"] for x in r["rows"]] == ["ERROR", "WARN"]  # desc

# 9. docker：UTC→本地 +8，ERROR 识别
r = run(source="container")
print("docker:", [(x["ts"], x["level"], x["msg"][:32]) for x in r["rows"]])
assert r["rows"][0]["ts"] == "2026-11-13 11:33:00", r["rows"][0]["ts"]
assert r["rows"][0]["level"] == "ERROR"

# 10. audit：epoch 转时间 + 级别
r = run(source="audit")
print("audit:", [(x["ts"], x["level"], x["program"]) for x in r["rows"]])
assert r["rows"][0]["program"].startswith("audit:AVC")
assert r["rows"][1]["extra"].get("key") == "command_exec"

# 11. metrics
r = run(source="metrics")
print("metrics:", r["rows"][0]["ts"], r["rows"][0]["msg"][:40])
assert r["rows"][0]["ts"].startswith("2026-11-13")

# 12. limit / order
r = run(source="syslog", exclude="filebeat", limit=2)
assert len(r["rows"]) == 2
r = run(source="syslog", exclude="filebeat", order="asc", limit=2)
assert len(r["rows"]) == 2

# 13. key_any：按指纹过滤（看板把「使用人」翻译成指纹后传进来）
r = run(source="gateway", key_any=["sk-redacted-0001"])
assert len(r["rows"]) == 1 and r["rows"][0]["extra"]["key"] == "sk-redacted-0001", r["rows"]
r = run(source="gateway", key_any=["sk-redacted-0002"])
assert len(r["rows"]) == 1 and r["rows"][0]["extra"]["key"] == "sk-redacted-0002"
# 与关键字是「或」关系
r = run(source="gateway", q="cockpit", key_any=["sk-redacted-0001"])
assert len(r["rows"]) == 2, [x["msg"] for x in r["rows"]]

# 14. 未知子模块
r = run(source="nope")
assert r.get("ok") == 0

print("\nALL OK")
