# -*- coding: utf-8 -*-
"""Demo mode fixtures.

Everything in this module is synthetic: API keys, access logs, auth logs,
fake nginx/systemd/docker config dumps, fake Prometheus samples. Nothing here
touches a real machine and nothing here is real data.
"""
import datetime
import io
import json
import os
import random

DEMO_DIR = os.path.dirname(os.path.abspath(__file__))
LOG_DIR = os.path.join(DEMO_DIR, "logs")
DATA_DIR = os.path.join(DEMO_DIR, "data")
KEYS_PATH = os.path.join(DATA_DIR, "api_keys.json")

# ---------------------------------------------------------------- API keys
# 前 11 位是 nginx 记录的指纹，日志与 Key 清单靠它对应
SEED_KEYS = [
    {"key": "sk-demo-a01-" + "0" * 28, "name": "chat-web", "owner": "Alice",
     "category": "app", "note": "客服问答前端", "enabled": True,
     "created_at": "2026-11-02 09:12:44"},
    {"key": "sk-demo-a02-" + "0" * 28, "name": "batch-summary", "owner": "Bob",
     "category": "app", "note": "日报摘要批处理", "enabled": True,
     "created_at": "2026-11-05 14:03:10"},
    {"key": "sk-demo-p01-" + "0" * 28, "name": "alice-laptop", "owner": "Alice",
     "category": "personal", "note": "本地调试", "enabled": True,
     "created_at": "2026-11-07 10:22:31"},
    {"key": "sk-demo-p02-" + "0" * 28, "name": "carol-notebook", "owner": "Carol",
     "category": "personal", "note": "数据分析", "enabled": True,
     "created_at": "2026-11-09 16:41:02"},
    {"key": "sk-demo-p03-" + "0" * 28, "name": "dave-cli", "owner": "Dave",
     "category": "personal", "note": "命令行试用", "enabled": False,
     "created_at": "2026-11-11 08:05:19"},
    {"key": "sk-demo-s01-" + "0" * 28, "name": "loadtest", "owner": "Ops",
     "category": "app", "note": "压测用，平时禁用", "enabled": False,
     "created_at": "2026-11-12 20:11:00"},
]

# 指纹（key[:11]）→ 展示信息
KEY_META = {k["key"][:11]: k for k in SEED_KEYS}

CLIENTS = [
    ("openai-python/1.51.0", "interface"),
    ("python-httpx/0.27.2", "interface"),
    ("Go-http-client/1.1", "interface"),
    ("curl/8.5.0", "cli"),
    ("open-webui/0.4.6", "client"),
    ("lobe-chat/1.22.0", "client"),
]

PATHS = ["/v1/chat/completions", "/v1/chat/completions", "/v1/chat/completions",
         "/v1/embeddings", "/v1/models", "/health"]


def _ip(i):
    # 明确是内网地址（10/8），只出现在演示数据里
    return "10.%d.%d.%d" % (20 + (i % 4), 30 + (i % 7), 10 + (i % 200))


def _rand_dt(rnd, max_days=7):
    """过去 max_days 天内、且不晚于「2 分钟前」的一个随机时刻。"""
    now = datetime.datetime.now()
    span = max_days * 24 * 60 - 2
    return now - datetime.timedelta(minutes=rnd.randrange(2, max(3, span)))


def _nfs_ts(d):
    return d.strftime("%d/%b/%Y:%H:%M:%S +0800")


def _syslog_ts(d):
    return d.strftime("%b %d %H:%M:%S")


def access_lines():
    """~2400 行 nginx 访问日志：6 成落在最近 48 小时，其余铺满 7 天。"""
    rnd = random.Random(20261214)
    out = []
    for i in range(2400):
            d = _rand_dt(rnd, 2 if i % 10 < 6 else 7)
            key = rnd.choice(SEED_KEYS)["key"][:11]
            ua, _kind = rnd.choice(CLIENTS)
            path = rnd.choice(PATHS)
            status = 200 if rnd.random() < 0.9 else rnd.choice([400, 429, 500])
            rt = round(rnd.uniform(0.05, 4.0) if status == 200 else rnd.uniform(0.01, 0.4), 3)
            reqlen = rnd.randrange(180, 40000)
            sent = rnd.randrange(0, 6000) if status == 200 else rnd.randrange(80, 400)
            out.append(
                '%s - [%s] "%s %s HTTP/1.1" %d reqlen=%d sent=%d rt=%.3f urt=%.3f ua="%s" key=%s'
                % (_ip(rnd.randrange(500)), _nfs_ts(d),
                   "POST" if path != "/health" else "GET", path,
                   status, reqlen, sent, rt, rt * 0.98, ua, key))
    return out


def error_lines():
    rnd = random.Random(7)
    out = []
    for i in range(40):
        d = _rand_dt(rnd)
        msg = rnd.choice([
            "upstream timed out (110: Connection timed out) while reading response header",
            "client intended to send too large body: 268435456 bytes",
            "no live upstreams while connecting to upstream",
        ])
        out.append("%s [error] 1043#1043: *%d %s, client: %s, server: _, request: \"POST /v1/chat/completions HTTP/1.1\""
                   % (d.strftime("%Y/%m/%d %H:%M:%S"), 9000 + i, msg, _ip(i)))
    return out


def auth_lines():
    rnd = random.Random(11)
    out = []
    users = ["ops", "root", "deploy"]
    for i in range(120):
        d = _rand_dt(rnd)
        ip = _ip(rnd.randrange(40))
        ts = _syslog_ts(d)
        r = rnd.random()
        if r < 0.55:
            out.append("%s gateway-node sshd[%d]: Accepted publickey for %s from %s port %d ssh2"
                       % (ts, 3100 + i, rnd.choice(users), ip, 40000 + i))
        elif r < 0.85:
            out.append("%s gateway-node sshd[%d]: Failed password for invalid user admin from %s port %d ssh2"
                       % (ts, 3100 + i, ip, 42000 + i))
        elif r < 0.95:
            out.append("%s gateway-node sshd[%d]: Invalid user test from %s port %d"
                       % (ts, 3100 + i, ip, 43000 + i))
        else:
            out.append("%s gateway-node fail2ban.actions[812]: NOTICE  [sshd] Ban %s" % (ts, ip))
    out.sort()
    return out


def syslog_lines():
    rnd = random.Random(13)
    out = []
    for i in range(160):
        d = _rand_dt(rnd, 3)
        msg = rnd.choice([
            "systemd[1]: Started Session %d of user ops." % (100 + i),
            "CRON[%d]: (root) CMD (run-parts /etc/cron.hourly)" % (2000 + i),
            "systemd[1]: llm-gateway.service: Scheduled restart job, restart counter is at 1.",
            "dockerd[1042]: time=\"%s\" level=info msg=\"Container health_status: healthy\"" % _syslog_ts(d),
            "kernel: [%d.123] br0: port 2(veth9a) entered forwarding state" % (10000 + i),
        ])
        out.append("%s gateway-node %s" % (_syslog_ts(d), msg))
    out.sort()
    return out


def kern_lines():
    rnd = random.Random(17)
    out = []
    for i in range(60):
        d = _rand_dt(rnd, 3)
        out.append("%s gateway-node kernel: [%d.774] nvidia-nvswitch: XID 79 GPU has fallen off the bus (demo sample)"
                   % (_syslog_ts(d), 50000 + i * 13))
    return out


def audit_lines():
    rnd = random.Random(19)
    out = []
    for i in range(50):
        d = _rand_dt(rnd, 3)
        st = int(d.timestamp())
        out.append('type=SYSCALL msg=audit(%d.%03d:%d): arch=c000003e syscall=59 success=yes exit=0 '
                   'comm="systemctl" exe="/usr/bin/systemctl" key="command_exec"'
                   % (st, i * 7 % 1000, 700 + i))
    out.append('type=AVC msg=audit(%d.001:999): avc:  denied  { write } for  pid=4242 comm="nginx" '
               'name="access.log" dev="dm-2" ino=131074 scontext=system_u:system_r:httpd_t:s0' % int(datetime.datetime.now().timestamp()))
    return out


def container_lines():
    rnd = random.Random(23)
    out = []
    for i in range(80):
        d = _rand_dt(rnd, 2)
        ts = d.strftime("%Y-%m-%dT%H:%M:%S.000000000Z")
        msg = rnd.choice([
            "INFO %s engine.py:212] Added request chatcmpl-%04x." % (ts, i),
            "INFO:     %s:52130 - \"POST /v1/chat/completions HTTP/1.1\" 200 OK" % _ip(i),
            "WARNING %s scheduler.py:118] Preemption triggered: KV cache usage 0.93" % ts,
            "ERROR %s engine.py:390] ValueError: prompt is too long (8192 > 4096)" % ts,
        ])
        out.append(json.dumps({"log": msg, "stream": "stdout", "time": ts}, ensure_ascii=False))
    return out


def metrics_lines():
    rnd = random.Random(29)
    out = []
    for i in range(120):
        d = datetime.datetime.now() - datetime.timedelta(minutes=(120 - i) * 5)
        out.append(json.dumps({
            "time": d.strftime("%Y-%m-%d %H:%M:%S"),
            "gpu": [round(rnd.uniform(35, 78), 1) for _ in range(8)],
            "kv_cache": round(rnd.uniform(0.05, 0.88), 3),
            "req_running": rnd.randrange(0, 12),
            "req_waiting": rnd.randrange(0, 3),
        }, ensure_ascii=False))
    return out


FILES = {
    "access.log": access_lines,
    "error.log": error_lines,
    "auth.log": auth_lines,
    "syslog": syslog_lines,
    "kern.log": kern_lines,
    "audit.log": audit_lines,
    "container.log": container_lines,
    "metrics.jsonl": metrics_lines,
}


def ensure():
    """幂等生成演示数据（日志 + api_keys.json）。"""
    os.makedirs(LOG_DIR, exist_ok=True)
    os.makedirs(DATA_DIR, exist_ok=True)
    for name, builder in FILES.items():
        path = os.path.join(LOG_DIR, name)
        if not os.path.exists(path) or os.path.getsize(path) == 0:
            with io.open(path, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(builder()) + "\n")
    if not os.path.exists(KEYS_PATH):
        with io.open(KEYS_PATH, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"keys": SEED_KEYS}, f, ensure_ascii=False, indent=2)
    return {"logs": LOG_DIR, "data": DATA_DIR, "keys": KEYS_PATH}


def log_path(name):
    ensure()
    return os.path.join(LOG_DIR, name)


def read_keys():
    ensure()
    with io.open(KEYS_PATH, encoding="utf-8") as f:
        return json.load(f)


# ---------------------------------------------------------------- 假配置文件
NGINX_SITE = """\
upstream llm_backend {
    server 127.0.0.1:8001;
    keepalive 64;
}

server {
    listen 8081;
    server_name _;
    client_max_body_size 200m;

    access_log /var/log/nginx/llm-gateway.access.log gateway;
    error_log  /var/log/nginx/llm-gateway.error.log warn;

    location /v1/ {
        proxy_pass http://llm_backend;
        proxy_http_version 1.1;
        proxy_set_header Host $host;
        proxy_read_timeout 600s;
        proxy_buffering off;
    }

    location /health {
        proxy_pass http://llm_backend/health;
    }
}
"""

ENV_FILE = """\
MODEL=/srv/models/example-model
SERVED_MODEL_NAME=example-model
TP_SIZE=8
MAX_MODEL_LEN=32768
GPU_MEMORY_UTILIZATION=0.90
MAX_NUM_SEQS=128
ENABLE_PREFIX_CACHING=1
DISABLE_LOG_REQUESTS=1
"""

COMPOSE = """\
services:
  llm-gateway:
    image: vllm/vllm-openai:v0.8.5
    container_name: llm-gateway
    network_mode: host
    restart: unless-stopped
    volumes:
      - /srv/models:/models:ro
    command: ["--model", "/models/example-model", "--port", "8001"]
"""

SNIPPET = """\
proxy_buffering off;
proxy_request_buffering off;
proxy_read_timeout 600s;
proxy_send_timeout 600s;
"""

UNIT = """\
[Unit]
Description=LLM gateway (vLLM) container
After=docker.service
Requires=docker.service

[Service]
Restart=always
ExecStart=/usr/bin/docker compose -f /srv/llm-gateway/docker-compose.yml up
ExecStop=/usr/bin/docker compose -f /srv/llm-gateway/docker-compose.yml down

[Install]
WantedBy=multi-user.target
"""

SSHD = """\
Port 52222
PermitRootLogin prohibit-password
PasswordAuthentication no
PubkeyAuthentication yes
"""
