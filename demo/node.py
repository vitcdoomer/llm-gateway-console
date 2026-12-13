# -*- coding: utf-8 -*-
"""Demo mode backend.

`DemoNode` answers the same calls as `lib.node.NodeClient`, but instead of SSH
it runs the *real* server-side helper modules (`lib/*_server.py`) against the
synthetic files in `demo/logs`, or returns fixture text for the handful of
shell commands the console issues.

Consequence: the whole UI (keys, usage, log search, config inventory, storage &
backup checks, alerts) is exercised by the same code paths as production — with
no SSH, no node, no Prometheus.
"""
import base64
import contextlib
import io
import json
import os
import re
import sys
import time

from . import fixtures

DEMO_DIR = fixtures.DEMO_DIR

FAKE_FILES = {
    "/srv/llm-gateway/.env": fixtures.ENV_FILE,
    "/srv/llm-gateway/docker-compose.yml": fixtures.COMPOSE,
    "/etc/nginx/nginx.conf": "user www-data;\nworker_processes auto;\n",
    "/etc/nginx/sites-available/llm-gateway": fixtures.NGINX_SITE,
    "/etc/nginx/snippets/vllm_proxy.conf": fixtures.SNIPPET,
    "/etc/systemd/system/llm-gateway.service": fixtures.UNIT,
    "/etc/systemd/system/model-console.service": fixtures.UNIT,
    "/etc/ssh/sshd_config": fixtures.SSHD,
    "/etc/ssh/sshd_config.d/99-extra-port.conf": "Port 52222\n",
    "/etc/security/limits.conf": "root soft memlock unlimited\nroot hard memlock unlimited\n",
    "/etc/filebeat/filebeat.yml": "filebeat.inputs:\n  - type: log\n    paths: [/var/log/auth.log]\n",
    "/etc/docker/daemon.json": '{\n  "log-driver": "json-file",\n  "log-opts": {"max-size": "100m"}\n}\n',
    "/opt/llm-gateway/model-console.py": "# demo stub: authentication service\n",
    "/opt/llm-gateway/logquery.py": "# demo stub: log search helper\n",
    "/opt/llm-gateway/sectrace.py": "# demo stub: login audit helper\n",
    "/opt/llm-gateway/loginips.py": "# demo stub: login IP aggregation\n",
    "/opt/llm-gateway/configdump.py": "# demo stub: config inventory\n",
    "/opt/llm-gateway/filecheck.py": "# demo stub: storage/backup checks\n",
    "/opt/llm-gateway/metrics.jsonl": '{"time": "2026-12-14 09:00:00", "kv_cache": 0.42}\n',
}

DOCKER_INSPECT = [{
    "Id": "3f9c1a4d7b2e5c8a1b6d9e0f2a4c6b8d0e2f4a6c8b0d2e4f6a8c0b2d4e6f8a0c",
    "Name": "/llm-gateway",
    "State": {"Running": True, "Status": "running",
              "StartedAt": "2026-12-13T22:41:07.221000000Z"},
    "RestartCount": 0,
    "Config": {
        "Image": "vllm/vllm-openai:v0.8.5",
        "Cmd": ["--model", "/models/example-model", "--served-model-name", "example-model",
                "--port", "8001", "--tensor-parallel-size", "8",
                "--max-model-len", "32768", "--disable-log-requests"],
        "Env": ["MODEL=/models/example-model", "TP_SIZE=8", "VLLM_LOGGING_LEVEL=INFO"],
    },
    "HostConfig": {"NetworkMode": "host", "Memory": 0},
}]

SS_LISTEN = """\
State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process
LISTEN 0      4096   0.0.0.0:22            0.0.0.0:*     users:(("sshd",pid=812,fd=3))
LISTEN 0      4096   127.0.0.53%lo:53      0.0.0.0:*     users:(("systemd-resolve",pid=611,fd=13))
LISTEN 0      4096   0.0.0.0:8001          0.0.0.0:*     users:(("python3",pid=4242,fd=11))
LISTEN 0      4096   0.0.0.0:8081          0.0.0.0:*     users:(("nginx",pid=1043,fd=6))
LISTEN 0      4096   0.0.0.0:28164         0.0.0.0:*     users:(("nginx",pid=1043,fd=9))
LISTEN 0      4096   127.0.0.1:9090        0.0.0.0:*     users:(("prometheus",pid=2210,fd=7))
LISTEN 0      4096   127.0.0.1:3000        0.0.0.0:*     users:(("grafana",pid=2333,fd=8))
"""

DF = """\
Filesystem      Size  Used Avail Use% Mounted on
/dev/nvme0n1p2  438G  104G  312G  25% /
/dev/nvme1n1    7.0T  5.2T  1.6T  77% /srv
/dev/nvme0n1p1  511M   31M  481M   7% /boot
"""

SYSCTL = {
    "kernel.shmmax": "68719476736",
    "kernel.shmall": "16777216",
    "net.core.somaxconn": "4096",
    "fs.file-max": "2097152",
    "vm.swappiness": "10",
}


def _shell_response(cmd):
    c = cmd.strip()
    if c.startswith("docker inspect llm-gateway --format '{{json .Config.Cmd}}'"):
        return json.dumps(DOCKER_INSPECT[0]["Config"]["Cmd"])
    if c.startswith("docker inspect llm-gateway --format '{{json .Config.Env}}'"):
        return json.dumps(DOCKER_INSPECT[0]["Config"]["Env"])
    if c.startswith("docker inspect llm-gateway --format '{{.Config.Image}}'"):
        return DOCKER_INSPECT[0]["Config"]["Image"]
    if c.startswith("docker inspect llm-gateway"):
        return json.dumps(DOCKER_INSPECT)
    if c.startswith("ss -lntp"):
        return SS_LISTEN
    if c.startswith("docker --version"):
        return "Docker version 27.3.1, build ce12230\n"
    if c.startswith("nginx -v"):
        return "nginx version: nginx/1.24.0\n"
    if c.startswith("nginx -t"):
        return ("nginx: the configuration file /etc/nginx/nginx.conf syntax is ok\n"
                "nginx: configuration file /etc/nginx/nginx.conf test is successful\n")
    if c.startswith("df "):
        return DF
    if c.startswith("du "):
        return "0\n"
    if c.startswith("free "):
        return ("              total        used        free      shared  buff/cache   available\n"
                "Mem:         515396      128842      102400        1024      284154      380000\n")
    if c.startswith("nvidia-smi"):
        return "GPU 0-7: NVIDIA H20, 96GiB, 61C, 72% util\n"
    if c.startswith("lsblk"):
        return "nvme0n1 476.9G disk\nnvme1n1 7T disk\n"
    if c.startswith("systemctl"):
        return "active\n"
    if c.startswith("cat /etc/os-release"):
        return 'PRETTY_NAME="Ubuntu 24.04.1 LTS"\n'
    return ""


class _FakeStream(object):
    """exec_stream 的最小替身：用来让 full backup 优雅地报「demo 不支持」。"""

    def __init__(self):
        self.channel = self

    def read(self, *a):
        return b""

    def recv_exit_status(self):
        return 1


def _run_module_main(mod, argv, patch=None):
    """在进程内跑 *_server.py 的 main()，抓 stdout。"""
    patch and patch(mod)
    buf = io.StringIO()
    old_argv = sys.argv
    sys.argv = [getattr(mod, "__name__", "demo")] + list(argv)
    try:
        with contextlib.redirect_stdout(buf):
            mod.main()
    except SystemExit:
        pass
    finally:
        sys.argv = old_argv
    return buf.getvalue()


def _patch_logquery(mod):
    paths = {
        "gateway": [fixtures.log_path("access.log")],
        "gateway_err": [fixtures.log_path("error.log")],
        "auth": [fixtures.log_path("auth.log")],
        "syslog": [fixtures.log_path("syslog")],
        "kernel": [fixtures.log_path("kern.log")],
        "audit": [fixtures.log_path("audit.log")],
        "container": [fixtures.log_path("container.log")],
        "metrics": [fixtures.log_path("metrics.jsonl")],
    }
    for sid, src in mod.SOURCES.items():
        src["paths"] = paths.get(sid, src.get("paths") or [])


def _patch_keyclients(mod):
    mod.LOG_GLOB = fixtures.log_path("access.log")


def _patch_loginips(mod):
    mod.iter_files = lambda: iter([fixtures.log_path("auth.log")])


def _patch_sectrace(mod):
    fixtures.ensure()
    mod.LOG = fixtures.log_path("auth.log")
    mod.CURSOR = os.path.join(fixtures.DATA_DIR, "sectrace_cursor.json")
    os.makedirs(fixtures.DATA_DIR, exist_ok=True)


def _patch_configdump(mod):
    mod.read_text = lambda path, limit=400000: FAKE_FILES.get(path, "")
    mod.file_meta = lambda path: {
        "exists": path in FAKE_FILES,
        "size": len(FAKE_FILES.get(path, "")),
        "mtime": "2026-12-13 21:18:04" if path in FAKE_FILES else "",
    }
    mod.run = lambda cmd, timeout=20: _shell_response(cmd)
    mod.sysctl_val = lambda name: SYSCTL.get(name, "")
    mod.PRESET_DIR = os.path.join(fixtures.DATA_DIR, "presets")
    os.makedirs(mod.PRESET_DIR, exist_ok=True)


def _patch_filecheck(mod):
    mod.sh = lambda cmd, timeout=20: _shell_response(cmd)
    mod.read = lambda path, limit=200000: FAKE_FILES.get(path, "")
    mod.fsize = lambda path: len(FAKE_FILES.get(path, ""))
    mod.fmtime = lambda path: "2026-12-13 21:18:04" if path in FAKE_FILES else ""
    real_exists = os.path.exists

    class _Path(object):
        def exists(self, path):
            return True if path in FAKE_FILES else real_exists(path)

        def __getattr__(self, name):
            return getattr(os.path, name)

    class _Os(object):
        path = _Path()

        def __getattr__(self, name):
            return getattr(os, name)

    mod.os = _Os()


class DemoNode(object):
    """NodeClient 的离线替身。"""

    is_demo = True

    def __init__(self, host="demo", port=22, user="demo", password="", key_file="",
                 timeout=12, idle_reconnect=300):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.key_file = key_file
        fixtures.ensure()

    # ---------- 基础执行 ----------
    def close(self):
        pass

    def exec_stream(self, command, timeout=None):
        return _FakeStream()

    def exec(self, command, timeout=25):
        cmd = (command or "").strip()

        # keys.py：远端脚本 + base64 参数
        m = re.match(r"^echo (\S+) \| base64 -d \| python3 - (\S+)$", cmd)
        if m:
            return self._run_keys_script(m.group(2)), "", 0

        # 可读性与可用性探测
        if cmd.startswith("test -f "):
            return "yes\n", "", 0
        if cmd.startswith("echo __ok__"):
            return "__ok__\n", "", 0

        # 服务器端脚本
        if "configdump.py" in cmd:
            from lib import configdump_server as mod
            return _run_module_main(mod, [], _patch_configdump), "", 0
        if "configapply.py" in cmd:
            return json.dumps({"ok": True, "demo": True,
                               "note": "demo mode: nothing is written to disk"}), "", 0
        if "filecheck.py" in cmd:
            from lib import filecheck_server as mod
            mode = "backup" if "--mode backup" in cmd else "storage"
            return _run_module_main(mod, ["--mode", mode], _patch_filecheck), "", 0
        if "logquery.py" in cmd:
            from lib import logquery_server as mod
            mm = re.search(r"logquery\.py\s+([A-Za-z0-9+/=]+)", cmd)
            payload = mm.group(1) if mm else ""
            return _run_module_main(mod, [payload], _patch_logquery), "", 0
        if "keyclients.py" in cmd:
            from lib import keyclients_server as mod
            days = "7"
            mm = re.search(r"--days (\d+)", cmd)
            if mm:
                days = mm.group(1)
            return _run_module_main(mod, ["--days", days], _patch_keyclients), "", 0
        if "loginips.py" in cmd:
            from lib import loginips_server as mod
            hours = "24"
            mm = re.search(r"--hours (\d+)", cmd)
            if mm:
                hours = mm.group(1)
            return _run_module_main(mod, ["--hours", hours], _patch_loginips), "", 0
        if "sectrace.py" in cmd:
            from lib import sectrace_server as mod
            return _run_module_main(mod, [], _patch_sectrace), "", 0

        # 原语
        if cmd.startswith("base64 -w0 "):
            path = cmd.split(" ", 2)[2].strip().strip("'\"")
            return base64.b64encode(FAKE_FILES.get(path, "").encode("utf-8")).decode(), "", 0
        if cmd.startswith("cat "):
            path = cmd.split(" ", 1)[1].split(" 2>/dev/null")[0].strip().strip("'\"")
            if path.endswith("api_keys.json"):
                return json.dumps(fixtures.read_keys(), ensure_ascii=False), "", 0
            return FAKE_FILES.get(path, ""), "", 0
        if cmd.startswith("stat -c"):
            path = cmd.split()[-1].strip("'\"")
            content = FAKE_FILES.get(path, "")
            return ("%d %d" % (len(content), int(time.time()) - 3600)), "", 0
        if cmd.startswith("du -sb"):
            try:
                return str(os.path.getsize(fixtures.log_path("container.log"))), "", 0
            except OSError:
                return "0", "", 0
        if cmd.startswith("tail -n"):
            parts = cmd.split()
            path = parts[-1].strip("'\"")
            return self._read_local_log(path, int(parts[2])), "", 0

        return _shell_response(cmd), "", 0

    # ---------- 业务读取 ----------
    def read_json(self, path):
        if str(path).endswith("api_keys.json"):
            return fixtures.read_keys()
        text = FAKE_FILES.get(str(path), "")
        if not text:
            raise RuntimeError("demo: 未预置该文件 %s" % path)
        return json.loads(text)

    def tail_lines(self, path, lines=20000):
        return self._read_local_log(str(path), lines).splitlines()

    def read_logs(self, path, max_files=8, max_lines=200000):
        """返回合成访问日志（按时间升序，模拟 `ls -tr | zcat | tail`）。"""
        lines = self._read_local_log(fixtures.log_path("access.log"), max_lines).splitlines()
        return lines[-max_lines:]

    def stat_file(self, path):
        p = fixtures.log_path("access.log")
        try:
            return {"size": os.path.getsize(p), "mtime": int(os.path.getmtime(p))}
        except OSError:
            return None

    def healthy(self):
        return True, 3, ""

    # ---------- 内部 ----------
    def _read_local_log(self, path, limit):
        name = os.path.basename(path)
        real = fixtures.log_path(name)
        try:
            with io.open(real, encoding="utf-8", errors="replace") as f:
                lines = f.read().splitlines()
        except OSError:
            return ""
        return "\n".join(lines[-int(limit):])

    def _run_keys_script(self, params_b64):
        from lib import keys as K
        try:
            params = json.loads(base64.b64decode(params_b64).decode("utf-8"))
        except Exception:
            return json.dumps({"ok": False, "error": "demo: 参数无法解析"})
        params["path"] = fixtures.KEYS_PATH
        payload = base64.b64encode(
            json.dumps(params, ensure_ascii=False).encode("utf-8")).decode("ascii")
        buf = io.StringIO()
        old = sys.argv
        sys.argv = ["-", payload]
        try:
            with contextlib.redirect_stdout(buf):
                exec(compile(K.REMOTE_SCRIPT, "<demo-keys>", "exec"), {"__name__": "__main__"})
        except SystemExit:
            pass
        except Exception as exc:  # 让 Key 页给出可读错误而不是 500
            return json.dumps({"ok": False, "error": "demo: %s" % exc})
        finally:
            sys.argv = old
        return buf.getvalue()


# ---------------------------------------------------------------- 指标
def metrics():
    """假 Prometheus 采样，形状与 app.collect_metrics() 的 prom 段一致。"""
    now = time.time()
    wave = (now % 600) / 600.0
    gpus = 8
    util = [round(48 + 22 * ((wave + i * 0.11) % 1), 1) for i in range(gpus)]
    load = [round(35 + 30 * ((wave + i * 0.07) % 1), 1) for i in range(gpus)]
    mem = [round(62 + 9 * ((wave + i * 0.05) % 1), 1) for i in range(gpus)]
    return {
        "prom": {
            "gpu_count": gpus * 1.0,
            "gpu_temp_max": round(max(58 + 14 * wave, 60), 1),
            "gpu_temp_avg": round(56 + 10 * wave, 1),
            "gpu_power_sum": round(8 * (310 + 80 * wave), 1),
            "gpu_util_avg": round(sum(util) / gpus, 1),
            "gpu_mem_used": round(sum(mem) / gpus * 96e3, 1),
            "xid_total": 0.0,
            "kv_cache": round(0.28 + 0.45 * wave, 3),
            "req_running": float(int(2 + 7 * wave)),
            "req_waiting": float(int(3 * wave)),
            "ttft_count": float(int(12000 + 3000 * wave)),
            "prom_up": 7.0,
            "node_cpu_pct": round(22 + 26 * wave, 1),
            "node_mem_pct": round(41 + 8 * wave, 1),
            "node_disk_pct": 77.4,
            "node_load1": round(3.2 + 4 * wave, 2),
            "node_uptime_days": 41.3,
            "gpu_mem_copy_avg": round(sum(load) / gpus, 1),
            "gen_tps": round(480 + 260 * wave, 1),
            "prompt_tps": round(1500 + 600 * wave, 1),
            "ttft_p95": round(0.42 + 0.2 * wave, 3),
            "tpot_p95": round(0.031 + 0.008 * wave, 3),
            "queue_p95": round(0.02 + 0.05 * wave, 3),
            "kv_peak_6h": round(0.72 + 0.1 * wave, 3),
            "run_peak_6h": 9.0,
            "gpu_util_each": [{"gpu": str(i), "util": util[i]} for i in range(gpus)],
            "gpu_load_each": [{"gpu": str(i), "load": load[i]} for i in range(gpus)],
            "gpu_mem_each": [{"gpu": str(i), "pct": mem[i]} for i in range(gpus)],
        },
        "node": {"ok": True, "latency_ms": 3, "error": ""},
        "gateway": {"status": 200, "ms": 4},
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
