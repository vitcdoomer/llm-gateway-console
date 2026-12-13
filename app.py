# -*- coding: utf-8 -*-
"""LLM 网关控制台 —— 主服务

单文件 HTTP 服务，仅依赖 Python 标准库 + paramiko。
- 数据来自 203.0.113.10（SSH 只读）与 127.0.0.1:9090（Prometheus）
- Grafana 通过同机 iframe 嵌入（需 allow_embedding=true）
- 登录页 + Cookie 会话，同时保留 Basic Auth 供脚本调用
"""
import base64
import datetime
import json
import mimetypes
import os
import re
import socket
import socketserver
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from lib.node import NodeClient, NodeError          # noqa: E402
from lib.keys import KeyManager                     # noqa: E402
from lib import usage as usage_mod                  # noqa: E402
from lib import alerts as alert_mod                 # noqa: E402
from lib import auth as auth_mod                    # noqa: E402
from lib import logs as logs_mod                    # noqa: E402
from lib import configs as cfg_mod
from lib.alert_store import EventStore
from lib.alert_collector import AlertCollector
from lib.sectrace import SecTrace
from lib.loginips import LoginIPs
from lib.checks import FileChecks
from lib.keyclients import KeyClients
from lib.fullbackup import FullBackup
from lib.scheduler import Scheduler                  # noqa: E402

CONFIG_PATH = os.environ.get("DASHBOARD_CONFIG", os.path.join(BASE_DIR, "config.json"))
STATIC_DIR = os.path.join(BASE_DIR, "static")
DATA_DIR = os.path.join(BASE_DIR, "data")
SYNC_QUEUE = os.path.join(DATA_DIR, "sync_queue.json")
USERS_PATH = os.path.join(DATA_DIR, "users.json")
SESSIONS_PATH = os.path.join(DATA_DIR, "sessions.json")
LAST_SEEN_PATH = os.path.join(DATA_DIR, "key_last_seen.json")

# --demo：不连任何机器，用 demo/ 里的合成数据跑通全部界面（详见 README）
DEMO = False

# 使用统计的可选时间范围：key -> (显示名, 小时数)，0 表示全部
USAGE_RANGES = {
    "today": ("今天", 0),
    "1h": ("最近 1 小时", 1),
    "6h": ("最近 6 小时", 6),
    "24h": ("最近 24 小时", 24),
    "3d": ("最近 3 天", 72),
    "7d": ("最近 7 天", 168),
    "all": ("全部日志", 0),
}
USAGE_CATS = {"all": "全部", "personal": "个人使用", "app": "应用接入"}

# 不同时间范围需要读几个日志文件（.log + 轮转），够用即可，避免每次都拉全量
RANGE_FILES = {"today": 3, "1h": 2, "6h": 2, "24h": 3, "3d": 5, "7d": 8, "all": 8}

# 每个 Key 迷你趋势图的时间桶宽度（秒）：统一约 24 个点，太长会挤成一条线
RANGE_BUCKET = {"today": 3600, "1h": 300, "6h": 1800, "24h": 3600,
                "3d": 10800, "7d": 86400, "all": 86400}

COOKIE_NAME = "node_sess"
VERSION = "3.3.9"


# ------------------------------------------------------------------ 配置
def load_config():
    # utf-8-sig: tolerate the UTF-8 BOM that Windows Notepad / PowerShell writes
    with open(CONFIG_PATH, "r", encoding="utf-8-sig") as f:
        return json.load(f)


def resolve_password(g):
    """优先从独立凭据文件读密码，避免把口令写进 config.json。"""
    pf = (g.get("password_file") or "").strip()
    if pf:
        path = pf if os.path.isabs(pf) else os.path.join(BASE_DIR, pf.replace("/", os.sep))
        try:
            with open(path, "r", encoding="utf-8") as f:
                val = f.read().strip()
            if val:
                return val
        except Exception:
            pass
    return g.get("password", "") or ""


class Ctx:
    """全局上下文：配置、客户端、缓存。"""

    def __init__(self):
        self.lock = threading.RLock()
        self.config = load_config()
        self.config_mtime = self._mtime()
        g = self.config.get("node", {})
        if DEMO:
            from demo.node import DemoNode
            self.client = DemoNode(host=g.get("host", "demo"))
        else:
            self.client = NodeClient(
                host=g.get("host", "203.0.113.10"),
                port=int(g.get("port", 22)),
                user=g.get("user", "root"),
                password=resolve_password(g),
                key_file=g.get("key_file", ""),
            )
        self.keymgr = KeyManager(self.client, g.get("api_keys_path", "/srv/llm-gateway/api_keys.json"))
        self.logs = logs_mod.LogSearcher(self.client)
        self.cfgs = cfg_mod.ConfigScanner(self.client)
        self.access_log = g.get("access_log", "/var/log/nginx/llm-gateway.access.log")
        self._cache = {}
        self.engine = alert_mod.RuleEngine(
            (self.config.get("alert") or {}).get("rules") or [],
            os.path.join(DATA_DIR, "alert_state.json"),
        )

        # 告警事件存储与采集器（采集器在 main 里启动）
        self.alert_store = EventStore(os.path.join(DATA_DIR, "alerts"))
        self.sectrace = SecTrace(self.client)
        self.loginips = LoginIPs(self.client)
        self.keyclients = KeyClients(self.client)
        self.checks = FileChecks(
            self.client,
            backup_conf=self.config.get("backup") or {},
        )
        self.fullbackup = FullBackup(
            self.client, self.checks,
            os.path.join(DATA_DIR, "fullbackup_state.json"),
        )
        self.scheduler = Scheduler(
            self.checks, self.fullbackup,
            self.config.get("schedule") or {},
            os.path.join(DATA_DIR, "schedule_state.json"),
        )
        self.collector = None

        # 认证：用户表 + 会话表 + 失败限速
        d_auth = (self.config.get("dashboard") or {}).get("auth") or {}
        os.makedirs(DATA_DIR, exist_ok=True)
        self.users = auth_mod.UserStore(
            USERS_PATH,
            default_user=d_auth.get("user") or "admin",
            default_password=d_auth.get("password") or "",
        )
        self.sessions = auth_mod.SessionStore(SESSIONS_PATH)
        self.guard = auth_mod.LoginGuard()

    def _mtime(self):
        try:
            return os.path.getmtime(CONFIG_PATH)
        except OSError:
            return 0

    def maybe_reload(self):
        m = self._mtime()
        if m and m != self.config_mtime:
            with self.lock:
                try:
                    self.config = load_config()
                    self.config_mtime = m
                    self.engine.rules = (self.config.get("alert") or {}).get("rules") or []
                except Exception:
                    pass

    def cache_get(self, key, ttl=20):
        with self.lock:
            item = self._cache.get(key)
            if item and (time.time() - item[0]) < ttl:
                return item[1]
        return None

    def cache_set(self, key, value):
        with self.lock:
            self._cache[key] = (time.time(), value)

    def cache_clear(self):
        with self.lock:
            self._cache.clear()


CTX = None  # type: Ctx


# ------------------------------------------------------------------ Prometheus
PROM_QUERIES = {
    "gpu_count": 'count(DCGM_FI_DEV_GPU_TEMP)',
    "gpu_temp_max": 'max(DCGM_FI_DEV_GPU_TEMP)',
    "gpu_temp_avg": 'avg(DCGM_FI_DEV_GPU_TEMP)',
    "gpu_power_sum": 'sum(DCGM_FI_DEV_POWER_USAGE)',
    "gpu_util_avg": 'avg(DCGM_FI_DEV_GPU_UTIL)',
    "gpu_mem_used": 'sum(DCGM_FI_DEV_FB_USED)',
    "xid_total": 'sum(DCGM_FI_DEV_XID_ERRORS)',
    "kv_cache": 'vllm:kv_cache_usage_perc',
    "req_running": 'vllm:num_requests_running',
    "req_waiting": 'vllm:num_requests_waiting',
    "ttft_count": 'vllm:time_to_first_token_seconds_count',
    "prom_up": 'count(up == 1)',
    # ---- 资源类（探针：验证 node_exporter 是否可查）----
    "node_cpu_pct": '100 - avg(irate(node_cpu_seconds_total{mode="idle"}[5m])) * 100',
    "node_mem_pct": '(1 - node_memory_MemAvailable_bytes / node_memory_MemTotal_bytes) * 100',
    "node_disk_pct": 'max((1 - node_filesystem_avail_bytes{fstype!~"tmpfs|overlay|squashfs"} / node_filesystem_size_bytes{fstype!~"tmpfs|overlay|squashfs"}) * 100)',
    "node_load1": 'node_load1',
    "node_uptime_days": '(time() - node_boot_time_seconds) / 86400',
    # ---- 真实负载（DCGM_FI_DEV_GPU_UTIL 不可信：只要 kernel 在跑就是 100%）----
    # MEM_COPY_UTIL 反映显存带宽占用，vLLM 推理时与真实算力负载相关性最高
    "gpu_mem_copy_avg": 'avg(DCGM_FI_DEV_MEM_COPY_UTIL)',
    "gen_tps": 'rate(vllm:generation_tokens_total[1m])',
    "prompt_tps": 'rate(vllm:prompt_tokens_total[1m])',
    "ttft_p95": 'histogram_quantile(0.95, rate(vllm:time_to_first_token_seconds_bucket[5m]))',
    "tpot_p95": 'histogram_quantile(0.95, rate(vllm:request_time_per_output_token_seconds_bucket[5m]))',
    "queue_p95": 'histogram_quantile(0.95, rate(vllm:request_queue_time_seconds_bucket[5m]))',
    # 峰值兜底：空闲时瞬时 KV 会降到 0，用 6 小时峰值仍可估算并发上限
    "kv_peak_6h": 'max_over_time(vllm:kv_cache_usage_perc[6h])',
    "run_peak_6h": 'max_over_time(vllm:num_requests_running[6h])',
}


def prom_query(base, expr):
    url = "%s/api/v1/query?%s" % (base, urllib.parse.urlencode({"query": expr}))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=8) as r:
        js = json.loads(r.read().decode("utf-8", "replace"))
    res = (js.get("data") or {}).get("result") or []
    if not res:
        return None
    try:
        return float(res[0]["value"][1])
    except Exception:
        return None


def prom_query_vector(base, expr):
    """返回 [(labels, value), ...]。

    用于多序列指标（如每张 GPU 的利用率）：prom_query 只取第一条，
    而这里要把 8 条都拿出来。
    """
    url = "%s/api/v1/query?%s" % (base, urllib.parse.urlencode({"query": expr}))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(url, timeout=8) as r:
        js = json.loads(r.read().decode("utf-8", "replace"))
    out = []
    for item in (js.get("data") or {}).get("result") or []:
        try:
            out.append((item.get("metric") or {}, float(item["value"][1])))
        except Exception:
            continue
    return out


def collect_metrics():
    """汇总一次全量指标，供概览与告警使用。"""
    cached = CTX.cache_get("metrics", ttl=15)
    if cached is not None:
        return cached

    if DEMO:
        from demo import node as demo_node
        out = demo_node.metrics()
        CTX.cache_set("metrics", out)
        return out

    cfg = CTX.config
    prom = (cfg.get("prometheus") or {}).get("url", "http://127.0.0.1:9090")
    out = {"time": time.strftime("%Y-%m-%d %H:%M:%S"), "prom": {}, "node": {}}

    for name, expr in PROM_QUERIES.items():
        try:
            out["prom"][name] = prom_query(prom, expr)
        except Exception:
            out["prom"][name] = None

    # 每卡利用率：多序列，单独走 vector 查询
    try:
        vec = prom_query_vector(prom, "DCGM_FI_DEV_GPU_UTIL")
        each = []
        for labels, val in vec:
            g = str(labels.get("gpu", "") or "")
            each.append({"gpu": g, "util": round(val, 1)})
        each.sort(key=lambda x: int(x["gpu"]) if x["gpu"].isdigit() else 99)
        out["prom"]["gpu_util_each"] = each
    except Exception:
        out["prom"]["gpu_util_each"] = []

    # 每卡真实负载（显存带宽），替代误导的 GPU_UTIL
    try:
        vec = prom_query_vector(prom, "DCGM_FI_DEV_MEM_COPY_UTIL")
        lite = []
        for labels, val in vec:
            g = str(labels.get("gpu", "") or "")
            lite.append({"gpu": g, "load": round(val, 1)})
        lite.sort(key=lambda x: int(x["gpu"]) if x["gpu"].isdigit() else 99)
        out["prom"]["gpu_load_each"] = lite
    except Exception:
        out["prom"]["gpu_load_each"] = []

    # 每卡显存使用率
    try:
        used = {str(l.get("gpu", "")): v
                for l, v in prom_query_vector(prom, "DCGM_FI_DEV_FB_USED")}
        free = {str(l.get("gpu", "")): v
                for l, v in prom_query_vector(prom, "DCGM_FI_DEV_FB_FREE")}
        mem = []
        for g in sorted(used, key=lambda x: int(x) if x.isdigit() else 99):
            u, f = used.get(g, 0), free.get(g, 0)
            pct = (u / (u + f) * 100) if (u + f) else 0
            mem.append({"gpu": g, "pct": round(pct, 1)})
        out["prom"]["gpu_mem_each"] = mem
    except Exception:
        out["prom"]["gpu_mem_each"] = []

    ok, ms, err = CTX.client.healthy()
    out["node"] = {"ok": ok, "latency_ms": ms, "error": err}

    # 业务健康
    try:
        gw = (cfg.get("node") or {}).get("gateway", "http://203.0.113.10:28164")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        t0 = time.time()
        with opener.open(gw + "/health", timeout=6) as r:
            out["gateway"] = {"status": r.status, "ms": int((time.time() - t0) * 1000)}
    except Exception as exc:
        out["gateway"] = {"status": 0, "error": str(exc)[:120]}

    CTX.cache_set("metrics", out)
    return out


def collect_runtime():
    """概览用运行态摘要：只取容器状态、关键端口、命令行。

    配置盘点要走 SSH（1-3 秒），因此单独缓存 5 分钟；
    概览页只读缓存，首次调用会慢一次，之后秒回。
    """
    cached = CTX.cache_get("ovruntime", ttl=300)
    if cached is not None:
        return cached
    try:
        raw = CTX.cfgs.raw()
    except Exception as exc:
        out = {"ok": False, "error": "%s: %s" % (type(exc).__name__, str(exc)[:160])}
        CTX.cache_set("ovruntime", out)
        return out

    rt = raw.get("runtime") or {}
    cont = rt.get("container") or {}
    listen = rt.get("listen") or []
    cmd = rt.get("cmd") or []

    served = []
    for i, tok in enumerate(cmd):
        if tok == "--served-model-name":
            for nxt in cmd[i + 1:]:
                if nxt.startswith("--"):
                    break
                served.append(nxt)
            break

    ports = [{"port": p.get("port"), "svc": p.get("key"), "addr": p.get("addr") or ""}
             for p in listen if p.get("key")]

    out = {
        "ok": True,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
        "container": {
            "running": bool(cont.get("running")),
            "status": cont.get("status") or "",
            "started_at": cont.get("started_at") or "",
            "restart_count": cont.get("restart_count"),
            "image": cont.get("image") or "",
            "host_network": bool(cont.get("host_network")),
        },
        "served": served,
        "docker": (rt.get("docker") or "").replace("Docker version ", "").split(",")[0],
        "nginx": (rt.get("nginx_version") or "").replace("nginx version: ", "").strip(),
        "ports": ports,
        "port_total": len(listen),
        "cmd": " ".join(cmd)[:600],
    }
    CTX.cache_set("ovruntime", out)
    return out

def flat_metrics():
    """把 collect_metrics 的结果压成「指标名 -> 数值」的扁平字典，供规则引擎使用。"""
    m = collect_metrics()
    flat = {}
    for k, v in (m.get("prom") or {}).items():
        if v is not None:
            flat[k] = v
    flat["node_ok"] = 1 if (m.get("node") or {}).get("ok") else 0
    return flat


# ------------------------------------------------------------------ 业务聚合
def _load_last_seen():
    """读取 Key 指纹 -> 历史最晚使用时间。

    日志会轮转，轮转后老记录消失，最后使用时间会"倒退"。这里记历史最大值兜住。
    """
    try:
        with open(LAST_SEEN_PATH, "r", encoding="utf-8") as f:
            d = json.load(f)
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def _save_last_seen(hist):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = LAST_SEEN_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(hist, f, ensure_ascii=False, indent=1)
        os.replace(tmp, LAST_SEEN_PATH)
    except Exception:
        pass


def load_key_data(force=False):
    """读取 Key 列表与指纹映射，合并日志中的真实使用时间。

    `api_keys.json` 的 last_used 由 console 在鉴权时更新，落盘不稳定（实测多个 Key
    明明在调用却一直是空）。这里以 nginx 访问日志为准，并叠加历史最大值：
    日志里出现过就取最近一次请求时间，日志已轮转掉的取本地留存，
    只有从未见过才回退到 last_used。
    """
    cached = None if force else CTX.cache_get("keys", ttl=30)
    if cached is not None:
        return cached

    listing = CTX.keymgr.list()
    keys = listing.get("keys", [])
    try:
        fp_map = CTX.keymgr.fingerprint_map()
    except Exception:
        fp_map = {}

    # 日志中的使用情况：指纹 -> {last, requests, ok, fail}
    seen = {}
    try:
        agg = load_usage(force=force, range_key="24h")
        for it in agg.get("by_key") or []:
            fp = (it.get("key") or "").strip()
            if fp and fp not in ("-", "null"):
                seen[fp] = it
    except Exception:
        pass

    hist = _load_last_seen()
    hist_dirty = False
    live_fps = set()

    for k in keys:
        fp = k.get("key_fp") or ""
        if fp:
            live_fps.add(fp)
        info = seen.get(fp)
        log_last = (info or {}).get("last") or ""
        stored = (k.get("last_used") or "").strip()
        kept = hist.get(fp, "")

        if log_last:
            k["source"] = "log"
        elif kept:
            k["source"] = "hist"
        elif stored:
            k["source"] = "json"
        else:
            k["source"] = ""

        best = max(x for x in (log_last, kept, stored) if x) if any((log_last, kept, stored)) else ""
        k["last_active"] = best
        k["log_requests"] = int((info or {}).get("requests") or 0)

        if best and best > kept:
            hist[fp] = best
            hist_dirty = True

    # 清理已删除 Key 的残留，避免文件无限增长
    for fp in [x for x in hist if x not in live_fps]:
        del hist[fp]
        hist_dirty = True
    if hist_dirty:
        _save_last_seen(hist)

    enabled = sum(1 for k in keys if k.get("enabled"))
    used = sum(1 for k in keys if (k.get("last_active") or "").strip())

    # 按分类汇总，供前端 tab 显示
    cats = {}
    for name in ("personal", "app"):
        sub = [k for k in keys if (k.get("category") or "app") == name]
        cats[name] = {
            "count": len(sub),
            "enabled": sum(1 for k in sub if k.get("enabled")),
            "used": sum(1 for k in sub if (k.get("last_active") or "").strip()),
        }

    data = {
        "keys": keys,
        "count": len(keys),
        "enabled": enabled,
        "disabled": len(keys) - enabled,
        "used": used,
        "unused": len(keys) - used,
        "categories": cats,
        "fp_map": fp_map,
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    CTX.cache_set("keys", data)
    return data


def _raw_log_lines(force=False, max_files=8):
    """读取最近 N 个日志文件（含轮转），按文件数分别缓存 120 秒。

    单文件约 250-400KB；读 3 个约 700KB / 0.5 秒，读 8 个约 2MB / 1.5 秒。
    按范围只取需要的文件数，避免查 1 小时也去拉全量。
    """
    cap = int((CTX.config.get("node") or {}).get("log_files", 8))
    n = max(1, min(int(max_files), cap))
    ck = "loglines:%d" % n
    cached = None if force else CTX.cache_get(ck, ttl=120)
    if cached is not None:
        return cached
    lines = CTX.client.read_logs(CTX.access_log, max_files=n)
    CTX.cache_set(ck, lines)
    return lines


def load_usage(force=False, range_key="24h", cat="all", lines=None):
    """按时间范围与分类聚合日志。

    range_key: USAGE_RANGES 的键（1h / 6h / 24h / 3d / 7d / all）
    cat:       all / personal / app
    """
    if range_key not in USAGE_RANGES:
        range_key = "24h"
    if cat not in USAGE_CATS:
        cat = "all"

    ck = "usage:%s:%s" % (range_key, cat)
    cached = None if force else CTX.cache_get(ck, ttl=30)
    if cached is not None:
        return cached

    raw = _raw_log_lines(force=force, max_files=RANGE_FILES.get(range_key, 8))

    # 直接取指纹映射：不能再调 load_key_data，否则两者互相递归
    try:
        fp_map = CTX.keymgr.fingerprint_map()
    except Exception:
        fp_map = {}
    try:
        cat_map = CTX.keymgr.category_map()
    except Exception:
        cat_map = {}

    label, hours = USAGE_RANGES[range_key]
    now = datetime.datetime.now()
    if range_key == "today":
        # 今天的全部：从当天 00:00 到现在
        since = now.strftime("%Y-%m-%d 00:00:00")
    elif hours > 0:
        since = (now - datetime.timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    else:
        since = ""

    agg = usage_mod.aggregate(raw, key_names=fp_map, key_cats=cat_map,
                              since=since or None,
                              cat=None if cat == "all" else cat,
                              bucket_step=RANGE_BUCKET.get(range_key, 3600),
                              until=now.strftime("%Y-%m-%d %H:%M:%S"))
    agg["scanned_lines"] = len(raw)
    agg["range"] = range_key
    agg["range_label"] = label
    agg["since"] = since
    agg["cat"] = cat
    agg["cat_label"] = USAGE_CATS[cat]
    agg["time"] = time.strftime("%Y-%m-%d %H:%M:%S")

    # 以 Key 清单为基准补齐：没有流量的 Key 也必须出现（requests=0），
    # 否则「使用统计」只显示有调用的那几个人，看不出谁一直没在用。
    if fp_map:
        present = {b.get("key") for b in (agg.get("by_key") or [])}
        sample = (agg.get("by_key") or [{}])[0] if agg.get("by_key") else {}
        n_series = len(sample.get("series") or []) or len(agg.get("trend") or []) or 24
        for fp, nm in fp_map.items():
            if fp in present:
                continue
            kcat = cat_map.get(fp, "app")
            if cat != "all" and kcat != cat:
                continue
            agg.setdefault("by_key", []).append({
                "key": fp,
                "name": nm,
                "category": kcat,
                "requests": 0, "ok": 0, "fail": 0,
                "tx_bytes": 0, "rx_bytes": 0,
                "last": "", "first": "",
                "avg_rt": 0, "p50_rt": 0, "p90_rt": 0, "p95_rt": 0, "p99_rt": 0,
                "max_rt": 0, "fail_rate": 0,
                "series": [0] * n_series,
                "series_fail": [0] * n_series,
                "by_status": {},
                "by_class": {"2xx": 0, "3xx": 0, "4xx": 0, "5xx": 0},
                "by_method": {}, "by_uri": {}, "by_ip": {}, "top_ua": {},
                "avg_reqlen": 0, "avg_sent": 0, "max_reqlen": 0,
                "slow": 0, "big": 0,
                "hour_hist": [0] * 24,
                "recent": [],
            })
        # 有流量的按请求数降序在前，未使用的按名称排在后
        agg["by_key"].sort(key=lambda x: (-(x.get("requests") or 0), x.get("name") or ""))
        agg["active_keys"] = sum(1 for b in agg["by_key"] if (b.get("requests") or 0) > 0)
        agg["total_keys"] = len(agg["by_key"])

    # 日志实际覆盖范围，让界面能说明数据边界
    times = [x["hour"] for x in agg.get("by_day") or []]
    agg["covered"] = {"from": times[0] if times else "", "to": times[-1] if times else ""}
    CTX.cache_set(ck, agg)
    return agg


# ------------------------------------------------------------------ 日志审计
def key_index(force=False):
    """指纹 -> {owner,name,category,enabled}，供日志审计标注「是谁在调」。

    比 load_key_data() 轻：只读 api_keys.json，不做日志聚合。缓存 60 秒。
    """
    cached = None if force else CTX.cache_get("keyidx", ttl=60)
    if cached is not None:
        return cached
    try:
        idx = CTX.keymgr.fingerprint_detail()
    except Exception:
        idx = {}
    if idx:
        CTX.cache_set("keyidx", idx)
    return idx


def log_window(range_key, frm="", to=""):
    """把「范围按钮」或「自定义起止」换算成 since/until 字符串。

    自定义优先：只要 from/to 有任意一个，就忽略 range。
    """
    now = datetime.datetime.now()

    def norm(v):
        v = (v or "").strip().replace("T", " ")
        if not v:
            return ""
        if len(v) == 16:          # datetime-local 的 'YYYY-MM-DDTHH:MM'
            v += ":00"
        return v

    if frm or to:
        since, until = norm(frm), norm(to)
        return since, until, "自定义 %s ~ %s" % (since or "最早", until or "现在")

    range_key = range_key if range_key in USAGE_RANGES else "today"
    label, hours = USAGE_RANGES[range_key]
    if range_key == "today":
        since = now.strftime("%Y-%m-%d 00:00:00")
    elif hours > 0:
        since = (now - datetime.timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
    else:
        since = ""
    until = now.strftime("%Y-%m-%d %H:%M:%S") if since else ""
    return since, until, label


# ------------------------------------------------------------------ 同步队列
def load_queue():
    try:
        with open(SYNC_QUEUE, "r", encoding="utf-8") as f:
            q = json.load(f)
        return q if isinstance(q, list) else []
    except Exception:
        return []


def save_queue(q):
    try:
        os.makedirs(DATA_DIR, exist_ok=True)
        tmp = SYNC_QUEUE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(q, f, ensure_ascii=False, indent=1)
        os.replace(tmp, SYNC_QUEUE)
    except Exception:
        pass


def queue_add(action, name, owner="", key="", old_key="", category=""):
    """记录一次待导出的变更（外部脚本可用 /api/sync/pending 拉取）。

    old_key 用于定位原记录（删除/重置时 key 会变）。
    """
    with CTX.lock:
        q = load_queue()
        q.append({
            "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
            "action": action,
            "name": name,
            "owner": owner,
            "key": key,
            "old_key": old_key,
            "category": category,
            "synced": False,
        })
        save_queue(q)


# ------------------------------------------------------------------ HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "LLMGatewayConsole/" + VERSION
    protocol_version = "HTTP/1.1"

    # ---------- 工具 ----------
    def log_message(self, fmt, *args):
        sys.stderr.write("[%s] %s\n" % (time.strftime("%H:%M:%S"), fmt % args))

    def _send(self, obj, code=200, headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (headers or []):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _err(self, msg, code=500):
        self._send({"ok": False, "error": str(msg)[:500]}, code)

    def _client_ip(self):
        return (self.client_address or ("", 0))[0]

    def _cookie_token(self):
        raw = self.headers.get("Cookie") or ""
        for part in raw.split(";"):
            k, _, v = part.strip().partition("=")
            if k == COOKIE_NAME:
                return v.strip()
        return ""

    def _session_user(self):
        """从 Cookie 会话取用户，顺带续期。"""
        tok = self._cookie_token()
        if not tok:
            return None
        it = CTX.sessions.get(tok, renew=True)
        if not it:
            return None
        rec = CTX.users.get(it.get("user") or "")
        if not rec or not rec.get("enabled", True):
            CTX.sessions.drop(tok)
            return None
        return it.get("user")

    def _basic_user(self):
        """Basic Auth 通道，供同步脚本/部署脚本使用。"""
        hdr = self.headers.get("Authorization") or ""
        if not hdr.startswith("Basic "):
            return None
        try:
            raw = base64.b64decode(hdr[6:]).decode("utf-8", "replace")
            u, _, p = raw.partition(":")
        except Exception:
            return None
        ok, _, rec = CTX.users.check(u, p)
        return u if ok else None

    def _current_user(self):
        return self._session_user() or self._basic_user()

    def _auth_ok(self):
        if not CTX.users.users:
            return True                      # 未配置任何用户时不拦截
        return self._current_user() is not None

    def _is_admin(self):
        u = self._current_user()
        if not u:
            return False
        rec = CTX.users.get(u) or {}
        return rec.get("role") == "admin" and rec.get("enabled", True)

    def _role(self):
        """当前用户角色：admin / viewer / group / ''（未登录）。"""
        u = self._current_user()
        if not u:
            return ""
        rec = CTX.users.get(u) or {}
        if not rec.get("enabled", True):
            return ""
        return rec.get("role") or ""

    def _is_group(self):
        """只读用户：只能看应用接入相关内容，看不到网关访问日志。"""
        return self._role() == "group"

    def _deny(self, msg="未登录或会话已过期"):
        self._send({"ok": False, "error": msg, "need_login": True}, 401)

    @staticmethod
    def _cookie_header(token, max_age):
        return ("Set-Cookie",
                "%s=%s; Path=/; Max-Age=%d; HttpOnly; SameSite=Lax"
                % (COOKIE_NAME, token, max_age))

    @staticmethod
    def _cookie_clear():
        return ("Set-Cookie",
                "%s=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax" % COOKIE_NAME)

    def _read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n <= 0:
            return {}
        raw = self.rfile.read(n)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def _static(self, rel):
        rel = rel.lstrip("/") or "index.html"
        if ".." in rel:
            return self._err("bad path", 400)
        path = os.path.join(STATIC_DIR, rel.replace("/", os.sep))
        if not os.path.isfile(path):
            return self._err("not found: " + rel, 404)
        ctype, _ = mimetypes.guess_type(path)
        ctype = ctype or "application/octet-stream"
        if ctype.startswith("text/") or ctype in ("application/javascript", "application/json"):
            ctype += "; charset=utf-8"
        with open(path, "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location):
        self.send_response(302)
        self.send_header("Location", location)
        self.send_header("Content-Length", "0")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()

    # ---------- 路由 ----------
    def do_GET(self):
        u = urllib.parse.urlparse(self.path)
        p = u.path

        try:
            if p in ("/login", "/login.html"):
                return self._static("login.html")
            if p.startswith("/static/"):
                return self._static(p[len("/static/"):])
            if p == "/favicon.ico":
                return self._err("no favicon", 404)

            if p == "/" or p == "/index.html":
                if not self._auth_ok():
                    return self._redirect("/login")
                return self._static("index.html")

            if p.startswith("/api/"):
                if p == "/api/auth/login":
                    return self._err("请使用 POST 登录", 405)
                if not self._auth_ok():
                    return self._deny()
                return self._api_get(p, u)

            return self._err("not found", 404)
        except Exception as exc:
            traceback.print_exc()
            return self._err("%s: %s" % (type(exc).__name__, exc), 500)

    def do_POST(self):
        u = urllib.parse.urlparse(self.path)
        p = u.path
        try:
            if p.startswith("/api/"):
                if p == "/api/auth/login":
                    return self._api_login(self._read_json())
                if not self._auth_ok():
                    return self._deny()
                return self._api_post(p, self._read_json())
            return self._err("not found", 404)
        except Exception as exc:
            traceback.print_exc()
            return self._err("%s: %s" % (type(exc).__name__, exc), 500)

    # ---------- 登录 ----------
    def _api_login(self, body):
        """免鉴权：校验用户名密码，成功后下发 Cookie。"""
        user = (body.get("user") or "").strip()
        pwd = body.get("password") or ""
        ip = self._client_ip()

        left = CTX.guard.blocked(user, ip)
        if left > 0:
            return self._send({"ok": False,
                               "error": "登录失败次数过多，请 %d 秒后再试" % left}, 429)

        ok, reason, rec = CTX.users.check(user, pwd)
        if not ok:
            CTX.guard.fail(user, ip)
            return self._send({"ok": False, "error": reason}, 401)

        CTX.guard.reset(user, ip)
        CTX.users.touch_login(user)
        tok = CTX.sessions.create(user, ip)
        return self._send(
            {"ok": True, "user": user, "role": rec.get("role", "admin"),
             "must_change": bool(rec.get("must_change", False))},
            200, [self._cookie_header(tok, auth_mod.SESSION_TTL)],
        )

    def _api_get(self, p, u):
        CTX.maybe_reload()

        if p == "/api/config/scan":
            return self._api_config_scan()

        if p == "/api/logs/sources":
            return self._api_log_sources()

        if p == "/api/logs/loginips":
            qs = urllib.parse.parse_qs(u.query or "")
            rk = (qs.get("range") or ["24h"])[0]
            data = CTX.loginips.fetch(rk)
            data["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
            return self._send(data)

        if p == "/api/logs":
            return self._api_logs(u)

        if p == "/api/auth/me":
            cur = self._current_user() or ""
            rec = CTX.users.get(cur) or {}
            return self._send({
                "ok": True,
                "user": cur,
                "role": rec.get("role", ""),
                "must_change": bool(rec.get("must_change", False)),
                "is_admin": rec.get("role") == "admin",
                "last_login": rec.get("last_login", ""),
                "version": VERSION,
                "demo": DEMO,
            })

        if p == "/api/users":
            if not self._is_admin():
                return self._err("只有管理员可以查看用户", 403)
            return self._send({
                "ok": True,
                "users": CTX.users.listing(),
                "current": self._current_user() or "",
                "min_password_len": auth_mod.MIN_PW_LEN,
            })

        if p == "/api/health":
            ok, ms, err = CTX.client.healthy()
            return self._send({
                "ok": True, "version": VERSION,
                "node": {"ok": ok, "latency_ms": ms, "error": err},
                "demo": DEMO,
                "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            })

        if p == "/api/checks/fullbackup/status":
            st = CTX.fullbackup.status()
            st["schedule"] = CTX.scheduler.status()
            return self._send({"ok": True, **st})

        if p == "/api/keys/clients":
            qs = urllib.parse.parse_qs(u.query or "")
            days = (qs.get("days") or ["7"])[0]
            force = (qs.get("force") or ["0"])[0] == "1"
            try:
                days = max(1, min(int(days), 30))
            except ValueError:
                days = 7
            return self._send(CTX.keyclients.fetch(days, force=force))

        if p == "/api/checks/storage":
            return self._send(CTX.checks.storage())

        if p == "/api/checks/backup":
            return self._send(CTX.checks.backup())

        if p == "/api/overview/runtime":
            return self._send(collect_runtime())

        if p == "/api/overview":
            m = collect_metrics()
            try:
                kd = load_key_data()
                klist = kd.get("keys") or []
                personal = sum(1 for k in klist if k.get("category") == "personal")
                key_part = {"count": kd["count"], "enabled": kd["enabled"],
                            "used": kd["used"], "unused": kd["unused"],
                            "personal": personal, "app": kd["count"] - personal}
            except Exception as exc:
                key_part = {"error": str(exc)[:150]}
            try:
                us = load_usage()
                usage_part = dict(us["total"])
                # 概览页需要趋势与状态码分布（固定看最近 24 小时）
                usage_part["by_hour"] = us.get("by_hour") or []
                usage_part["by_status"] = us.get("by_status") or {}
                usage_part["range"] = us.get("range")
                usage_part["range_label"] = us.get("range_label")
            except Exception as exc:
                usage_part = {"error": str(exc)[:150]}

            # 容量估算：用 KV 水位线性外推并发上限。
            # 这是量级参考，不是承诺值——真实上限还受请求长度分布影响。
            prom = m.get("prom") or {}
            kv = prom.get("kv_cache") or 0
            running = prom.get("req_running") or 0
            gpu_util = prom.get("gpu_util_avg") or 0
            kv_peak = prom.get("kv_peak_6h") or 0
            run_peak = prom.get("run_peak_6h") or 0

            # 并发上限：优先用瞬时值；空闲（KV < 1%）时回落到 6 小时峰值，
            # 保证没流量时也能给出有意义的参考值，而不是显示 "--"。
            if kv and kv > 0.01:
                est_max = int(running / kv)
                est_basis = "instant"
            elif kv_peak and kv_peak > 0.01:
                est_max = int(run_peak / kv_peak)
                est_basis = "peak6h"
            else:
                est_max = 0
                est_basis = "unknown"

            reqs = (usage_part or {}).get("requests") or 0
            kcnt = key_part.get("count") or 0
            # 真实负载：三个维度取最大，替代不可信的 DCGM GPU_UTIL。
            #   显存维度 → KV 块水位
            #   并发维度 → 当前 running 占估算上限的比例
            #   算力维度 → 显存带宽占用（vLLM 推理时与真实算力负载相关性最高）
            memcopy = prom.get("gpu_mem_copy_avg") or 0
            conc_pct = (int(running) / est_max * 100) if est_max else 0
            real_load = max(kv * 100, conc_pct, memcopy)
            capacity = {
                "kv_pct": round(kv * 100, 1),
                "running": int(running),
                "memcopy_pct": round(memcopy, 1),
                "conc_pct": round(conc_pct, 1),
                "real_load": round(real_load, 1),
                "dcgm_util": gpu_util,          # 仅作参考，语义是「有 kernel 在跑」
                "est_max_concurrency": est_max,
                "est_basis": est_basis,         # instant=按瞬时KV / peak6h=按6小时峰值
                "kv_peak_6h": round(kv_peak * 100, 1),
                "run_peak_6h": int(run_peak),
                "headroom": max(0, est_max - int(running)),
                "avg_req_per_key": round(reqs / kcnt, 0) if kcnt else 0,
                "gen_tps": prom.get("gen_tps"),
                "prompt_tps": prom.get("prompt_tps"),
                # 吞吐上限 = 并发上限 × 单请求出字速度。
                # 不能用「当前吞吐 ÷ KV 水位」——KV 低时会把上限算成几万 tok/s，
                # 真实瓶颈是 TPOT（每字耗时），并发 × 1/TPOT 才是量级正确的上限。
                "est_max_tps": (round(est_max / prom["tpot_p95"], 0)
                                if est_max and prom.get("tpot_p95") else 0),
                "ttft_p95": prom.get("ttft_p95"),
                "tpot_p95": prom.get("tpot_p95"),
                # 用真实负载判定瓶颈，不再用 100% 的 DCGM 值
                "gpu_bottleneck": real_load >= 85,
            }
            return self._send({"ok": True, "metrics": m, "keys": key_part,
                               "usage": usage_part, "capacity": capacity})

        if p == "/api/keys":
            force = "force=1" in (u.query or "")
            data = load_key_data(force=force)
            # 只读用户只看应用接入，个人 Key 一律不下发
            if self._is_group():
                ks = [k for k in (data.get("keys") or [])
                      if k.get("category") == "app"]
                data = dict(data)
                data["keys"] = ks
                data["count"] = len(ks)
                data["enabled"] = sum(1 for k in ks if k.get("enabled"))
                data["used"] = sum(1 for k in ks if (k.get("log_requests") or 0) > 0)
                data["unused"] = max(0, data["count"] - data["used"])
                data["scoped"] = "app"
            return self._send({"ok": True, **data})

        if p == "/api/usage":
            qs = urllib.parse.parse_qs(u.query or "")
            force = (qs.get("force") or ["0"])[0] == "1"
            range_key = (qs.get("range") or ["today"])[0]
            cat = (qs.get("cat") or ["all"])[0]
            # 只读用户强制只看应用接入，忽略前端传入的 cat
            if self._is_group():
                cat = "app"
            return self._send({"ok": True,
                               **load_usage(force=force, range_key=range_key, cat=cat)})

        if p == "/api/alerts":
            cfg = CTX.config.get("alert") or {}
            return self._send({
                "ok": True,
                "rules": cfg.get("rules") or [],
                "smtp": {k: v for k, v in (cfg.get("smtp") or {}).items() if k != "password"},
                "webhook": {k: v for k, v in (cfg.get("webhook") or {}).items()},
                "channels": {
                    "smtp_enabled": bool((cfg.get("smtp") or {}).get("enabled")),
                    "webhook_enabled": bool((cfg.get("webhook") or {}).get("enabled")),
                },
            })

        if p == "/api/alerts/events":
            qs = urllib.parse.parse_qs(u.query or "")

            def _q(name, default=""):
                return (qs.get(name) or [default])[0]

            today = datetime.date.today().strftime("%Y-%m-%d")
            default_from = today + " 00:00:00"
            default_to = today + " 23:59:59"
            start = _q("from") or default_from
            end = _q("to") or default_to
            # 非法时间参数回落到默认区间，避免静默返回空结果误导使用者
            if not re.match(r"^\d{4}-\d{2}-\d{2}", start):
                start = default_from
            if not re.match(r"^\d{4}-\d{2}-\d{2}", end):
                end = default_to
            try:
                limit = int(_q("limit", "200"))
            except ValueError:
                limit = 200
            if limit <= 0:
                limit = 200
            try:
                offset = int(_q("offset", "0"))
            except ValueError:
                offset = 0
            if offset < 0:
                offset = 0
            rows, total = CTX.alert_store.query(
                start=start, end=end,
                level=_q("level", "all"), etype=_q("type", "all"),
                status=_q("status", "all"), keyword=_q("q", ""),
                limit=limit, offset=offset)
            # 合并人工处理记录（单独文件存储，不动 append-only 的事件日志）
            proc = {}
            try:
                with open(os.path.join(DATA_DIR, "alert_process.json"), encoding="utf-8") as f:
                    proc = json.load(f) or {}
            except Exception:
                proc = {}
            for r in rows:
                rec = proc.get(r.get("id") or "")
                if rec:
                    r["process"] = rec.get("process") or ""
                    r["process_ts"] = rec.get("ts") or ""
                    # 人工标记「已处理」，与采集器自动恢复（status=resolved）区分开
                    r["process_resolved"] = bool(rec.get("resolved"))
            return self._send({"ok": True, "rows": rows, "total": total,
                               "from": start, "to": end, "offset": offset,
                               "limit": limit})

        if p == "/api/alerts/stats":
            qs = urllib.parse.parse_qs(u.query or "")

            def _q2(name, default=""):
                return (qs.get(name) or [default])[0]

            today = datetime.date.today().strftime("%Y-%m-%d")
            start = _q2("from") or (today + " 00:00:00")
            end = _q2("to") or (today + " 23:59:59")
            st = CTX.alert_store.stats(start=start, end=end)
            st["collector"] = CTX.collector.status() if CTX.collector else {}
            st["from"] = start
            st["to"] = end
            return self._send({"ok": True, **st})

        if p == "/api/sync/pending":
            try:
                raw = CTX.keymgr.raw_keys()
            except Exception as exc:
                return self._err(str(exc), 500)
            # 补上最后使用时间，供同步脚本判断「已使用 / 未使用」
            try:
                meta = {x.get("name"): x for x in (load_key_data().get("keys") or [])}
            except Exception:
                meta = {}
            q = load_queue()
            pending = []
            for i, it in enumerate(q):
                if not it.get("synced"):
                    pending.append({
                        "index": i,
                        "ts": it.get("ts", ""),
                        "action": it.get("action", ""),
                        "name": it.get("name", ""),
                        "owner": it.get("owner", ""),
                        "key": it.get("key", ""),
                        "old_key": it.get("old_key", ""),
                        "category": it.get("category", ""),
                    })
            return self._send({
                "ok": True,
                "pending": pending,
                "keys": [{
                    "name": k.get("name", ""),
                    "owner": k.get("owner", ""),
                    "key": k.get("key", ""),
                    "category": k.get("category") or "app",
                    "enabled": bool(k.get("enabled", True)),
                    "created": k.get("created", ""),
                    "last_used": k.get("last_used", ""),
                    "last_active": (meta.get(k.get("name")) or {}).get("last_active", ""),
                } for k in raw],
                "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            })

        if p == "/api/config/public":
            cfg = CTX.config
            return self._send({
                "ok": True,
                "grafana": cfg.get("grafana") or {},
                "dashboards": cfg.get("dashboards") or [],
                "version": VERSION,
            })

        return self._err("unknown api: " + p, 404)

    # ---------- 配置中心（只读） ----------
    def _api_config_scan(self):
        force = (urllib.parse.parse_qs(self.path.split("?", 1)[1] if "?" in self.path else "")
                 .get("force") or ["0"])[0] == "1"
        cached = None if force else CTX.cache_get("cfgscan", ttl=60)
        if cached is not None:
            return self._send(cached)
        try:
            raw = CTX.cfgs.raw()
        except Exception as exc:
            return self._send({"ok": False,
                               "error": "%s: %s" % (type(exc).__name__, str(exc)[:300]),
                               "hint": CTX.cfgs.install_hint()
                               if not CTX.cfgs.available() else ""})
        data = cfg_mod.build(raw)
        data["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        CTX.cache_set("cfgscan", data)
        return self._send(data)

    def _api_config_apply(self, body):
        """执行一条 B 类配置变更（nginx 层，reload 生效）。"""
        if not self._is_admin():
            return self._err("只有管理员可以执行配置变更", 403)
        key = (body.get("key") or "").strip()
        value = (body.get("value") or "").strip()
        if not key:
            return self._err("缺少 key", 400)
        cur = self._current_user() or ""
        try:
            res = CTX.cfgs.apply(key, value, cur)
        except Exception as exc:
            msg = str(exc)[:400]
            self._audit_change({"ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                                "user": cur, "key": key, "value": value,
                                "ok": False, "error": msg})
            return self._send({"ok": False, "error": msg})
        CTX.cache_clear()
        res["ok"] = True
        res["user"] = cur
        res["time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        self._audit_change({"ts": res["time"], "user": cur, "key": key,
                            "value": value, "ok": True,
                            "old": res.get("old"), "backup": res.get("backup")})
        return self._send(res)

    def _audit_change(self, rec):
        try:
            os.makedirs(DATA_DIR, exist_ok=True)
            path = os.path.join(DATA_DIR, "config_changes.jsonl")
            with open(path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except Exception:
            pass

    # ---------- 日志审计 ----------
    def _api_log_sources(self):
        cached = CTX.cache_get("logsrc", ttl=60)
        # 不可用（脚本未部署/SSH 抖动）不缓存，否则部署完还得等一分钟
        if cached is None or not cached.get("available"):
            sizes, avail = {}, True
            try:
                avail = CTX.logs.available()
                if avail:
                    sizes = CTX.logs.sizes()
            except Exception:
                avail = False
            cached = {"sources": logs_mod.SOURCES, "sizes": sizes,
                      "available": avail,
                      "hint": "" if avail else CTX.logs.install_hint()}
            if avail:
                CTX.cache_set("logsrc", cached)
        return self._send({"ok": True, **cached})

    def _api_logs(self, u):
        qs = urllib.parse.parse_qs(u.query or "")

        def g(k, d=""):
            return (qs.get(k) or [d])[0]

        source = g("source", "gateway")
        range_key = g("range", "today")
        # 只读用户看不到网关访问日志（含全部 Key 指纹与调用路径）
        if self._is_group() and source in ("gateway", "gateway_err"):
            if not g("source"):
                source = "auth"          # 未指定时落到系统日志，避免首屏 403
            else:
                return self._err("只读用户无权查看网关日志", 403)
        q = g("q").strip()
        exclude = g("exclude").strip()
        level = g("level").strip().upper()
        order = "asc" if g("order") == "asc" else "desc"
        try:
            limit = int(g("limit", "300"))
        except ValueError:
            limit = 300
        limit = max(1, min(limit, 2000))

        since, until, label = log_window(range_key, g("from"), g("to"))
        # 网关日志只记 Key 指纹；按「使用人 / Key 名」检索时先翻译成指纹
        matched_keys, key_any = [], []
        idx = key_index() if source == "gateway" else {}
        if idx:
            ql = q.lower()
            if ql:
                for fp, meta in idx.items():
                    owner = (meta.get("owner") or "").lower()
                    kname = (meta.get("name") or "").lower()
                    if ql in owner or ql in kname:
                        key_any.append(fp)
                        matched_keys.append(meta.get("owner") or meta.get("name") or fp)

        # 时间跨度决定扫描预算：1 小时只需最近几 MB，不必扫满 32 MB。
        # 之前 1h 与 7d 同为 1.0 倍，导致短区间查询也很慢。
        if g("from") or g("to"):
            scale = 1.0
        else:
            scale = {"1h": 0.15, "6h": 0.45, "today": 0.9, "24h": 1.0,
                     "3d": 2.0, "7d": 4.0, "all": 4.0}.get(range_key, 1.0)
        try:
            data = CTX.logs.search(source=source, since=since, until=until,
                                   q=q, exclude=exclude, level=level,
                                   limit=limit, order=order, byte_scale=scale,
                                   key_any=key_any)
        except Exception as exc:
            return self._send({"ok": False,
                               "error": "%s: %s" % (type(exc).__name__, str(exc)[:300])})

        data.update({
            "ok": True, "range_label": label, "since": since, "until": until,
            "q": q, "level": level, "order": order, "limit": limit,
            "time": time.strftime("%Y-%m-%d %H:%M:%S"),
            "source_name": next((s["name"] for s in logs_mod.SOURCES
                                 if s["id"] == source), source),
            "matched_keys": matched_keys,
        })

        # 网关日志补「使用人 / 应用」：指纹来自 nginx，人名来自 api_keys.json
        if source == "gateway":
            for row in data.get("rows") or []:
                fp = (row.get("extra") or {}).get("key") or ""
                meta = idx.get(fp) or {}
                row["key_owner"] = meta.get("owner") or ""
                row["key_name"] = meta.get("name") or ""
                row["key_category"] = meta.get("category") or ""
                row["key_known"] = bool(meta)
        return self._send(data)

    def _api_post(self, p, body):
        CTX.maybe_reload()

        # ---------- 账号 ----------
        if p == "/api/auth/logout":
            tok = self._cookie_token()
            if tok:
                CTX.sessions.drop(tok)
            return self._send({"ok": True}, 200, [self._cookie_clear()])

        if p == "/api/auth/password":
            cur = self._current_user() or ""
            old = body.get("old_password") or ""
            new = body.get("new_password") or ""
            if not cur:
                return self._err("未登录", 401)
            ok, reason, _ = CTX.users.check(cur, old)
            if not ok:
                return self._err("原密码不正确", 400)
            try:
                CTX.users.set_password(cur, new)
            except ValueError as exc:
                return self._err(str(exc), 400)
            # 同步 config.json 里的口令，保证外部脚本的 Basic Auth 仍可用
            if cur == ((CTX.config.get("dashboard") or {}).get("auth") or {}).get("user"):
                with CTX.lock:
                    cfg = load_config()
                    cfg.setdefault("dashboard", {}).setdefault("auth", {})["password"] = new
                    _write_config(cfg)
                    CTX.config = cfg
                    CTX.config_mtime = CTX._mtime()
            return self._send({"ok": True, "msg": "密码已更新"})

        # ---------- 用户管理（仅管理员） ----------
        if p == "/api/users/create":
            if not self._is_admin():
                return self._err("只有管理员可以添加账号", 403)
            try:
                res = CTX.users.create(
                    (body.get("user") or "").strip(),
                    body.get("password") or "",
                    (body.get("role") or "admin").strip(),
                )
            except ValueError as exc:
                return self._err(str(exc), 400)
            return self._send({"ok": True, **res})

        if p == "/api/users/action":
            if not self._is_admin():
                return self._err("只有管理员可以操作账号", 403)
            target = (body.get("user") or "").strip()
            action = (body.get("action") or "").strip()
            cur = self._current_user() or ""
            try:
                if action == "delete":
                    if target == cur:
                        return self._err("不能删除当前登录的账号", 400)
                    CTX.users.delete(target)
                    CTX.sessions.drop_user(target)
                elif action in ("enable", "disable"):
                    if target == cur and action == "disable":
                        return self._err("不能禁用当前登录的账号", 400)
                    CTX.users.set_enabled(target, action == "enable")
                    if action == "disable":
                        CTX.sessions.drop_user(target)
                elif action == "reset":
                    newpw = body.get("password") or ""
                    if len(newpw) < auth_mod.MIN_PW_LEN:
                        return self._err("密码至少 %d 位" % auth_mod.MIN_PW_LEN, 400)
                    CTX.users.set_password(target, newpw)
                    CTX.sessions.drop_user(target)
                else:
                    return self._err("不支持的動作：%s" % action, 400)
            except ValueError as exc:
                return self._err(str(exc), 400)
            return self._send({"ok": True, "action": action, "user": target})

        if p == "/api/checks/fullbackup/run":
            return self._send(CTX.fullbackup.start())

        if p == "/api/checks/backup/run":
            return self._send(CTX.checks.run_backup())

        if p == "/api/keys/create":
            name = (body.get("name") or "").strip()
            note = (body.get("note") or "").strip()
            owner = (body.get("owner") or "").strip()
            category = (body.get("category") or "app").strip()
            if category not in ("personal", "app"):
                return self._err("分类只能是 personal 或 app", 400)
            try:
                res = CTX.keymgr.create(name, note, owner, category)
            except ValueError as exc:
                return self._err(str(exc), 400)
            CTX.cache_clear()
            queue_add("create", name, owner=owner, key=res.get("key", ""),
                      category=category)
            return self._send({"ok": True, **res})

        if p == "/api/keys/deny":
            name = (body.get("name") or "").strip()
            ua = (body.get("ua") or "").strip()
            ip = (body.get("ip") or "").strip()
            op = (body.get("action") or "add").strip()
            try:
                res = CTX.keymgr.set_deny(name, ua, ip, op)
            except ValueError as exc:
                return self._err(str(exc), 400)
            except NodeError as exc:
                # Key 不存在 / 参数被远端拒绝，都属客户端错误，不该报 500
                return self._err(str(exc), 400)
            except Exception as exc:
                return self._err("%s: %s" % (type(exc).__name__, str(exc)[:200]), 500)
            CTX.cache_clear()
            return self._send({"ok": True, **res})

        if p == "/api/keys/action":
            name = (body.get("name") or "").strip()
            action = (body.get("action") or "").strip()
            owner = (body.get("owner") or "").strip()
            category = (body.get("category") or "").strip()
            old_key = ""
            try:
                for it in CTX.keymgr.raw_keys():
                    if it.get("name") == name:
                        old_key = it.get("key", "")
                        break
            except Exception:
                pass
            try:
                res = CTX.keymgr.action(name, action, owner, category)
            except ValueError as exc:
                return self._err(str(exc), 400)
            CTX.cache_clear()
            queue_add(action, name, owner=owner, key=res.get("key", ""),
                      old_key=old_key, category=category)
            return self._send({"ok": True, **res})

        if p == "/api/sync/ack":
            idxs = body.get("indexes")
            if not isinstance(idxs, list):
                return self._err("indexes 必须是数组", 400)
            with CTX.lock:
                q = load_queue()
                for i in idxs:
                    try:
                        q[int(i)]["synced"] = True
                    except (IndexError, ValueError, TypeError):
                        pass
                save_queue(q)
            return self._send({"ok": True, "pending": sum(1 for x in q if not x.get("synced"))})

        if p == "/api/alerts/process":
            eid = (body.get("id") or "").strip()
            text = (body.get("process") or "").strip()
            if not eid:
                return self._err("id 必填", 400)
            proc_file = os.path.join(DATA_DIR, "alert_process.json")
            with CTX.lock:
                try:
                    with open(proc_file, encoding="utf-8") as f:
                        d = json.load(f) or {}
                except Exception:
                    d = {}
                if text:
                    d[eid] = {"process": text[:1000],
                              "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
                              "resolved": bool(body.get("resolved"))}
                else:
                    d.pop(eid, None)
                tmp = proc_file + ".tmp"
                with open(tmp, "w", encoding="utf-8") as f:
                    json.dump(d, f, ensure_ascii=False, indent=1)
                os.replace(tmp, proc_file)
            return self._send({"ok": True, "id": eid, "process": d.get(eid)})

        if p == "/api/alerts/test":
            cfg = CTX.config.get("alert") or {}
            try:
                result = alert_mod.dispatch(cfg, "LLM 网关控制台 测试通知",
                                            "这是一条来自LLM 网关控制台的测试消息。\n时间：%s"
                                            % time.strftime("%Y-%m-%d %H:%M:%S"))
                return self._send({"ok": True, "channels": result})
            except Exception as exc:
                return self._err(str(exc), 400)

        if p == "/api/alerts/check":
            m = collect_metrics()
            flat = {}
            for k, v in (m.get("prom") or {}).items():
                if v is not None:
                    flat[k] = v
            flat["node_ok"] = 1 if (m.get("node") or {}).get("ok") else 0
            fired = CTX.engine.evaluate(flat)
            if not fired:
                return self._send({"ok": True, "fired": [], "metrics": flat})
            title = "node 告警：%d 项" % len(fired)
            text = alert_mod.format_alert_body(fired)
            try:
                ch = alert_mod.dispatch(CTX.config.get("alert") or {}, title, text)
            except Exception as exc:
                ch = [{"channel": "none", "ok": False, "error": str(exc)[:150]}]
            return self._send({"ok": True, "fired": fired, "channels": ch})

        if p == "/api/alerts/channels":
            if not isinstance(body, dict) or ("smtp" not in body and "webhook" not in body):
                return self._err("请求需至少包含 smtp 或 webhook 字段", 400)
            smtp_in = body.get("smtp")
            hook_in = body.get("webhook")
            with CTX.lock:
                cfg = load_config()
                alert = cfg.setdefault("alert", {})
                old_smtp = alert.get("smtp") or {}
                old_hook = alert.get("webhook") or {}

                if isinstance(smtp_in, dict):
                    merged = dict(old_smtp)
                    merged.update(smtp_in)
                    # 前端不回传密码时沿用旧值
                    if not merged.get("password") and old_smtp.get("password"):
                        merged["password"] = old_smtp["password"]
                    to = merged.get("to")
                    if isinstance(to, str):
                        merged["to"] = [x.strip() for x in to.split(",") if x.strip()]
                    merged.setdefault("port", 465)
                    merged.setdefault("ssl", True)
                    alert["smtp"] = merged

                if isinstance(hook_in, dict):
                    merged_h = dict(old_hook)
                    merged_h.update(hook_in)
                    alert["webhook"] = merged_h

                _write_config(cfg)
                CTX.config = cfg
                CTX.config_mtime = CTX._mtime()
            return self._send({"ok": True})

        if p == "/api/config/apply":
            return self._api_config_apply(body)

        if p == "/api/alerts/save":
            rules = body.get("rules")
            if not isinstance(rules, list):
                return self._err("rules 必须是数组", 400)
            with CTX.lock:
                cfg = load_config()
                cfg.setdefault("alert", {})["rules"] = rules
                _write_config(cfg)
                CTX.config = cfg
                CTX.config_mtime = CTX._mtime()
                CTX.engine.rules = rules
            return self._send({"ok": True, "count": len(rules)})

        return self._err("unknown api: " + p, 404)


def _write_config(cfg):
    tmp = CONFIG_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONFIG_PATH)


# ------------------------------------------------------------------ 后台巡检
def watchdog(interval=120):
    """后台定时检查规则并发送告警。"""
    while True:
        try:
            time.sleep(interval)
            cfg = CTX.config.get("alert") or {}
            if not cfg.get("enabled", True):
                continue
            flat = flat_metrics()
            fired = CTX.engine.evaluate(flat)
            if fired:
                title = "node 告警：%d 项" % len(fired)
                alert_mod.dispatch(cfg, title, alert_mod.format_alert_body(fired))
        except Exception:
            traceback.print_exc()


# ------------------------------------------------------------------ 入口
def _apply_cli(argv):
    """解析 --demo / --port / --config；demo 模式下配置与数据目录都指向 demo/。"""
    global DEMO, CONFIG_PATH, DATA_DIR, SYNC_QUEUE, USERS_PATH, SESSIONS_PATH, LAST_SEEN_PATH
    args = [a for a in argv[1:]]
    if "--demo" in args:
        DEMO = True
        CONFIG_PATH = os.path.join(BASE_DIR, "demo", "config.demo.json")
        DATA_DIR = os.path.join(BASE_DIR, "demo", "data")
        SYNC_QUEUE = os.path.join(DATA_DIR, "sync_queue.json")
        USERS_PATH = os.path.join(DATA_DIR, "users.json")
        SESSIONS_PATH = os.path.join(DATA_DIR, "sessions.json")
        LAST_SEEN_PATH = os.path.join(DATA_DIR, "key_last_seen.json")
    for i, a in enumerate(args):
        if a == "--config" and i + 1 < len(args) and not DEMO:
            CONFIG_PATH = os.path.abspath(args[i + 1])
        if a in ("-h", "--help"):
            print("用法: python app.py [--demo] [--port PORT] [--config PATH]")
            print("  --demo        用内置合成数据启动，不连任何机器（默认端口 8088）")
            print("  --port PORT   覆盖 config.json 里的监听端口")
            print("  --config PATH 指定配置文件（默认 ./config.json）")
            raise SystemExit(0)
    return args


def _cli_port(args, default):
    for i, a in enumerate(args):
        if a == "--port" and i + 1 < len(args):
            try:
                return int(args[i + 1])
            except ValueError:
                pass
    return default


def main():
    global CTX
    args = _apply_cli(sys.argv)
    config = load_config()
    srv_cfg = config.get("server") or {}
    host = srv_cfg.get("host", "0.0.0.0")
    port = _cli_port(args, int(srv_cfg.get("port", 8088 if DEMO else 8081)))

    os.makedirs(DATA_DIR, exist_ok=True)
    CTX = Ctx()

    try:
        if (config.get("schedule") or {}).get("enabled", True):
            CTX.scheduler.start()
    except Exception as _exc:
        print(" 定时调度器启动失败: %s" % _exc)

    httpd = ThreadingHTTPServer((host, port), Handler)
    httpd.daemon_threads = True

    if (config.get("alert") or {}).get("enabled", True):
        threading.Thread(target=watchdog, daemon=True).start()
        # 事件采集器：负责把「进入告警 / 恢复」落成事件，供告警页展示
        try:
            CTX.collector = AlertCollector(
                CTX.alert_store,
                get_metrics=flat_metrics,
                get_rules=lambda: (CTX.config.get("alert") or {}).get("rules") or [],
                interval=60,
                sectrace=CTX.sectrace,
                sec_conf=(CTX.config.get("alert") or {}).get("security") or {},
            )
            CTX.collector.start()
        except Exception as _exc:
            print(" 告警采集器启动失败: %s" % _exc)

    print("=" * 56)
    print(" LLM 网关控制台 v%s" % VERSION)
    if DEMO:
        print(" 模式: DEMO（数据全部为合成样例，未连接任何机器）")
    print(" 监听: http://%s:%d" % (host, port))
    if DEMO:
        _a = (config.get("dashboard") or {}).get("auth") or {}
        print(" 账号: %s / %s" % (_a.get("user") or "demo", _a.get("password") or "demo"))
    else:
        _g = config.get("node") or {}
        _via = "（SSH 隧道）" if str(_g.get("host")) in ("127.0.0.1", "localhost") else ""
        print(" 目标机: %s:%s%s" % (_g.get("host"), _g.get("port", 22), _via))
        print(" Grafana: %s" % (config.get("grafana") or {}).get("url"))
    print("=" * 56)

    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nbye")
    finally:
        CTX.client.close()


if __name__ == "__main__":
    main()
