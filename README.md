# LLM Gateway Console

A self-hosted, dependency-light operations console for an **OpenAI-compatible inference gateway** (vLLM / TGI / any nginx-fronted stack): API-key lifecycle, per-key usage analytics parsed out of access logs, log search, configuration inventory & drift checks, alerting, and Grafana embedding — all in one page.

The console itself is a single Python process (stdlib `http.server` + `paramiko`). It does not need an agent on the inference node: it runs **read-only commands over SSH**, and every write is limited to an explicit whitelist with backup + read-back verification.

```
┌────────────┐   HTTP    ┌──────────────────────┐   SSH (read-only)   ┌──────────────────────────┐
│  Browser   │ ────────► │  LLM Gateway Console │ ──────────────────► │  Gateway node            │
│ (no build) │ ◄──────── │  app.py + lib/       │ ◄────────────────── │  nginx / vLLM / systemd  │
└────────────┘           └──────────┬───────────┘                     └──────────────────────────┘
                                    │ HTTP
                         ┌──────────┴───────────┐
                         │ Prometheus :9090     │  metrics: GPU, KV cache, queues, nginx
                         │ Grafana    :3000     │  embedded dashboards (kiosk iframe)
                         └──────────────────────┘
```

## Features

| Module | What it does |
|---|---|
| **Key management** | Create / disable / reset API keys in `api_keys.json` on the node. Full key is shown **once**; every write is preceded by a timestamped backup and followed by a read-back check. Keys can be tagged with owner + company and classified as *personal* or *application* access. |
| **Usage analytics** | Parses `llm-gateway.access.log` (+ `.1`, `.gz` rotations) on the node: requests, bytes, latency, status mix, per-key / per-client fingerprints, sparklines and drill-down, time ranges from 1h to all, hour/day grain. |
| **Log search** | One query box across nginx access/error, `auth.log` (SSH logins + fail2ban), `syslog`, `kern.log` and container stdout — paging, level detection, per-source field extraction. |
| **Config inventory** | Collects 7 config sources (`.env`, compose file, nginx site, nginx snippet, systemd unit, limits/sysctl, live container cmdline) and shows three columns: *file value / effective value / recommended baseline*, plus cross-file consistency checks ("you changed it but it never took effect"). |
| **Storage & backup checks** | Disk layout, per-path usage, writability, mount options; backup manifest comparison with NAS-first / local-fallback logic. |
| **Alerting** | Prometheus-derived metrics (GPU count/temperature, XID errors, KV-cache watermark, queue depth, scrape targets) + rule engine with severity, cooldown, event store and email / webhook delivery. |
| **Login audit** | Aggregates `sshd` successes/failures per source IP from `auth.log`, with account list and first/last seen. |
| **Multi-user** | Local accounts, PBKDF2-HMAC-SHA256 (200k rounds), server-side sessions, HttpOnly cookie, per-user+IP brute-force lockout, read-only role, password rotation. |

## Repository layout

```
app.py                     single-process HTTP server + all /api routes
lib/
  node.py                  SSH client (connection reuse, reconnect, keepalive)
  keys.py                  api_keys.json read/write with backup + verify
  usage.py                 access-log parsing & aggregation
  logs.py / logquery_server.py    log search client / server-side helper
  configs.py               config inventory + drift checks (+ whitelisted apply)
  checks.py                storage & backup checks
  alerts.py / alert_collector.py / alert_store.py   rules, collection, storage
  auth.py                  accounts, PBKDF2, sessions, lockout
  loginips.py / sectrace.py        SSH login auditing
  scheduler.py             background collection
  *_server.py              small stdlib-only helpers uploaded to the node
static/                    no-framework frontend (vanilla JS + ECharts)
config.example.json        configuration template
tunnel.py                  optional SSH port-forward helper for Prometheus scraping
test_*.py                  offline test scripts (no network needed)
```

## Quick start

Requirements: Python 3.9+, and an SSH account on the gateway node.

```bash
git clone https://github.com/vitcdoomer/llm-gateway-console.git
cd llm-gateway-console
python -m pip install -r requirements.txt

cp config.example.json config.json
# edit config.json: node.host / node.user / node.password (or key_file),
#                   dashboard.auth.user / password, grafana.url ...
python app.py
# → http://127.0.0.1:8081
```

`config.json`, `data/` (credentials, sessions, event store) and `deploy/` are git-ignored and are never committed.

### Want to look around first? Run the demo

No node, no SSH key, no Prometheus — just synthetic data generated on the fly:

```bash
python app.py --demo          # → http://127.0.0.1:8088
# login: demo / demo
```

Demo mode swaps the SSH client for `demo/node.py`, which answers the same calls
by running the *real* server-side helpers (`lib/*_server.py`) against generated
logs and a fake config tree. So every page — overview, keys, usage, log search,
config inventory, storage/backup checks, alert event stream — goes through the
production code paths, and a **DEMO** badge is shown in the top bar.

Demo data lives in `demo/logs/` and `demo/data/` (both git-ignored) and is
regenerated on demand; key create/disable/reset actually work and persist there,
so you can try the write path without touching a real gateway.

| Command | What it does |
|---|---|
| `python app.py --demo` | demo on port 8088 (login `demo` / `demo`) |
| `python app.py --demo --port 9000` | demo on another port |
| `python app.py --config /path/config.json` | normal mode with an explicit config file |

## Configuration

| Key | Meaning |
|---|---|
| `server.host` / `server.port` | Listen address (default `0.0.0.0:8081`) |
| `dashboard.auth.user` / `.password` | Bootstrap account for the web UI (Basic Auth is also accepted, for scripts) |
| `node.host` / `.port` / `.user` | SSH target — the machine running nginx + the inference container |
| `node.password` / `.key_file` | SSH password **or** private key path (leave password empty when using a key) |
| `node.password_file` | Where the console stores the node password after first run (`data/.node.cred`, chmod 600) |
| `node.api_keys_path` | Path of `api_keys.json` on the node |
| `node.access_log` | nginx access-log path on the node (must carry `ua=` and `key=` fields) |
| `node.gateway` | Base URL of the gateway, used for liveness probes |
| `prometheus.url` | Prometheus base URL (default `http://127.0.0.1:9090`) |
| `grafana.url`, `.embed_mode`, `.refresh` | Grafana base URL and iframe options |
| `dashboards[]` | Grafana dashboard list shown as tabs (`uid`, `title`, `desc`) |
| `alert.*` | SMTP / webhook channels and rule definitions |

### nginx log format requirement

Per-key usage needs two extra fields in the gateway's access log:

```nginx
log_format gateway '$remote_addr - [$time_local] "$request" $status '
                   'reqlen=$request_length sent=$body_bytes_sent rt=$request_time urt=$upstream_response_time '
                   'ua="$http_user_agent" key=$arg_key';
```

Without `ua=` / `key=` the console still works, but usage can only be aggregated in total.

## Security notes

- Node credentials live only in `config.json` / `data/` (both git-ignored); nothing is hard-coded.
- Passwords are stored as PBKDF2-HMAC-SHA256 with per-user salt, 200 000 rounds.
- Sessions are server-side; the cookie only carries a random token; `HttpOnly` + `SameSite=Lax`.
- Failed logins are counted per **user + source IP**; 3 failures lock the pair for 5 minutes.
- Writes to node configuration are restricted to a 7-item whitelist, appended to an audit log (`config_changes.jsonl`), and re-read after the change.
- The API-key list never returns full keys after creation; only a fingerprint plus first/last characters.

## Tests

No network or node access required:

```bash
python test_demo.py          # boots the app in --demo mode and exercises every API
python test_auth.py          # accounts, sessions, lockout, credential leakage
python test_configs.py       # config inventory structure & whitelist invariants
python test_usage.py         # access-log parsing & aggregation
python test_usage_filter.py  # time-range / category filtering
python test_usage_series.py  # sparkline bucketing
python test_logquery.py      # log search parser across all sources
```

## Known limitations

- **Single node**: the SSH layer targets one gateway host; multi-node is on the roadmap.
- **Read-mostly by design**: the console is an operations aid, not a control plane — it will not restart services or roll out models.
- **Assumes systemd + nginx + a container runtime** on the node; other supervisors need small changes in `lib/configdump_server.py`.
- No database: state is JSON on disk (`data/`), which keeps deployment trivial but limits horizontal scaling.

## Roadmap

- [ ] Multi-node / multi-gateway targets with a provider abstraction
- [ ] Prometheus `/metrics` endpoint for the console itself
- [ ] English UI (currently Chinese labels)
- [ ] Optional SQLite backend for long-retention analytics

## 中文简介

给自建大模型推理网关（vLLM 等，nginx 前置）用的运维控制台：**Key 生命周期管理、按 Key 的用量统计、日志检索、配置盘点与漂移检查、告警、Grafana 嵌入、登录审计**。控制台本身是单进程 Python（标准库 + paramiko），不需要在推理节点装 agent —— 只通过 SSH 执行只读命令，写操作仅限 7 项白名单且有备份与回读校验。`python app.py` 即可启动，配置见 `config.example.json`。想先看界面就跑 `python app.py --demo`（端口 8088，账号 demo / demo，数据全部为合成样例，不连任何机器）。

## License

MIT — see [LICENSE](LICENSE).
