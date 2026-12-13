# -*- coding: utf-8 -*-
"""配置中心（只读版）：调用 node 的 configdump.py，组装配置清单与一致性检查。

设计边界：
  * **只读**——本模块不提供任何写操作，只做盘点与对比
  * 三列对比：配置文件值 / 容器实际生效值 / 建议基线
  * 跨文件一致性检查：.env ↔ nginx ↔ 容器命令行，暴露「改了没生效」「两处对不上」
"""
import base64
import json

SCRIPT = "/opt/llm-gateway/configdump.py"
SCRIPT_APPLY = "/opt/llm-gateway/configapply.py"

# 可写白名单（与服务器端 configapply.py 的 ALLOWED 保持一致）
EDITABLE = {
    "client_max_body_size": {"control": "text", "placeholder": "200m",
                             "hint": "数字 + 单位（k/m/g），如 200m、1g"},
    "server_tokens": {"control": "select", "options": ["on", "off"]},
    "proxy_read_timeout": {"control": "text", "placeholder": "3600s",
                           "hint": "数字 + 单位（s/m/h），影响所有 /v1 请求"},
    "proxy_send_timeout": {"control": "text", "placeholder": "3600s"},
    "proxy_connect_timeout": {"control": "text", "placeholder": "10s"},
    "proxy_buffering": {"control": "select", "options": ["on", "off"]},
    "proxy_request_buffering": {"control": "select", "options": ["on", "off"]},
}

GROUPS = [
    {"id": "vllm", "name": "vLLM 推理参数", "source": "/srv/llm-gateway/.env",
     "effect": "重建容器（3–5 分钟中断）", "tier": "C"},
    {"id": "gateway", "name": "网关（nginx）", "source": "/etc/nginx/sites-available/llm-gateway",
     "effect": "nginx -t && reload（秒级）", "tier": "B"},
    {"id": "proxy", "name": "代理与流式", "source": "/etc/nginx/snippets/vllm_proxy.conf",
     "effect": "nginx reload（秒级）", "tier": "B"},
    {"id": "service", "name": "服务守护（systemd）", "source": "/etc/systemd/system/llm-gateway.service",
     "effect": "daemon-reload", "tier": "C"},
    {"id": "system", "name": "系统限制", "source": "limits.conf / sysctl",
     "effect": "部分需重启", "tier": "D"},
]

# 每个 .env 参数：含义、基线、影响、对应的命令行参数（用于判断「是否已重建生效」）
ENV_META = {
    "IMAGE": {"label": "推理引擎镜像", "arg": None, "tier": "C",
              "impact": "升级/回滚 vLLM 版本；改错会拉不到镜像"},
    "MODEL_DIR": {"label": "模型权重路径", "arg": None, "tier": "C",
                  "impact": "只读挂载到容器 /models/model（compose 里固定映射，不是命令行参数）"},
    "SERVED_NAME": {"label": "对外模型名", "arg": "--served-model-name", "tier": "C",
                    "impact": "客户端 model 字段必须匹配"},
    "SERVED_ALIASES": {"label": "模型别名", "arg": None, "tier": "C",
                       "impact": "兼容旧客户端的 model 名"},
    "PORT": {"label": "vLLM 监听端口", "arg": "--port", "tier": "C", "baseline": "8001",
             "impact": "必须与 nginx upstream 一致，否则全站 502"},
    "BIND_HOST": {"label": "vLLM 绑定地址", "arg": "--host", "tier": "C", "baseline": "127.0.0.1",
                  "impact": "127.0.0.1 表示只允许本机访问（经 nginx 鉴权）；改 0.0.0.0 会绕过鉴权",
                  "security": True},
    "TP": {"label": "张量并行度", "arg": "--tensor-parallel-size", "tier": "C", "baseline": "8",
           "impact": "应等于 GPU 数；改动会显著改变显存占用"},
    "MAX_LEN": {"label": "最大上下文长度", "arg": "--max-model-len", "tier": "C",
                "baseline": "1048576",
                "impact": "越长越吃 KV 池；1M 为已压测值，再调大可能直接启动失败"},
    "GPU_UTIL": {"label": "显存占用上限", "arg": "--gpu-memory-utilization", "tier": "C",
                 "baseline": "0.92", "impact": "0.90–0.95 之间；过高与其他进程争显存"},
    "MAX_NUM_SEQS": {"label": "最大并发序列", "arg": "--max-num-seqs", "tier": "C",
                     "baseline": "128", "impact": "同时处理的请求上限，与 KV 池强相关"},
    "MAX_BATCHED": {"label": "单批最大 token", "arg": "--max-num-batched-tokens", "tier": "C",
                    "baseline": "16384", "impact": "影响吞吐与首字延迟"},
    "BLOCK_SIZE": {"label": "KV 块大小", "arg": "--block-size", "tier": "C", "baseline": "64",
                   "impact": "改动后与已有缓存不兼容，需清理 /srv/cache"},
    "KV_DTYPE": {"label": "KV 缓存精度", "arg": "--kv-cache-dtype", "tier": "C",
                 "baseline": "auto", "impact": "fp8 省显存但可能影响精度"},
    "SHM": {"label": "共享内存大小", "arg": None, "tier": "C", "baseline": "32g",
            "impact": "TP=8 的进程间通信依赖，过小会启动失败"},
    "READY_TIMEOUT": {"label": "启动就绪超时", "arg": None, "tier": "C", "baseline": "3600",
                      "impact": "加载 476G 权重耗时长，3600s 是安全值"},
    "EXTRA_ARGS": {"label": "附加命令行参数", "arg": None, "tier": "C",
                   "impact": "直接拼进 vLLM 命令行，会与上面的参数互相覆盖（谁生效取决于顺序）",
                   "security": True},
    "OMP_THREADS": {"label": "编译线程数", "arg": None, "tier": "C", "baseline": "16",
                    "impact": "过小会让首次 JIT 编译慢 10 倍以上"},
    "PUBLIC_PORT": {"label": "网关对外端口", "arg": None, "tier": "B", "baseline": "28164",
                    "impact": "必须与 nginx listen 一致"},
    "CONSOLE_PORT": {"label": "控制台端口", "arg": None, "tier": "B", "baseline": "35971",
                     "impact": "nginx 鉴权子请求指向它，改错会导致全站 401"},
}

DESC = {
    "IMAGE": "推理引擎的容器镜像版本。",
    "MODEL_DIR": "模型权重所在目录，只读挂载进容器。",
    "SERVED_NAME": "对外暴露的模型名，客户端 model 字段要填它。",
    "SERVED_ALIASES": "额外的模型别名，兼容老客户端。",
    "BIND_HOST": "vLLM 监听的地址，127.0.0.1 表示只允许本机。",
    "PORT": "vLLM 自身监听端口，由 nginx 转发过来。",
    "TP": "张量并行度，即一次推理用几张卡。",
    "MAX_LEN": "单次请求允许的最大上下文长度（token 数）。",
    "GPU_UTIL": "vLLM 最多占用每张卡显存的比例。",
    "MAX_NUM_SEQS": "同时并行处理的请求数上限。",
    "MAX_BATCHED": "一个批次里最多塞多少 token。",
    "BLOCK_SIZE": "KV 缓存的分配块大小（token）。",
    "KV_DTYPE": "KV 缓存的数值精度（auto / fp8）。",
    "SHM": "容器共享内存大小，多卡通信要用。",
    "READY_TIMEOUT": "启动时等待模型加载完成的最长时间。",
    "OMP_THREADS": "首次 JIT 编译使用的线程数。",
    "EXTRA_ARGS": "原样拼进 vLLM 命令行的附加参数。",
    "PUBLIC_PORT": "网关（nginx）对外提供服务的端口。",
    "CONSOLE_PORT": "Key 校验控制台的端口，nginx 鉴权子请求指向它。",
}

# 安全类配置项（其余归「性能/容量」）
SECURITY_KEYS = {
    "BIND_HOST", "EXTRA_ARGS", "CONSOLE_PORT",
    "server_tokens", "auth_request", "cors_default", "allow_query_key",
    "tls", "log_key_fp", "stub_status", "drop_authorization",
}

# 推荐值依据（为什么是这个值）
BASELINE_WHY = {
    "client_max_body_size":
        "1M 上下文满载时，中文请求体可达 100 MB 量级；nginx 默认 1m 会直接 413，"
        "200m 既覆盖极端长文本，又不至于让单个请求占满磁盘缓冲。",
    "server_tokens":
        "关闭只影响响应头与错误页里的版本号，对任何功能零影响，"
        "但能让攻击者无法直接匹配 nginx 已知漏洞。属于零成本加固。",
    "proxy_read_timeout":
        "本机实测 P99 43.9 s、最长 77.7 s，但 1M 上下文满载生成可达数分钟。"
        "3600 s 是兜底上限而不是预期耗时——设小了会在生成中途 504，且无法续传。",
    "proxy_send_timeout":
        "与读超时保持一致，避免只有单向超时时连接悬挂；实际发送请求体通常几秒内完成。",
    "proxy_connect_timeout":
        "nginx 到 vLLM 是本机回环，正常 < 1 ms。10 s 足以覆盖 vLLM 忙时的连接排队，"
        "又能在后端挂掉时快速失败而不是让客户端干等。",
    "proxy_buffering":
        "vLLM 用 SSE 逐 token 返回。开启缓冲后 nginx 会攒够一批才下发，"
        "首字延迟从秒级退化到「全部生成完」，流式体验失效。",
    "proxy_request_buffering":
        "开启会先把整个请求体落到磁盘再转发，大 prompt 多一次磁盘往返；"
        "关闭后边收边转，首字更早开始。",
    "auth_request":
        "nginx 对每个 /v1 请求都要先问控制台「这个 Key 有效吗」。"
        "少了这一条，模型端口就变成无鉴权开放。",
    "cors_default":
        "只放行确实需要跨域的来源。写 * 等于允许任意网页用访客浏览器直接调用模型。",
    "allow_query_key":
        "URL 会被完整写进 access.log。关闭后 Key 只能走请求头，不会落盘。",
    "tls":
        "明文 HTTP 下 Key 与请求内容在链路上裸奔；内网也应至少用内部 CA 签发证书。",
    "BIND_HOST":
        "只绑定回环地址，vLLM 就只接受本机（nginx）转发，外部绕不过 Key 校验。",
    "MAX_LEN":
        "1M 是实压通过的值。DSA+MoE 架构下 TTFT 几乎不随输入增长，"
        "真正的代价是 KV 池占用，再调大会挤掉并发。",
    "GPU_UTIL":
        "留 8% 余量给 CUDA context 与其他进程；实测 0.95 以上容易在长上下文时 OOM。",
    "MAX_NUM_SEQS":
        "压测显示 128 是吞吐拐点，再往上提升有限却明显吃 KV 缓存。",
    "BLOCK_SIZE":
        "在 KV 池碎片率与调度开销之间较平衡；改动后与已有缓存不兼容，需重建容器。",
    "SHM":
        "TP=8 的进程间通信走共享内存，32g 是压测下的安全值，过小会直接启动失败。",
    "swappiness":
        "GPU 机器内存充足，swap 只会让推理延迟出现抖动；60 是桌面发行版默认值，"
        "服务器应压到 10 以下（甚至 1），避免页换入换出拖慢算子。",
    "somaxconn":
        "128 的默认值在并发建连时容易溢出丢连接；4096 与 nginx worker_connections 匹配。",
    "file-max":
        "每个请求都会占用 socket 与日志句柄，默认 10 万在高并发下偏紧，"
        "调大只是上限，不占实际资源。",
    "PORT":
        "vLLM 只监听回环 8001，外部一律经 nginx 转发；换端口要同步改 nginx upstream。",
    "TP":
        "全部 8 张卡用于张量并行；671B 在 8×80G 上只有这个并行度才装得下权重与 KV。",
    "MAX_BATCHED":
        "这个批处理量在 8 卡上能把显存吃满而不溢出；再大容易触发 OOM 重调度。",
    "KV_DTYPE":
        "让 vLLM 按模型自适应精度；改 fp8 可省约一半 KV 显存换更长上下文，但需实测精度无损。",
    "READY_TIMEOUT":
        "476G 权重冷启动实测 3–5 分钟，600 s 留一倍余量；设小了 systemd 会误判启动失败。",
    "PUBLIC_PORT":
        "这是现有客户端的既定入口，改它等于让所有调用方改代码；与 nginx listen 必须一致。",
    "CONSOLE_PORT":
        "只应被 nginx 的 auth_request 访问；绑 0.0.0.0 会让内网可绕过网关直连控制台。",
    "log_key_fp":
        "只记 Key 前 11 位指纹，既能做用量归属又不泄露完整凭据；关掉后使用统计与日志审计同时失效。",
    "stub_status":
        "只给 nginx-exporter 抓连接数，本身不含敏感数据；限本机是为了缩小暴露面。",
    "drop_authorization":
        "vLLM 侧不需要凭据，转发时清空可避免完整 Key 出现在容器日志里。",
    "Type":
        "oneshot 表示 systemd 只负责「把容器拉起来」这一步，随后退出；改成 simple 会误判服务已死。",
    "TimeoutStartSec":
        "必须大于冷启动最长耗时（实测 3–5 分钟），900 s 是安全边界；小于它会在加载中被 systemd 杀掉。",
    "Restart":
        "unit 是 oneshot，重启语义由容器的 unless-stopped 承担，unit 层再设 restart 会互相打架。",
    "hard_max_model_len":
        "应等于 .env 的 MAX_LEN。当前写死 131072 而实际 1048576，客户端按它估算上下文会低估 8 倍。",
    "listen":
        "28164 是客户端既定入口，与 .env 的 PUBLIC_PORT 必须成对修改，否则网关对外不通。",
    "container_restart_policy":
        "unless-stopped 让容器在异常退出后自动拉起，同时尊重人工 stop；改成 always 会与运维停服冲突。",
    "running":
        "容器应在运行。若为 false，所有 /v1 请求都会失败，且通常是参数写错导致反复重启的结果。",
    "memlock":
        "GPU 直连与 RDMA 需要锁定页内存，unlimited 避免大页被换出；受限会导致通信失败。",
    "shmmax":
        "不低于显存总量，TP=8 的进程间通信要用共享内存段传递激活值，过小会启动失败。",
    "shmall":
        "按「显存总量 / 页大小」估算，保证 shmmax 能真正分配到足够页数；只改 shmmax 不改它会静默失败。",
    "OMP_THREADS":
        "vLLM 默认把 Torch 线程降到 1，首次 JIT 编译会慢 10 倍；16 线程兼顾速度与 CPU 争用。",
}

ENV_ORDER = ["IMAGE", "MODEL_DIR", "SERVED_NAME", "SERVED_ALIASES", "BIND_HOST", "PORT",
             "TP", "MAX_LEN", "GPU_UTIL", "MAX_NUM_SEQS", "MAX_BATCHED", "BLOCK_SIZE",
             "KV_DTYPE", "SHM", "READY_TIMEOUT", "OMP_THREADS", "EXTRA_ARGS",
             "PUBLIC_PORT", "CONSOLE_PORT"]


class ConfigError(Exception):
    pass


class ConfigScanner:
    def __init__(self, client, script=SCRIPT):
        self.client = client
        self.script = script

    def available(self):
        out, _e, code = self.client.exec("test -f %s && echo yes" % self.script, timeout=10)
        return code == 0 and "yes" in out

    def install_hint(self):
        return ("服务器端盘点脚本未部署：%s\n请执行 deploy/deploy_configdump.py 上传。"
                % self.script)

    def apply(self, key, value, user=""):
        """执行一条变更（服务器端白名单 + 备份 + nginx -t + 失败还原）。"""
        if key not in EDITABLE:
            raise ConfigError("不在可写白名单：%s" % key)
        payload = base64.b64encode(
            json.dumps({"key": key, "value": str(value), "user": user},
                       ensure_ascii=False).encode("utf-8")).decode("ascii")
        cmd = "python3 %s %s 2>&1" % (SCRIPT_APPLY, payload)
        out, err, code = self.client.exec(cmd, timeout=90)
        text = (out or "").strip()
        if not text.startswith("{"):
            raise ConfigError("执行无返回（exit=%s）：%s"
                              % (code, (err or text or "")[:200]))
        data = json.loads(text)
        if not data.get("ok"):
            raise ConfigError(data.get("error") or "执行失败")
        return data

    def apply_available(self):
        out, _e, code = self.client.exec(
            "test -f %s && echo yes" % SCRIPT_APPLY, timeout=10)
        return code == 0 and "yes" in out

    def raw(self):
        cmd = "python3 %s 2>/dev/null" % self.script
        out, err, code = self.client.exec(cmd, timeout=60)
        text = (out or "").strip()
        if not text:
            raise ConfigError("盘点无返回（exit=%s）：%s"
                              % (code, (err or "").strip()[:200] or "脚本可能未部署"))
        try:
            data = json.loads(text)
        except ValueError:
            raise ConfigError("返回非 JSON：%s" % text[:200])
        if not data.get("ok"):
            raise ConfigError(data.get("error") or "盘点失败")
        return data


# ------------------------------------------------------------------ 组装
def _cmd_value(cmd, arg):
    """从容器实际命令行里取某个参数的值。"""
    if not arg or not cmd:
        return ""
    for i, x in enumerate(cmd):
        if x == arg and i + 1 < len(cmd):
            return cmd[i + 1]
        if x.startswith(arg + "="):
            return x.split("=", 1)[1]
    return ""


def _env_items(raw):
    env = raw.get("env") or {}
    cmd = (raw.get("runtime") or {}).get("cmd") or []
    items = []
    seen = set()
    for key in ENV_ORDER + [k for k in env if k not in ENV_ORDER]:
        if key in seen or key not in env:
            continue
        seen.add(key)
        meta = ENV_META.get(key, {})
        val = env[key]
        arg = meta.get("arg")
        live = _cmd_value(cmd, arg) if arg else ""
        base = meta.get("baseline", "")
        status = "info"
        if base:
            status = "ok" if str(val).strip() == str(base) else "warn"
        if arg and live and str(live).strip() != str(val).strip():
            status = "pending"
        items.append({
            "key": key, "label": meta.get("label", key),
            "desc": DESC.get(key, ""),
            "value": val,
            "live": live, "baseline": base, "status": status,
            "tier": meta.get("tier", "C"), "impact": meta.get("impact", ""),
            "security": bool(meta.get("security")),
            "arg": arg or "",
            "editable": False,
            "why": "改它要重建容器（3–5 分钟中断），本期只读；下期做变更单后开放",
        })
    return items


def _gateway_items(raw):
    ng = raw.get("nginx") or {}
    body = ng.get("client_max_body_size", "")
    return [
        {"key": "client_max_body_size", "label": "请求体大小上限",
         "desc": "单次请求体的最大字节数，超过直接返回 413，vLLM 根本收不到。",
         "value": body, "baseline": "200m",
         "status": "ok" if body == "200m" else "warn", "tier": "B",
         "impact": "长上下文请求体可达数十 MB。调太小会拒掉长 prompt；调太大对内存有压力。",
         "editable": True},
        {"key": "server_tokens", "label": "版本号回显",
         "desc": "是否在 HTTP 响应头与错误页里暴露 nginx 版本号。",
         "value": ng.get("server_tokens") or "on（默认）", "baseline": "off",
         "status": "ok" if ng.get("server_tokens") == "off" else "warn", "tier": "B",
         "impact": "开着只是泄露版本信息，便于攻击者匹配已知漏洞；关闭不影响任何功能。",
         "editable": True},
        {"key": "auth_request", "label": "鉴权子请求",
         "desc": "每个请求先向控制台（35971）校验 API Key，不通过直接 401。",
         "value": "%d 处" % ng.get("auth_request", 0), "baseline": "> 0",
         "status": "ok" if ng.get("auth_request") else "risk", "tier": "B",
         "impact": "删掉它 = 任何人都能不带 Key 调用模型。nginx -t 查不出这种错，所以设为只读。",
         "editable": False, "why": "涉及鉴权链路，需人工评审后修改"},
        {"key": "cors_default", "label": "CORS 默认来源",
         "desc": "浏览器跨域调用时返回的 Access-Control-Allow-Origin。",
         "value": ng.get("cors_default", ""), "baseline": "(域名白名单)",
         "status": "risk" if ng.get("cors_default") == "*" else "ok", "tier": "B",
         "impact": "* 表示任意网页都能跨域调用，可能被恶意页面盗用 Key。",
         "editable": False, "why": "改动涉及 map 块与现有客户端来源，需先盘点调用方"},
        {"key": "allow_query_key", "label": "允许 URL 传 Key",
         "desc": "是否接受 ?api_key=xxx 形式的凭据。",
         "value": "是" if ng.get("allow_query_key") else "否", "baseline": "否",
         "status": "risk" if ng.get("allow_query_key") else "ok", "tier": "B",
         "impact": "URL 会被完整写进 access.log 的 $request 字段，等于凭据落盘。",
         "editable": False, "why": "关闭会让仍在用 URL 传参的客户端 401，需先通知"},
        {"key": "tls", "label": "TLS",
         "desc": "网关是否用 HTTPS 对外提供服务。",
         "value": "已启用" if ng.get("tls") else "未启用", "baseline": "已启用",
         "status": "ok" if ng.get("tls") else "risk", "tier": "B",
         "impact": "明文 HTTP 下 Key 与请求体可被抓包；启用需要域名或内部 CA 证书。",
         "editable": False, "why": "需要证书与端口规划，属独立变更"},
        {"key": "log_key_fp", "label": "日志记录 Key 指纹",
         "desc": "访问日志是否记录 Key 的前 11 位（只记指纹，不记完整 Key）。",
         "value": "是" if ng.get("log_key_fp") else "否", "baseline": "是",
         "status": "ok" if ng.get("log_key_fp") else "warn", "tier": "B",
         "impact": "关掉后「使用统计」无法按 Key 归属，日志审计也无法反查使用人。",
         "editable": False, "why": "与使用统计、日志审计强绑定"},
        {"key": "stub_status", "label": "stub_status 仅本机",
         "desc": "nginx 自身连接数指标的出口，供 nginx-exporter 抓取。",
         "value": "是" if ng.get("stub_status_local") else "否", "baseline": "是",
         "status": "ok" if ng.get("stub_status_local") else "warn", "tier": "B",
         "impact": "暴露在公网会泄露连接数、请求数等运行信息。",
         "editable": False, "why": "只读展示"},
        {"key": "hard_max_model_len", "label": "硬编码 max_model_len",
         "desc": "/v1/models/{id} 返回给客户端的上下文长度（写死在配置里，不读 .env）。",
         "value": ", ".join(str(x) for x in (ng.get("hard_max_model_len") or [])) or "—",
         "baseline": "与 .env MAX_LEN 一致", "tier": "B",
         "status": "info",
         "impact": "客户端若按这个值估算上下文，会低估模型能力。",
         "editable": False, "why": "由 .env MAX_LEN 派生，应改 .env 后同步此处"},
        {"key": "listen", "label": "对外监听端口",
         "desc": "网关 nginx 对外提供服务的端口。",
         "value": ", ".join(ng.get("listen") or []), "baseline": "28164",
         "status": "info", "tier": "B",
         "impact": "改这里必须同步 .env 的 PUBLIC_PORT，否则客户端连不上。",
         "editable": False, "why": "与 .env 强耦合，需成对修改"},
    ]


def _proxy_items(raw):
    snip = raw.get("snippet") or {}

    def item(key, label, desc, baseline, impact, editable=False, control=None):
        val = snip.get(key, "")
        if isinstance(val, bool):
            val = "是" if val else "否"
        d = {"key": key, "label": label, "desc": desc, "value": val,
             "baseline": baseline,
             "status": "ok" if val == baseline else "warn", "tier": "B",
             "impact": impact, "editable": editable}
        if control:
            d["control"] = control
        if not editable:
            d["why"] = "只读展示"
        return d

    return [
        item("proxy_read_timeout", "读超时",
             "等待 vLLM 返回数据的超时时间。流式输出期间只要有数据就一直续期。",
             "3600s", "长推理可能跑几分钟，调小会在生成中途 504；调大只是兜底更宽容。",
             True),
        item("proxy_send_timeout", "写超时",
             "向后端发送请求体的超时时间。",
             "3600s", "正常情况用不到；与读超时保持一致即可。", True),
        item("proxy_connect_timeout", "连接超时",
             "与后端建立 TCP 连接的等待时间。",
             "10s", "后端挂了时快速失败；调太大只会让客户端多等。", True),
        item("proxy_buffering", "响应缓冲",
             "是否把后端响应先缓存到磁盘/内存再发给客户端。",
             "off", "开着会把 SSE 流式变成「等全部生成完才返回」，首字延迟暴涨。", True),
        item("proxy_request_buffering", "请求缓冲",
             "是否把客户端请求体完整收完再转给后端。",
             "off", "开着会先落盘再转发，大请求延迟变高、磁盘 IO 增加。", True),
        item("drop_authorization", "Key 不下传后端",
             "转发时清空 Authorization 头，避免凭据进入 vLLM 侧日志。",
             "是", "关掉会让完整 Key 出现在容器日志里。", False),
    ]


def _service_items(raw):
    unit = raw.get("unit") or {}
    rt = raw.get("runtime") or {}
    cont = rt.get("container") or {}
    return [
        {"key": "Type", "label": "服务类型", "value": unit.get("Type", ""), "baseline": "oneshot",
         "tier": "C", "status": "ok" if unit.get("Type") == "oneshot" else "warn",
         "impact": "配合 RemainAfterExit 管 compose 生命周期",
         "desc": "systemd 如何管理这个服务（oneshot = 执行一次命令即视为完成）。",
         "editable": False, "why": "需 daemon-reload，本期只读"},
        {"key": "TimeoutStartSec", "label": "启动超时", "value": unit.get("TimeoutStartSec", ""),
         "baseline": "900", "tier": "C",
         "status": "ok" if unit.get("TimeoutStartSec") == "900" else "warn",
         "impact": "重建容器最长等待时间",
         "desc": "启动服务时最多等多久，超时会被 systemd 判为失败。",
         "editable": False, "why": "需 daemon-reload，本期只读"},
        {"key": "Restart", "label": "systemd 重启策略",
         "value": unit.get("Restart", "") or "no", "baseline": "（由容器 restart 策略负责）",
         "tier": "C", "status": "info",
         "impact": "unit 是 oneshot，容器级重启由 docker 的 unless-stopped 承担",
         "desc": "systemd 层的重启策略（这里是 oneshot，实际重启由容器策略负责）。",
         "editable": False, "why": "需 daemon-reload，本期只读"},
        {"key": "container_restart_policy", "label": "容器重启策略",
         "value": "unless-stopped" if cont.get("running") else "—", "baseline": "unless-stopped",
         "tier": "C", "status": "info",
         "impact": "异常退出会自动拉起；但参数写错会反复重启",
         "desc": "容器异常退出后 Docker 是否自动重启它。",
         "editable": False, "why": "在 compose 里定义，本期只读"},
        {"key": "running", "label": "容器状态",
         "value": ("运行中" if cont.get("running") else "已停止") + (
             " · 重启 %s 次" % cont.get("restart_count", 0) if cont.get("restart_count") else ""),
         "baseline": "运行中", "tier": "C",
         "status": "ok" if cont.get("running") else "risk",
         "impact": "启动于 %s" % (cont.get("started_at") or "—"),
         "desc": "推理容器当前是否在运行、重启过几次。",
         "editable": False, "why": "运行态，只读"},
    ]


def _system_items(raw):
    sysd = raw.get("sys") or {}
    return [
        {"key": "memlock", "label": "memlock 限制", "value": sysd.get("memlock", ""),
         "baseline": "unlimited", "tier": "D",
         "status": "ok" if "unlimited" in (sysd.get("memlock") or "") else "warn",
         "impact": "GPU 直接内存访问（RDMA/GPUDirect）需要锁页内存",
         "desc": "进程可锁定内存的上限，GPU 直连通信依赖它。",
         "editable": False, "why": "需重新登录甚至重启生效，本期只读"},
        {"key": "shmmax", "label": "kernel.shmmax", "value": sysd.get("kernel.shmmax", ""),
         "baseline": "≥ 显存总量", "tier": "D", "status": "info",
         "impact": "共享内存段上限",
         "desc": "单个 System V 共享内存段的最大字节数。",
         "editable": False, "why": "内核参数，需重启；本期只读"},
        {"key": "shmall", "label": "kernel.shmall", "value": sysd.get("kernel.shmall", ""),
         "baseline": "≥ 显存总量/页大小", "tier": "D", "status": "info",
         "impact": "共享内存页数上限",
         "desc": "系统可分配的共享内存总页数。",
         "editable": False, "why": "内核参数，需重启；本期只读"},
        {"key": "somaxconn", "label": "net.core.somaxconn", "value": sysd.get("kernel.somaxconn", ""),
         "baseline": "≥ 4096", "tier": "D",
         "status": "ok" if _int(sysd.get("kernel.somaxconn")) >= 4096 else "warn",
         "impact": "高并发下的 accept 队列长度",
         "desc": "已完成三次握手的连接等待被 accept 的队列长度。",
         "editable": False, "why": "内核参数，需重启；本期只读"},
        {"key": "file-max", "label": "fs.file-max", "value": sysd.get("fs.file-max", ""),
         "baseline": "≥ 100000", "tier": "D",
         "status": "ok" if _int(sysd.get("fs.file-max")) >= 100000 else "warn",
         "impact": "全机文件句柄上限",
         "desc": "整个系统能打开的文件句柄总数上限。",
         "editable": False, "why": "内核参数，需重启；本期只读"},
        {"key": "swappiness", "label": "vm.swappiness", "value": sysd.get("vm.swappiness", ""),
         "baseline": "≤ 10", "tier": "D",
         "status": "ok" if _int(sysd.get("vm.swappiness")) <= 10 else "warn",
         "impact": "GPU 机器应尽量少用 swap",
         "desc": "内核把匿名内存换出到 swap 的倾向（0–100）。",
         "editable": False, "why": "内核参数，需重启；本期只读"},
    ]


def _int(v):
    try:
        return int(str(v).strip())
    except Exception:
        return -1


def _checks(raw):
    """跨文件一致性 + 安全项检查。"""
    env = raw.get("env") or {}
    ng = raw.get("nginx") or {}
    snip = raw.get("snippet") or {}
    rt = raw.get("runtime") or {}
    cmd = rt.get("cmd") or []
    out = []

    # 1) MAX_LEN vs nginx 硬编码
    hard = ng.get("hard_max_model_len") or []
    try:
        env_len = int(env.get("MAX_LEN") or 0)
    except ValueError:
        env_len = 0
    if hard and env_len and int(hard[0]) != env_len:
        out.append({
            "level": "warn", "id": "maxlen_mismatch",
            "title": "上下文长度两处不一致",
            "detail": ".env MAX_LEN=%d，但 nginx /v1/models/{id} 返回 max_model_len=%d"
                      % (env_len, int(hard[0])),
            "hint": "客户端按元数据估算上下文会偏小；建议把 nginx 里的硬编码改成变量或对齐",
        })

    # 2) 端口三处对齐
    pairs = [
        ("PORT", (ng.get("upstream") or [""])[0], "vLLM 端口", "nginx upstream"),
        ("PUBLIC_PORT", ", ".join(ng.get("listen") or []), "网关端口", "nginx listen"),
    ]
    for key, actual, a_name, b_name in pairs:
        want = str(env.get(key) or "").strip()
        act = str(actual or "").strip()
        if want and act and want not in act:
            out.append({
                "level": "risk", "id": "port_%s" % key.lower(),
                "title": "%s 与 %s 不一致" % (a_name, b_name),
                "detail": ".env %s=%s，实际 %s=%s" % (key, want, b_name, act),
                "hint": "会导致 502 或端口冲突，改一处必须同步另一处",
            })
    console_port = str(env.get("CONSOLE_PORT") or "").strip()
    pp = " ".join(ng.get("proxy_pass") or [])
    if console_port and pp and console_port not in pp:
        out.append({
            "level": "risk", "id": "console_port",
            "title": "控制台端口与 nginx 不一致",
            "detail": ".env CONSOLE_PORT=%s，nginx 里未出现该端口" % console_port,
            "hint": "鉴权子请求会连不上，表现为全站 401",
        })

    # 3) 改了没重建
    pending = []
    for key in ENV_ORDER:
        meta = ENV_META.get(key) or {}
        arg = meta.get("arg")
        if not arg:
            continue
        live = _cmd_value(cmd, arg)
        val = str(env.get(key) or "").strip()
        if live and val and str(live).strip() != val:
            pending.append("%s：.env=%s / 容器实际=%s" % (key, val, live))
    if pending:
        out.append({
            "level": "warn", "id": "pending_restart",
            "title": "有参数改了但容器还没重建",
            "detail": "；".join(pending[:6]),
            "hint": "docker compose restart 不会重读 .env，必须 up -d --force-recreate",
        })

    # 4) 安全项
    if ng.get("cors_default") == "*":
        out.append({
            "level": "risk", "id": "cors_wildcard",
            "title": "CORS 允许任意来源",
            "detail": "Access-Control-Allow-Origin 默认 *，任意网页都能跨域调用模型",
            "hint": "改为域名白名单；改之前先确认现有浏览器客户端来源",
        })
    if ng.get("allow_query_key"):
        out.append({
            "level": "risk", "id": "query_key",
            "title": "允许 URL 传 Key",
            "detail": "?api_key= 会被 nginx 的 $request 记进 access.log，凭据落盘",
            "hint": "关闭前先盘点仍在用 URL 传参的调用方",
        })
    if not ng.get("tls"):
        out.append({
            "level": "risk", "id": "no_tls",
            "title": "网关未启用 TLS",
            "detail": "28164 为明文 HTTP，Key 与请求体可被抓包",
            "hint": "上证书需要域名/内部 CA，属 B 类改动（reload 生效）",
        })
    if ng.get("server_tokens") != "off":
        out.append({
            "level": "warn", "id": "server_tokens",
            "title": "版本号对外可见",
            "detail": "nginx 默认在响应头与错误页回显版本",
            "hint": "在 server 块加 server_tokens off;（reload 生效）",
        })
    if not ng.get("auth_request"):
        out.append({
            "level": "risk", "id": "no_auth",
            "title": "鉴权子请求缺失",
            "detail": "location 里没有 auth_request，任何人都能不带 Key 调用",
            "hint": "立即核对 nginx 配置",
        })
    if env.get("BIND_HOST") not in ("127.0.0.1", "localhost"):
        out.append({
            "level": "risk", "id": "bind_public",
            "title": "vLLM 绑定到非本机地址",
            "detail": "BIND_HOST=%s，VLLM 端口会绕过 nginx 鉴权直接暴露" % env.get("BIND_HOST"),
            "hint": "应为 127.0.0.1，由 nginx 统一鉴权",
        })
    if str(env.get("EXTRA_ARGS") or "").strip():
        out.append({
            "level": "info", "id": "extra_args",
            "title": "附加命令行参数已启用",
            "detail": "EXTRA_ARGS=%s" % env.get("EXTRA_ARGS"),
            "hint": "本身不是问题；但它会覆盖上面的同名参数，排查异常时先确认这里",
        })
    if snip.get("proxy_buffering") != "off":
        out.append({
            "level": "warn", "id": "buffering",
            "title": "响应缓冲未关闭",
            "detail": "proxy_buffering=%s，会导致流式输出一次性返回" % snip.get("proxy_buffering"),
            "hint": "应为 off",
        })

    # 5) 文件权限
    for path, meta in (raw.get("files") or {}).items():
        if not meta.get("exists"):
            out.append({"level": "warn", "id": "missing_%s" % path,
                        "title": "配置文件缺失", "detail": path, "hint": "确认路径是否正确"})
            continue
        if path.endswith(".env") and meta.get("mode") not in ("0600", "0640", "0660"):
            out.append({
                "level": "warn", "id": "env_perm",
                "title": ".env 权限偏宽",
                "detail": "%s 权限 %s" % (path, meta.get("mode")),
                "hint": "建议 0640，仅 root 与运维组可读",
            })

    # 6) nginx 配置语法
    nt = rt.get("nginx_test") or ""
    if "successful" not in nt:
        out.append({"level": "risk", "id": "nginx_test",
                    "title": "nginx -t 未通过", "detail": nt[:200], "hint": "先修语法再谈其他"})

    # 7) 控制台是否直接对外
    cp = str(env.get("CONSOLE_PORT") or "")
    for p in (rt.get("listen") or []):
        if str(p.get("port")) == cp and p.get("addr") in ("0.0.0.0", "*"):
            out.append({
                "level": "warn", "id": "console_exposed",
                "title": "控制台端口对外监听",
                "detail": "CONSOLE_PORT=%s 绑定在 0.0.0.0，未限制来源" % cp,
                "hint": "控制台只承载 Key 校验与内部 API；建议绑 127.0.0.1 或用 iptables 白名单，"
                        "且注意当前 iptables 规则未持久化，重启即失效",
            })
            break

    if not out:
        out.append({"level": "ok", "id": "all_good", "title": "未发现配置漂移或安全缺口",
                    "detail": "所有检查项通过", "hint": ""})
    order = {"risk": 0, "warn": 1, "ok": 2}
    out.sort(key=lambda x: order.get(x["level"], 3))
    return out


def build(raw):
    """把原始盘点结果组装成前端直接可用的结构。"""
    groups = []
    for g in GROUPS:
        if g["id"] == "vllm":
            items = _env_items(raw)
        elif g["id"] == "gateway":
            items = _gateway_items(raw)
        elif g["id"] == "proxy":
            items = _proxy_items(raw)
        elif g["id"] == "service":
            items = _service_items(raw)
        else:
            items = _system_items(raw)
        groups.append(dict(g, items=items))

    # 变更历史：按 key 归并，保留最近 20 条（前端固定高度滚动展示）
    by_key = {}
    for c in (raw.get("changes") or []):
        k = c.get("key")
        if k:
            by_key.setdefault(k, []).append(c)

    for g in groups:
        for it in g["items"]:
            it["baseline_why"] = BASELINE_WHY.get(it["key"], "")
            it["cat"] = "security" if it["key"] in SECURITY_KEYS else "perf"
            hist = by_key.get(it["key"]) or []
            it["history"] = [{
                "ts": h.get("ts", ""),
                "user": h.get("user") or "—",
                "old": h.get("old", ""),
                "new": h.get("new", ""),
                "result": h.get("result", ""),
            } for h in hist[-20:][::-1]]

    # 把可写项的控件定义合并进来（统一在 EDITABLE 里维护）
    for g in groups:
        for it in g["items"]:
            spec = EDITABLE.get(it["key"])
            if spec and it.get("editable"):
                it["control"] = spec
            elif spec:
                it["control"] = spec

    checks = _checks(raw)
    stats = {"total": 0, "ok": 0, "warn": 0, "risk": 0, "pending": 0, "info": 0}
    for g in groups:
        for it in g["items"]:
            stats["total"] += 1
            st = it.get("status") or "info"
            stats[st] = stats.get(st, 0) + 1
    stats["security"] = sum(1 for g in groups for i in g["items"] if i.get("cat") == "security")
    stats["perf"] = sum(1 for g in groups for i in g["items"] if i.get("cat") == "perf")
    stats["changes"] = len(raw.get("changes") or [])
    stats["checks_risk"] = sum(1 for c in checks if c["level"] == "risk")
    stats["checks_warn"] = sum(1 for c in checks if c["level"] == "warn")

    rt = raw.get("runtime") or {}
    return {
        "ok": True,
        "collected_at": raw.get("collected_at", ""),
        "files": raw.get("files") or {},
        "groups": groups,
        "checks": checks,
        "stats": stats,
        "runtime": {
            "container": rt.get("container") or {},
            "cmd": rt.get("cmd") or [],
            "listen": rt.get("listen") or [],
            "docker": rt.get("docker", ""),
            "nginx_version": rt.get("nginx_version", ""),
            "nginx_test": rt.get("nginx_test", ""),
            "presets": rt.get("presets") or [],
        },
        "mode": "readonly",
    }
