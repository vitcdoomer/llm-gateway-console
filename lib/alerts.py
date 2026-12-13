# -*- coding: utf-8 -*-
"""告警发送与规则引擎。

通道：
- SMTP（146 可直连 smtp.qq.com:465）
- Webhook（企业微信 / 钉钉 / 通用 JSON）

规则：在 config.json 的 alert.rules 中定义，支持阈值与冷却期。
"""
import json
import os
import smtplib
import ssl
import threading
import time
from email.header import Header
from email.mime.text import MIMEText
from email.utils import formataddr

try:
    import urllib.request
    import urllib.error
except ImportError:  # pragma: no cover
    pass


class AlertError(Exception):
    pass


# ---------------------------------------------------------------- 发送通道
def send_mail(cfg, subject, body, html=None):
    """发送邮件。cfg: {host, port, ssl, user, password, sender, to:[]}"""
    host = (cfg.get("host") or "").strip()
    if not host:
        raise AlertError("未配置 SMTP 服务器")
    to_list = cfg.get("to") or []
    if isinstance(to_list, str):
        to_list = [x.strip() for x in to_list.split(",") if x.strip()]
    if not to_list:
        raise AlertError("未配置收件人")

    sender = (cfg.get("sender") or cfg.get("user") or "").strip()
    port = int(cfg.get("port") or (465 if cfg.get("ssl", True) else 25))

    msg = MIMEText(html or body, "html" if html else "plain", "utf-8")
    msg["Subject"] = Header(subject, "utf-8")
    msg["From"] = formataddr((str(Header("LLM 网关控制台", "utf-8")), sender))
    msg["To"] = ", ".join(to_list)

    timeout = 15
    if cfg.get("ssl", True):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with smtplib.SMTP_SSL(host, port, timeout=timeout, context=ctx) as s:
            if cfg.get("user"):
                s.login(cfg["user"], cfg.get("password") or "")
            s.sendmail(sender, to_list, msg.as_string())
    else:
        with smtplib.SMTP(host, port, timeout=timeout) as s:
            if cfg.get("starttls"):
                s.starttls(context=ssl._create_unverified_context())
            if cfg.get("user"):
                s.login(cfg["user"], cfg.get("password") or "")
            s.sendmail(sender, to_list, msg.as_string())
    return True


def send_webhook(cfg, title, body):
    """发送 Webhook。cfg: {type: wecom|dingtalk|custom, url, proxy}"""
    url = (cfg.get("url") or "").strip()
    if not url:
        raise AlertError("未配置 Webhook URL")
    kind = (cfg.get("type") or "wecom").lower()

    text = "**%s**\n%s" % (title, body)
    if kind == "wecom":
        payload = {"msgtype": "markdown", "markdown": {"content": text}}
    elif kind == "dingtalk":
        payload = {"msgtype": "markdown",
                   "markdown": {"title": title, "text": text}}
    else:
        payload = {"title": title, "body": body}

    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data,
                                 headers={"Content-Type": "application/json"})
    proxy = (cfg.get("proxy") or "").strip()
    if proxy:
        handler = urllib.request.ProxyHandler({"http": proxy, "https": proxy})
        opener = urllib.request.build_opener(handler)
    else:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

    with opener.open(req, timeout=12) as resp:
        raw = resp.read().decode("utf-8", "replace")
    try:
        js = json.loads(raw)
        code = js.get("errcode", js.get("code", 0))
        if code not in (0, "0", None):
            raise AlertError("Webhook 返回错误：%s" % raw[:200])
    except json.JSONDecodeError:
        pass
    return True


def dispatch(cfg, title, body, html=None):
    """按配置派发到所有启用的通道，返回每个通道的结果。"""
    results = []
    mail_cfg = cfg.get("smtp") or {}
    if mail_cfg.get("enabled"):
        try:
            send_mail(mail_cfg, title, body, html)
            results.append({"channel": "mail", "ok": True})
        except Exception as exc:
            results.append({"channel": "mail", "ok": False, "error": str(exc)[:200]})

    hook_cfg = cfg.get("webhook") or {}
    if hook_cfg.get("enabled"):
        try:
            send_webhook(hook_cfg, title, body)
            results.append({"channel": "webhook", "ok": True})
        except Exception as exc:
            results.append({"channel": "webhook", "ok": False, "error": str(exc)[:200]})

    if not results:
        raise AlertError("没有启用任何告警通道")
    return results


# ---------------------------------------------------------------- 规则引擎
class RuleEngine:
    """简单阈值规则 + 冷却。

    规则格式：
      {"id": "gpu_temp", "name": "GPU 温度过高", "metric": "gpu_temp_max",
       "op": ">", "value": 85, "level": "P1", "enabled": true, "cooldown": 1800}
    """

    OPS = {
        ">": lambda a, b: a > b,
        ">=": lambda a, b: a >= b,
        "<": lambda a, b: a < b,
        "<=": lambda a, b: a <= b,
        "==": lambda a, b: a == b,
        "!=": lambda a, b: a != b,
    }

    def __init__(self, rules, state_path):
        self.rules = rules or []
        self.state_path = state_path
        self._lock = threading.Lock()
        self._state = self._load()

    def _load(self):
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def _save(self):
        try:
            os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
            tmp = self.state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(self._state, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.state_path)
        except Exception:
            pass

    def evaluate(self, metrics):
        """返回本次需要触发的规则列表（已过冷却期）。"""
        fired = []
        now = time.time()
        with self._lock:
            for r in self.rules:
                if not r.get("enabled", True):
                    continue
                metric = r.get("metric")
                if metric not in metrics:
                    continue
                try:
                    actual = float(metrics[metric])
                    threshold = float(r.get("value"))
                except (TypeError, ValueError):
                    continue
                op = self.OPS.get(r.get("op", ">"))
                if not op or not op(actual, threshold):
                    continue

                rid = r.get("id") or metric
                last = float(self._state.get(rid, 0))
                cooldown = float(r.get("cooldown") or 1800)
                if now - last < cooldown:
                    continue

                self._state[rid] = now
                fired.append({
                    "id": rid,
                    "name": r.get("name") or rid,
                    "level": r.get("level") or "P2",
                    "metric": metric,
                    "actual": actual,
                    "threshold": threshold,
                    "op": r.get("op", ">"),
                    "time": time.strftime("%Y-%m-%d %H:%M:%S"),
                })
            if fired:
                self._save()
        return fired

    def reset(self, rule_id=None):
        with self._lock:
            if rule_id:
                self._state.pop(rule_id, None)
            else:
                self._state.clear()
            self._save()


def format_alert_body(items):
    """把触发项格式化成可读文本。"""
    lines = []
    for it in items:
        lines.append("[%s] %s" % (it["level"], it["name"]))
        lines.append("  指标：%s = %s（阈值 %s %s）"
                     % (it["metric"], it["actual"], it["op"], it["threshold"]))
        lines.append("  时间：%s" % it["time"])
        lines.append("")
    return "\n".join(lines).rstrip()
