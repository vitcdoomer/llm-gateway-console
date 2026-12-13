# -*- coding: utf-8 -*-
"""告警事件采集器。

职责：定期用告警规则评估指标，把「进入告警」和「恢复」记成事件。
与 alerts.RuleEngine 的分工：
    - RuleEngine：判断是否越线 + 冷却（决定要不要发通知）
    - 本模块：维护事件状态机（firing / resolved），保证一条故障只产生一对记录

状态机规则：
    1. 命中且当前无 firing 事件  → 记一条 firing
    2. 连续 N 次未命中且有 firing → 记一条 resolved（防抖动，默认 2 次）
    3. 进程重启后从 EventStore 恢复状态，不会把持续中的故障重复记一遍

采集的指标来源由外部注入（get_metrics），默认接看板的 collect_metrics()。
"""
import threading
import time
import traceback

from . import alerts as alert_mod


class AlertCollector(threading.Thread):
    SEC_DEFAULTS = {
        "enabled": True,
        "allow_users": ["root", "ubuntu"],   # 实际名单请写进 config.json
        "allow_ips": ["127.0.0.1"],          # 实际出口 IP 请写进 config.json
        "allow_cidrs": [],                   # 实际网段请写进 config.json
        "bruteforce_window_sec": 600,
        "bruteforce_threshold": 5,
        "cooldown_sec": 600,
    }

    # 安全类告警的推荐处置步骤（rule_id → 步骤）
    SEC_SOLUTIONS = {
        "sec_bruteforce": "① 确认来源 IP 是否内网；② 非内网立即 fail2ban 封禁；"
                          "③ 查 auth.log 该 IP 的完整尝试记录；④ 必要时调整 SSH 端口与禁用密码登录",
        "sec_invalid_user": "① 确认是否为内部同事输错用户名；② 非内部则视为扫描，加 fail2ban；"
                            "③ 观察该 IP 后续是否有成功登录",
        "sec_unknown_account": "① 立即 disable 该账号并改密；② 查是否新同事未登记；"
                               "③ 核对登录后的命令历史与操作痕迹",
        "sec_foreign_ip": "① 确认是否为已授权的新接入点；② 未授权则收紧白名单并封该 IP；"
                          "③ 通知对应使用人核实",
        "sec_account_change": "① 确认是否为授权变更（用户管理流程）；② 未授权立即回滚并改密；"
                              "③ 查 who/wtmp 确认操作来源",
    }

    def __init__(self, store, get_metrics, get_rules, interval=60,
                 resolve_confirm=2, logger=None, sectrace=None, sec_conf=None):
        super(AlertCollector, self).__init__(daemon=True)
        self.store = store
        self.get_metrics = get_metrics
        self.get_rules = get_rules
        self.interval = interval
        self.resolve_confirm = resolve_confirm
        self.logger = logger
        self.sectrace = sectrace
        self.sec_conf = dict(self.SEC_DEFAULTS)
        self.sec_conf.update(sec_conf or {})
        self.stopping = threading.Event()
        self._miss_streak = {}
        self._fail_window = {}
        self._cool = {}
        self._last_run = ""
        self._last_sec_run = ""
        self._last_error = ""
        self._ticks = 0

    # ------------------------------------------------------------ 工具
    def _log(self, msg, level="info"):
        if self.logger:
            try:
                getattr(self.logger, level)(msg)
                return
            except Exception:
                pass
        print("[alert-collector] %s" % msg)

    @staticmethod
    def _eval(actual, op, threshold):
        fn = alert_mod.RuleEngine.OPS.get(op or ">")
        if not fn:
            return False
        try:
            return bool(fn(float(actual), float(threshold)))
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _fmt(v):
        if isinstance(v, float):
            if abs(v) >= 1000:
                return "%.0f" % v
            if abs(v) >= 1:
                return "%.2f" % v
            return "%.4f" % v
        return str(v)

    # ------------------------------------------------------------ 主循环
    def run(self):
        self._log("采集器启动，间隔 %ds，恢复确认 %d 次" % (self.interval, self.resolve_confirm))
        # 启动时先跑一次，避免刚重启的空白期
        time.sleep(3)
        while not self.stopping.is_set():
            try:
                self.tick()
                self.security_tick()
            except Exception as exc:
                self._last_error = str(exc)[:200]
                self._log("tick 异常：%s" % self._last_error, "error")
                traceback.print_exc()
            self.stopping.wait(self.interval)

    def tick(self):
        flat = self.get_metrics() or {}
        rules = self.get_rules() or []
        opened = self.store.open_events()
        now = time.strftime("%Y-%m-%d %H:%M:%S")
        new_events = []
        resolved = []

        for r in rules:
            if not r.get("enabled", True):
                continue
            rid = r.get("id") or r.get("metric")
            metric = r.get("metric")
            if not rid or metric not in flat:
                continue
            actual = flat.get(metric)
            if actual is None:
                continue
            threshold = r.get("value")
            op = r.get("op", ">")
            hit = self._eval(actual, op, threshold)

            if hit:
                self._miss_streak[rid] = 0
                if rid not in opened:
                    detail = "%s = %s（阈值 %s %s）" % (
                        metric, self._fmt(actual), op, self._fmt(threshold))
                    ev = self.store.append({
                        "ts": now,
                        "type": r.get("type") or "resource",
                        "rule_id": rid,
                        "name": r.get("name") or rid,
                        "level": r.get("level") or "P2",
                        "status": "firing",
                        "metric": metric,
                        "actual": actual,
                        "threshold": threshold,
                        "op": op,
                        "detail": detail,
                        # 推荐处置步骤：随规则下发，值班看到即知道该做什么
                        "solution": r.get("solution") or "",
                        # 处理过程由人工在告警页填写，未处理时为空
                        "process": "",
                        "source": r.get("source") or "prometheus",
                    })
                    new_events.append(ev)
                    self._log("触发 [%s] %s：%s" % (ev.get("level"), ev.get("name"), detail))
            else:
                if rid in opened:
                    streak = self._miss_streak.get(rid, 0) + 1
                    self._miss_streak[rid] = streak
                    if streak >= self.resolve_confirm:
                        ev0 = opened[rid]
                        detail = "%s 已回到 %s（阈值 %s %s）" % (
                            metric, self._fmt(actual), op, self._fmt(threshold))
                        self.store.resolve(ev0["id"], ts=now, detail=detail,
                                           day=(ev0.get("ts") or now)[:10])
                        resolved.append(ev0)
                        self._miss_streak[rid] = 0
                        self._log("恢复 [%s] %s：%s" % (
                            ev0.get("level"), ev0.get("name"), detail))
                else:
                    self._miss_streak[rid] = 0

        self._ticks += 1
        self._last_run = now
        if new_events or resolved:
            self._log("本轮 +%d 触发 / -%d 恢复" % (len(new_events), len(resolved)))
        return new_events, resolved

    # -------------------------------------------------------- 安全事件
    def _ip_allowed(self, ip):
        if not ip:
            return True
        if ip in (self.sec_conf.get("allow_ips") or []):
            return True
        for p in (self.sec_conf.get("allow_cidrs") or []):
            if p and ip.startswith(p):
                return True
        return False

    def _user_allowed(self, user):
        return (user or "") in (self.sec_conf.get("allow_users") or [])

    def _cool_ok(self, key, now):
        span = int(self.sec_conf.get("cooldown_sec", 600))
        if now - (self._cool.get(key) or 0) < span:
            return False
        self._cool[key] = now
        if len(self._cool) > 500:
            for k in [k for k, t in self._cool.items() if now - t > span * 2]:
                self._cool.pop(k, None)
        return True

    def _emit_sec(self, rule_id, name, level, detail, ts, user="", ip=""):
        ev = self.store.append({
            "ts": ts or time.strftime("%Y-%m-%d %H:%M:%S"),
            "type": "security",
            "rule_id": rule_id,
            "name": name,
            "level": level,
            "status": "firing",
            "metric": "", "actual": "", "threshold": "", "op": "",
            "detail": detail,
            "solution": self.SEC_SOLUTIONS.get(rule_id, ""),
            "process": "",
            "source": "auth.log",
            "user": user, "ip": ip,
        })
        self._log("安全告警 [%s] %s：%s" % (level, name, detail))
        return ev

    def security_tick(self):
        """消费 auth.log 增量事件，按白名单与窗口规则产出安全告警。"""
        if not self.sectrace or not self.sec_conf.get("enabled", True):
            return []
        data = self.sectrace.fetch()
        if not data.get("ok"):
            if data.get("error"):
                self._last_error = data.get("error")
            return []

        events = data.get("events") or []
        now = time.time()
        out = []
        win = int(self.sec_conf.get("bruteforce_window_sec", 600))
        thr = int(self.sec_conf.get("bruteforce_threshold", 5))
        allow_users = "/".join(self.sec_conf.get("allow_users") or [])

        for ev in events:
            kind = ev.get("kind")
            ts = ev.get("ts")
            user = ev.get("user") or ""
            ip = ev.get("ip") or ""

            if kind == "login_fail":
                lst = [t for t in (self._fail_window.get(ip) or []) if now - t <= win]
                lst.append(now)
                self._fail_window[ip] = lst
                if len(lst) >= thr and self._cool_ok("brute:%s" % ip, now):
                    out.append(self._emit_sec(
                        "sec_bruteforce", "暴力破解尝试", "P1",
                        "%s 在 %d 分钟内失败 %d 次（阈值 %d）" % (
                            ip or "未知来源", win // 60, len(lst), thr),
                        ts, user, ip))
            elif kind == "invalid_user":
                if self._cool_ok("invalid:%s:%s" % (ip, user), now):
                    out.append(self._emit_sec(
                        "sec_invalid_user", "未授权用户尝试登录", "P1",
                        "来源 %s · 尝试用户名 %s" % (ip or "未知", user or "未知"),
                        ts, user, ip))
            elif kind == "login_ok":
                if not self._user_allowed(user):
                    if self._cool_ok("baduser:%s" % user, now):
                        out.append(self._emit_sec(
                            "sec_unknown_account", "未知账号登录成功", "P1",
                            "账号 %s 不在白名单（%s），来源 %s" % (
                                user, allow_users, ip or "未知"),
                            ts, user, ip))
                elif not self._ip_allowed(ip):
                    if self._cool_ok("badip:%s" % ip, now):
                        out.append(self._emit_sec(
                            "sec_foreign_ip", "白名单外 IP 登录成功", "P2",
                            "来源 %s 不在白名单，账号 %s" % (ip or "未知", user),
                            ts, user, ip))
            elif kind == "user_change":
                detail = ev.get("detail") or ""
                if self._cool_ok("userchg:%s" % detail[:40], now):
                    out.append(self._emit_sec(
                        "sec_account_change", "账号变更", "P0", detail, ts))

        self._last_sec_run = time.strftime("%Y-%m-%d %H:%M:%S")
        if out:
            self._log("本轮安全告警 %d 条" % len(out))
        return out

    # ------------------------------------------------------------ 控制
    def stop(self):
        self.stopping.set()

    def status(self):
        return {
            "running": self.is_alive() and not self.stopping.is_set(),
            "interval": self.interval,
            "ticks": self._ticks,
            "last_run": self._last_run,
            "last_sec_run": self._last_sec_run,
            "sectrace": bool(self.sectrace),
            "sec_users": self.sec_conf.get("allow_users") or [],
            "sec_ips": (self.sec_conf.get("allow_ips") or [])
                       + (self.sec_conf.get("allow_cidrs") or []),
            "last_error": self._last_error,
        }
