# -*- coding: utf-8 -*-
"""定时任务调度器。

跑在看板进程里（146 上，服务开机自启），不依赖任何客户端开机。

三类任务：
    1. 每日配置备份      —— 配置里的 conf_daily（默认 00:00），每天一次
    2. 一次性全量备份    —— 配置里的 full_once（形如 2026-11-16 22:00），执行后置位不再跑
    3. 保留期清理        —— 随每日备份一起做，删超过 keep_days 的配置备份目录

时间判断用「上次执行日期」而非精确分钟，这样：
    - 服务在 00:00 之后才启动，当天仍会补一次
    - 服务重启不会重复执行

状态文件：data/schedule_state.json
"""
import datetime
import json
import os
import shutil
import threading
import time


class Scheduler(threading.Thread):
    def __init__(self, checks, fullbackup, conf, state_path, logger=None):
        super(Scheduler, self).__init__(daemon=True)
        self.checks = checks
        self.fullbackup = fullbackup
        self.conf = conf or {}
        self.state_path = state_path
        self.logger = logger
        self.stopping = threading.Event()
        self.conf_daily = self.conf.get("conf_daily") or "00:00"
        self.full_once = (self.conf.get("full_once") or "").strip()
        self.keep_days = int(self.conf.get("keep_days") or 30)
        self.interval = int(self.conf.get("check_interval") or 30)

    # ------------------------------------------------------------ 状态
    def _load(self):
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def _save(self, st):
        try:
            os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
            tmp = self.state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(st, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.state_path)
        except Exception:
            pass

    def _log(self, msg):
        if self.logger:
            try:
                self.logger.info(msg)
                return
            except Exception:
                pass
        print("[scheduler] %s" % msg)

    # ------------------------------------------------------------ 清理
    def cleanup(self, root):
        """删 conf_backup / docker_backup 下超过保留期的目录，不动 model_backup。"""
        if not root or not os.path.isdir(root):
            return 0
        cutoff = datetime.datetime.now() - datetime.timedelta(days=self.keep_days)
        removed = 0
        for sub in ("conf_backup", "docker_backup"):
            base = os.path.join(root, sub)
            if not os.path.isdir(base):
                continue
            for name in os.listdir(base):
                p = os.path.join(base, name)
                if not os.path.isdir(p):
                    continue
                try:
                    d = datetime.datetime.strptime(name, "%Y%m%d_%H%M%S")
                except ValueError:
                    continue
                if d < cutoff:
                    try:
                        shutil.rmtree(p, ignore_errors=True)
                        removed += 1
                    except Exception:
                        pass
        if removed:
            self._log("清理过期备份目录 %d 个" % removed)
        return removed

    # ------------------------------------------------------------ 任务
    def _do_conf_backup(self, today):
        st = self._load()
        self._log("开始每日配置备份")
        try:
            result = self.checks.run_backup()
        except Exception as exc:
            st["last_conf_error"] = str(exc)[:160]
            # 失败不标记 last_conf_date，允许当天稍后重试（上限 3 次）
            st["last_conf_fail_date"] = today
            st["last_conf_fail_count"] = st.get("last_conf_fail_count", 0) + 1
            self._save(st)
            self._log("每日配置备份失败：%s" % str(exc)[:120])
            return

        if result.get("ok"):
            st["last_conf_date"] = today
            st["last_conf_fail_count"] = 0
        else:
            st["last_conf_fail_date"] = today
            st["last_conf_fail_count"] = st.get("last_conf_fail_count", 0) + 1
        st["last_conf_time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        st["last_conf_result"] = {
            "ok": bool(result.get("ok")),
            "saved": result.get("saved"),
            "origin": result.get("origin"),
            "dir": result.get("dir"),
            "error": result.get("error", ""),
        }
        self._save(st)
        if result.get("ok"):
            self._log("每日配置备份完成：%d 个文件 → %s (%s)"
                      % (result.get("saved") or 0, result.get("dir") or "", result.get("origin") or ""))
            root = result.get("root") or ""
            self.cleanup(root)
        else:
            self._log("每日配置备份失败：%s" % (result.get("error") or "未知"))

    def _do_full_once(self, st):
        self._log("触发一次性全量备份（%s）" % self.full_once)
        try:
            res = self.fullbackup.start()
        except Exception as exc:
            st["full_done"] = True
            st["full_error"] = str(exc)[:160]
            self._save(st)
            return
        st["full_done"] = True
        st["full_started"] = time.strftime("%Y-%m-%d %H:%M:%S")
        st["full_result"] = res
        self._save(st)

    # ------------------------------------------------------------ 主循环
    def run(self):
        self._log("调度器启动：每日备份 %s，一次性全备份 %s，保留 %d 天"
                  % (self.conf_daily, self.full_once or "(未配置)", self.keep_days))
        time.sleep(5)
        while not self.stopping.is_set():
            try:
                now = datetime.datetime.now()
                today = now.strftime("%Y-%m-%d")
                hhmm = now.strftime("%H:%M")
                st = self._load()

                # 1. 每日配置备份（今天没成功过，且已过设定时刻；失败最多重试 3 次）
                fail_cnt = (st.get("last_conf_fail_count", 0)
                            if st.get("last_conf_fail_date") == today else 0)
                if (hhmm >= self.conf_daily
                        and st.get("last_conf_date") != today
                        and fail_cnt < 3):
                    self._do_conf_backup(today)

                # 2. 一次性全量备份
                if self.full_once and not st.get("full_done"):
                    try:
                        due = datetime.datetime.strptime(self.full_once, "%Y-%m-%d %H:%M")
                    except ValueError:
                        due = None
                    if due and now >= due:
                        self._do_full_once(st)

            except Exception as exc:
                self._log("调度异常：%s" % str(exc)[:160])
            self.stopping.wait(self.interval)

    def stop(self):
        self.stopping.set()

    def status(self):
        st = self._load()
        return {
            "running": self.is_alive() and not self.stopping.is_set(),
            "conf_daily": self.conf_daily,
            "full_once": self.full_once,
            "keep_days": self.keep_days,
            "last_conf_date": st.get("last_conf_date", ""),
            "last_conf_time": st.get("last_conf_time", ""),
            "last_conf_result": st.get("last_conf_result", {}),
            "full_done": bool(st.get("full_done")),
            "full_started": st.get("full_started", ""),
        }
