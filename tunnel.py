# -*- coding: utf-8 -*-
"""node SSH 隧道服务

用途：当 node 只对外开放一个 SSH 端口（52222）时，用一条 SSH 连接把
      node 上的各 exporter 端口转发到本机 127.0.0.1，供 Prometheus 抓取。

链路：
    Prometheus → 127.0.0.1:49100 ─┐
               127.0.0.1:49400 ─┼─ SSH(52222) ─→ 203.0.113.10 本地端口
               127.0.0.1:49401 ─┤
               127.0.0.1:49402 ─┤
               127.0.0.1:49403 ─┤
               127.0.0.1:49404 ─┘
    SSH 客户端 → 127.0.0.1:50022 ─── SSH(52222) ─→ 203.0.113.10:22
               （本地 22 端口不动，避免与 Windows 自身 SSH 冲突）

安全：
    - 只监听 127.0.0.1，不对外暴露
    - 口令从 data/.node.cred 读取，不进命令行、不进日志
    - 通道按连接独立，异常只影响单条连接

运维：
    - 断线自动重连（间隔 5s），SSH keepalive 30s
    - 日志 data/tunnel.log，超过 5MB 自动轮转
    - 单实例锁 data/tunnel.pid，防止重复启动
"""
import logging
import logging.handlers
import os
import select
import socket
import sys
import threading
import time

import paramiko

BASE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(BASE, "data")
CRED = os.path.join(DATA, ".node.cred")
LOG_PATH = os.path.join(DATA, "tunnel.log")
PID_PATH = os.path.join(DATA, "tunnel.pid")

HOST = "203.0.113.10"
SSH_PORT = 52222
USER = "root"
# (本地监听端口, 远程目标端口)
FORWARDS = [(50022, 22), (49100, 49100), (49400, 49400),
            (49401, 49401), (49402, 49402), (49403, 49403), (49404, 49404)]
RECONNECT_DELAY = 5
KEEPALIVE = 30

os.makedirs(DATA, exist_ok=True)


def setup_log():
    lg = logging.getLogger("tunnel")
    lg.setLevel(logging.INFO)
    fmt = logging.Formatter("%(asctime)s %(levelname)s %(message)s", "%Y-%m-%d %H:%M:%S")
    fh = logging.handlers.RotatingFileHandler(LOG_PATH, maxBytes=5 * 1024 * 1024,
                                              backupCount=3, encoding="utf-8")
    fh.setFormatter(fmt)
    lg.addHandler(fh)
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    lg.addHandler(sh)
    return lg


log = setup_log()


def read_password():
    with open(CRED, "r", encoding="utf-8") as f:
        pw = f.read().strip()
    if not pw:
        raise RuntimeError("凭据文件为空：%s" % CRED)
    return pw


class Tunnel(object):
    def __init__(self):
        self.transport = None
        self.client = None
        self.lock = threading.Lock()
        self.stopping = False
        self.need_rebuild = False
        self.fail_streak = 0
        self.stat = {"conn_total": 0, "conn_fail": 0, "reconnect": 0, "last_ok": ""}

    # ---------------------------------------------------------------- SSH
    def _close_client(self):
        cli = self.client
        self.client = None
        self.transport = None
        if cli is not None:
            try:
                cli.close()
            except Exception:
                pass

    def connect(self):
        pw = read_password()
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        cli.connect(HOST, SSH_PORT, USER, pw, timeout=15, banner_timeout=15,
                    auth_timeout=15, look_for_keys=False, allow_agent=False)
        tr = cli.get_transport()
        tr.set_keepalive(KEEPALIVE)
        with self.lock:
            self.client = cli
            self.transport = tr
        self.fail_streak = 0
        self.need_rebuild = False
        log.info("SSH 已连接 %s:%d", HOST, SSH_PORT)

    def _mark_fail(self, port, why):
        """连续失败说明 transport 已失效但 is_active() 仍为真（SSH 侧已断），
        必须主动重建，否则会持续占用对端 MaxSessions 直至耗尽。"""
        self.fail_streak += 1
        self.stat["conn_fail"] += 1
        if "Timeout" not in str(why):
            log.warning("转发 :%d 异常（连续 %d 次）：%s", port, self.fail_streak, str(why)[:110])
        if self.fail_streak >= 3:
            log.warning("连续失败 %d 次，标记重建 SSH 连接", self.fail_streak)
            self.need_rebuild = True

    def watchdog(self):
        while not self.stopping:
            tr = self.transport
            stale = (tr is not None and tr.is_active()
                     and self.fail_streak > 0
                     and time.time() - self._last_good() > 60)
            if self.need_rebuild or tr is None or not tr.is_active() or stale:
                log.warning("SSH 连接需要重建（need_rebuild=%s active=%s streak=%d）",
                            self.need_rebuild, bool(tr and tr.is_active()), self.fail_streak)
                self.stat["reconnect"] += 1
                self._close_client()
                try:
                    self.connect()
                    self.stat["last_ok"] = time.strftime("%Y-%m-%d %H:%M:%S")
                    log.info("重连成功")
                except Exception as exc:
                    log.error("重连失败：%s", str(exc)[:180])
                    time.sleep(RECONNECT_DELAY)
                    continue
            time.sleep(5)

    def _last_good(self):
        v = self.stat.get("_last_good_ts") or 0
        return v

    # ------------------------------------------------------------ forward
    def serve(self, local_port, remote_port):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind(("127.0.0.1", local_port))
            srv.listen(64)
        except OSError as exc:
            log.error("监听 127.0.0.1:%d 失败：%s", local_port, exc)
            return
        log.info("本地监听 127.0.0.1:%d → %s:%d", local_port, HOST, remote_port)
        while not self.stopping:
            try:
                conn, addr = srv.accept()
            except OSError:
                break
            threading.Thread(target=self.pump, args=(conn, local_port, remote_port),
                             daemon=True).start()

    def pump(self, conn, local_port, remote_port):
        tr = self.transport
        if tr is None or not tr.is_active():
            self._mark_fail(local_port, "transport 不可用")
            try:
                conn.close()
            except Exception:
                pass
            return
        ch = None
        try:
            ch = tr.open_channel("direct-tcpip", ("127.0.0.1", remote_port),
                                 conn.getpeername(), timeout=15)
            self.stat["conn_total"] += 1
            self.fail_streak = 0
            self.stat["_last_good_ts"] = time.time()
            while True:
                r, _, _ = select.select([conn, ch], [], [], 120)
                if conn in r:
                    data = conn.recv(65536)
                    if not data:
                        break
                    ch.sendall(data)
                if ch in r:
                    data = ch.recv(65536)
                    if not data:
                        break
                    conn.sendall(data)
                    self.stat["_last_good_ts"] = time.time()
        except Exception as exc:
            self._mark_fail(local_port, exc)
        finally:
            if ch is not None:
                try:
                    ch.close()
                except Exception:
                    pass
            try:
                conn.close()
            except Exception:
                pass

    # ---------------------------------------------------------------- run
    def run(self):
        self.connect()
        self.stat["last_ok"] = time.strftime("%Y-%m-%d %H:%M:%S")
        for lp, rp in FORWARDS:
            threading.Thread(target=self.serve, args=(lp, rp), daemon=True).start()
        threading.Thread(target=self.watchdog, daemon=True).start()
        log.info("隧道服务就绪，%d 条转发：%s", len(FORWARDS),
                 ",".join("%d->%d" % (lp, rp) for lp, rp in FORWARDS))
        while not self.stopping:
            time.sleep(60)
            log.info("状态 连接=%d 失败=%d 重连=%d",
                     self.stat["conn_total"], self.stat["conn_fail"], self.stat["reconnect"])


def single_instance():
    if os.path.exists(PID_PATH):
        try:
            with open(PID_PATH, "r") as f:
                old = int(f.read().strip())
            os.kill(old, 0)
            print("已有实例在运行（pid=%d），退出" % old)
            sys.exit(0)
        except Exception:
            pass
    with open(PID_PATH, "w") as f:
        f.write(str(os.getpid()))


def main():
    single_instance()
    try:
        Tunnel().run()
    except KeyboardInterrupt:
        log.info("收到中断，退出")
    finally:
        try:
            os.remove(PID_PATH)
        except Exception:
            pass


if __name__ == "__main__":
    main()
