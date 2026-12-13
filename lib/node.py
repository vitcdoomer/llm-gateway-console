# -*- coding: utf-8 -*-
"""node 数据访问层：通过 SSH 读取 203.0.113.10 的只读数据。

设计要点：
- 单连接复用 + 断线重连，避免每次请求都握手（约 0.6s）
- 所有操作只读，不做任何写操作；写操作单独在 keys.py 里实现并带备份
- 线程安全（看板是多线程 HTTP 服务）
"""
import json
import threading
import time

try:
    import paramiko
except ImportError:  # pragma: no cover
    paramiko = None


class NodeError(Exception):
    pass


class NodeClient:
    """到 203.0.113.10 的只读 SSH 客户端。"""

    def __init__(self, host, port=22, user="root", password="", key_file="",
                 timeout=12, idle_reconnect=300):
        self.host = host
        self.port = port
        self.user = user
        self.password = password
        self.key_file = key_file
        self.timeout = timeout
        self.idle_reconnect = idle_reconnect
        self._lock = threading.RLock()
        self._client = None
        self._last_use = 0.0
        self._last_error = ""

    # ---------- 连接管理 ----------
    def _connect(self):
        if paramiko is None:
            raise NodeError("paramiko 未安装：python -m pip install paramiko")
        cli = paramiko.SSHClient()
        cli.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        kwargs = dict(
            hostname=self.host,
            port=self.port,
            username=self.user,
            timeout=self.timeout,
            banner_timeout=self.timeout,
            auth_timeout=self.timeout,
            look_for_keys=False,
            allow_agent=False,
        )
        if self.key_file:
            kwargs["key_filename"] = self.key_file
            kwargs["look_for_keys"] = True
        else:
            kwargs["password"] = self.password
        cli.connect(**kwargs)
        self._client = cli
        self._last_use = time.time()
        return cli

    def _get(self):
        with self._lock:
            need = (
                self._client is None
                or not self._client.get_transport()
                or not self._client.get_transport().is_active()
                or (time.time() - self._last_use) > self.idle_reconnect
            )
            if need:
                self.close()
                self._connect()
            self._last_use = time.time()
            return self._client

    def close(self):
        with self._lock:
            if self._client is not None:
                try:
                    self._client.close()
                except Exception:
                    pass
                self._client = None

    # ---------- 基础执行 ----------
    def exec_stream(self, command, timeout=None):
        """执行命令并返回流式 stdout，供大文件传输分块读取。
    
        与 exec() 的区别：不把输出全读进内存。调用方负责遍历读取并
        最终 recv_exit_status()。锁只覆盖取连接这一步，多 channel 可并发。
        """
        with self._lock:
            cli = self._get()
        self._last_use = time.time()
        return cli.exec_command(command, timeout=timeout)

    def exec(self, command, timeout=25):
        """执行只读命令，返回 (stdout, stderr, exit_code)。"""
        with self._lock:
            for attempt in (1, 2):
                try:
                    cli = self._get()
                    stdin, stdout, stderr = cli.exec_command(command, timeout=timeout)
                    out = stdout.read().decode("utf-8", "replace")
                    err = stderr.read().decode("utf-8", "replace")
                    code = stdout.channel.recv_exit_status()
                    self._last_use = time.time()
                    return out, err, code
                except Exception as exc:  # 断线重连一次
                    self._last_error = "%s: %s" % (type(exc).__name__, exc)
                    self.close()
                    if attempt == 2:
                        raise NodeError("SSH 执行失败：%s" % self._last_error)
            return "", "", 1

    # ---------- 业务读取 ----------
    def read_json(self, path):
        """读取远端 JSON 文件。"""
        cmd = "cat %s 2>/dev/null" % _q(path)
        out, err, code = self.exec(cmd, timeout=15)
        if code != 0 or not out.strip():
            raise NodeError("读取 %s 失败（exit=%s）：%s" % (path, code, err.strip()[:200]))
        try:
            return json.loads(out)
        except json.JSONDecodeError as exc:
            raise NodeError("解析 %s 失败：%s" % (path, exc))

    def tail_lines(self, path, lines=20000):
        """读取文件尾部若干行（避免全量拉取大文件）。"""
        cmd = "tail -n %d %s 2>/dev/null" % (int(lines), _q(path))
        out, err, code = self.exec(cmd, timeout=30)
        if code != 0:
            raise NodeError("读取 %s 尾部失败（exit=%s）" % (path, code))
        return out.splitlines()

    def read_logs(self, path, max_files=8, max_lines=200000):
        """读取日志（含轮转文件），按时间从旧到新返回。

        nginx 的 logrotate 会生成 .1 / .2.gz 等，只看当前文件会漏掉历史。
        用 `ls -tr` 按修改时间升序，取最后 max_files 个文件再 zcat，
        天然得到旧 -> 新的顺序。
        """
        cmd = (
            'ls -1tr %s* 2>/dev/null | tail -n %d | xargs -r -d "\n" zcat -f 2>/dev/null'
            ' | tail -n %d'
        ) % (_q(path), int(max_files), int(max_lines))
        out, err, code = self.exec(cmd, timeout=90)
        if code != 0 and not out:
            raise NodeError("读取日志失败（exit=%s）：%s" % (code, (err or "")[:200]))
        return out.splitlines()

    def stat_file(self, path):
        """返回文件的 size/mtime（用于增量判断）。"""
        cmd = "stat -c '%%s %%Y' %s 2>/dev/null" % _q(path)
        out, _, code = self.exec(cmd, timeout=10)
        if code != 0 or not out.strip():
            return None
        parts = out.split()
        if len(parts) < 2:
            return None
        return {"size": int(parts[0]), "mtime": int(parts[1])}

    def healthy(self):
        """连通性探测，返回 (ok, 延迟ms, 错误信息)。"""
        t0 = time.time()
        try:
            self.exec("echo __ok__", timeout=8)
            return True, int((time.time() - t0) * 1000), ""
        except Exception as exc:
            return False, int((time.time() - t0) * 1000), str(exc)[:200]


def _q(path):
    """shell 单引号转义。"""
    return "'" + str(path).replace("'", "'\\''") + "'"
