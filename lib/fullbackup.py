# -*- coding: utf-8 -*-
"""全量备份：把 docker 镜像 tar 与模型权重完整拉到 NAS。

为什么单独一个模块：
    - 500 GB 量级，必须后台线程跑，不能塞进 HTTP 请求
    - 必须分块续传：95 GB 单文件中断一次重来代价太大
    - 与日常配置备份（121 KB）完全不同的量级与失败模式

断点续传机制：
    每个目标文件在 NAS 上的实际大小即为已完成字节数；重跑时用
    `tail -c +N` 从该偏移继续读远端，写入模式为 append。
    已完成的文件（大小相等）直接跳过。

状态文件：data/fullbackup_state.json
    只记录进度与结果，不记录内容。
"""
import json
import os
import shlex
import threading
import time


class FullBackup(object):
    """全量备份执行器。同一时刻只允许一个实例运行。"""

    # 远端路径 → NAS 相对子路径
    TARGETS = [
        {
            "id": "image",
            "name": "docker 镜像 tar",
            "remote": "/srv/backup/vllm-openai-v0.33.0.tar",
            "sub": "docker_backup/image/vllm-openai-v0.33.0.tar",
            "isdir": False,
        },
        {
            "id": "model",
            "name": "模型权重",
            "remote": "/srv/models/example-model-1017",
            "sub": "model_backup/example-model-1017",
            "isdir": True,
        },
    ]

    MAX_FILE_BYTES = 190 * 1024 ** 3   # 单文件上限防护（防误传超大盘）

    def __init__(self, client, checks, state_path):
        self.client = client
        self.checks = checks
        self.state_path = state_path
        self._lock = threading.Lock()
        self._thread = None

    # ------------------------------------------------------------ 状态
    def _load_state(self):
        try:
            with open(self.state_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}

    def _save_state(self, st):
        try:
            os.makedirs(os.path.dirname(self.state_path), exist_ok=True)
            tmp = self.state_path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(st, f, ensure_ascii=False, indent=2)
            os.replace(tmp, self.state_path)
        except Exception:
            pass

    def status(self):
        st = self._load_state()
        # 以本进程线程存活为准：服务重启后状态文件可能残留 running=true
        alive = bool(self._thread is not None and self._thread.is_alive())
        st["running"] = alive
        if not alive and st.get("message") == "传输中…":
            st["message"] = "已中断（服务重启），周五将自动续传"
        return st

    # ------------------------------------------------------------ 远端清单
    def _remote_stat(self, path):
        """返回 (大小, 是否目录)。"""
        cmd = "stat -c '%%s %%F' %s 2>/dev/null" % shlex.quote(path)
        try:
            out, err, code = self.client.exec(cmd, timeout=30)
        except Exception:
            return 0, False
        txt = (out or "").strip()
        if not txt:
            return 0, False
        parts = txt.split()
        try:
            size = int(parts[0])
        except (ValueError, IndexError):
            size = 0
        isdir = len(parts) > 1 and parts[1] == "directory"
        return size, isdir

    def _list_dir(self, path):
        """列目录下所有普通文件的 (相对名, 绝对路径, 大小)。"""
        cmd = ("find %s -maxdepth 1 -type f -printf '%%s\\t%%f\\n' 2>/dev/null | sort -k2"
               % shlex.quote(path))
        try:
            out, err, code = self.client.exec(cmd, timeout=60)
        except Exception:
            return []
        rows = []
        for line in (out or "").splitlines():
            if "\t" not in line:
                continue
            sz, name = line.split("\t", 1)
            try:
                rows.append((name, os.path.join(path, name), int(sz)))
            except ValueError:
                continue
        return rows

    def plan(self):
        """展开成待传输文件清单。"""
        files = []
        for t in self.TARGETS:
            size, isdir = self._remote_stat(t["remote"])
            if isdir:
                subs = self._list_dir(t["remote"])
                for name, full, sz in subs:
                    files.append({
                        "target": t["id"], "name": name, "remote": full,
                        "sub": os.path.join(t["sub"], name), "size": sz,
                    })
            elif size > 0:
                files.append({
                    "target": t["id"], "name": os.path.basename(t["remote"]),
                    "remote": t["remote"], "sub": t["sub"], "size": size,
                })
        return files

    # ------------------------------------------------------------ 传输
    def _transfer(self, remote, dst, expect_size, chunk=8 * 1024 * 1024):
        """从远端 offset 续传。返回 (写入字节数, 错误)。"""
        offset = 0
        if os.path.exists(dst):
            offset = os.path.getsize(dst)
        if offset >= expect_size:
            return 0, ""
        if offset > 0 and offset > expect_size:
            offset = 0

        # tail -c +N 从第 N 字节开始（N 从 1 计），支持任意偏移
        cmd = "tail -c +%d %s 2>/dev/null" % (offset + 1, shlex.quote(remote))
        try:
            stdin, stdout, stderr = self.client.exec_stream(cmd)
        except Exception as exc:
            return 0, "SSH 失败：%s" % str(exc)[:100]

        written = 0
        try:
            mode = "ab" if offset else "wb"
            with open(dst, mode) as f:
                while True:
                    buf = stdout.read(chunk)
                    if not buf:
                        break
                    f.write(buf)
                    written += len(buf)
                    with self._lock:
                        st = self._load_state()
                        st["done_bytes"] = st.get("done_bytes", 0) + len(buf)
                        self._save_state(st)
                f.flush()
                os.fsync(f.fileno())
            stdout.channel.recv_exit_status()
        except Exception as exc:
            return written, "写入失败：%s" % str(exc)[:100]
        return written, ""

    # ------------------------------------------------------------ 主流程
    def _run(self):
        st = self._load_state()
        st.update({
            "running": True,
            "started": time.strftime("%Y-%m-%d %H:%M:%S"),
            "finished": "",
            "error": "",
            "current": "",
            "message": "正在生成清单…",
        })
        self._save_state(st)

        try:
            files = self.plan()
        except Exception as exc:
            st.update({"running": False, "error": "生成清单失败：%s" % str(exc)[:150]})
            self._save_state(st)
            return

        total = sum(x["size"] for x in files)
        root, origin, note = self.checks.pick_root()
        if not root:
            st.update({"running": False,
                       "error": note or "NAS 不可达且无本地回退",
                       "message": "未开始"})
            self._save_state(st)
            return

        st.update({
            "origin": origin,
            "root": root,
            "total_bytes": total,
            "total_files": len(files),
            "done_bytes": 0,
            "done_files": 0,
            "message": note or "传输中…",
        })
        self._save_state(st)

        for i, item in enumerate(files):
            dst = os.path.join(root, item["sub"])
            try:
                os.makedirs(os.path.dirname(dst), exist_ok=True)
            except Exception as exc:
                st["error"] = "建目录失败 %s：%s" % (item["sub"], str(exc)[:80])
                break

            with self._lock:
                st = self._load_state()
                st["current"] = item["name"]
                st["current_index"] = i + 1
                self._save_state(st)

            already = os.path.getsize(dst) if os.path.exists(dst) else 0
            if already >= item["size"] > 0:
                with self._lock:
                    st = self._load_state()
                    st["done_files"] = st.get("done_files", 0) + 1
                    st["done_bytes"] = st.get("done_bytes", 0) + item["size"]
                    self._save_state(st)
                continue

            # 已存在部分时，已计入的字节要扣掉重算
            if already:
                with self._lock:
                    st = self._load_state()
                    st["done_bytes"] = max(0, st.get("done_bytes", 0) - already)
                    self._save_state(st)

            written, err = self._transfer(item["remote"], dst, item["size"])
            if err:
                st = self._load_state()
                st.update({"running": False, "error": "%s：%s" % (item["name"], err)})
                self._save_state(st)
                return
            with self._lock:
                st = self._load_state()
                st["done_files"] = st.get("done_files", 0) + 1
                self._save_state(st)

        st = self._load_state()
        st.update({
            "running": False,
            "finished": time.strftime("%Y-%m-%d %H:%M:%S"),
            "current": "",
            "message": "全部完成" if not st.get("error") else "已中断",
        })
        self._save_state(st)

        # 写一份清单，便于恢复时核对
        try:
            man = os.path.join(root, "model_backup", "_manifest.json")
            os.makedirs(os.path.dirname(man), exist_ok=True)
            with open(man, "w", encoding="utf-8") as f:
                json.dump({"ts": st.get("finished"), "total_bytes": st.get("total_bytes"),
                           "total_files": st.get("total_files"), "root": root},
                          f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def start(self):
        # 只有本进程里确实有活着的线程才算「正在运行」。
        # 服务重启后状态文件可能残留 running=true（进程被强杀没走到收尾），
        # 若只看状态文件会永久拒绝启动，因此以线程存活为准并清理残留标记。
        if self._thread is not None and self._thread.is_alive():
            return {"ok": False, "error": "已有全备份在运行", "status": self._load_state()}

        st = self._load_state()
        if st.get("running"):
            st["running"] = False
            st["error"] = "上次运行被中断（服务重启），本次重新开始"
            self._save_state(st)

        st.update({"running": True, "done_bytes": 0, "done_files": 0, "error": "",
                   "current": "", "message": "准备中…"})
        self._save_state(st)
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()
        return {"ok": True, "message": "全备份已启动", "resumed_from": st.get("done_bytes", 0)}
