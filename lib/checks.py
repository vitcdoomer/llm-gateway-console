# -*- coding: utf-8 -*-
"""配置检查：文件存储检查 + 备份检查（NAS 优先，本地回退）。

- storage：调 node 的 filecheck.py --mode storage，判断各处是否可能记录用户输入
- backup ：调 node 清单，与备份目录比对；备份时优先写 NAS，不可达则回退本地

备份目录结构（NAS 与本地一致）：
    <root>/conf_backup/<YYYYMMDD_HHMMSS>/     配置文件
    <root>/docker_backup/<YYYYMMDD_HHMMSS>/   容器定义与镜像信息

NAS 访问说明：
    Windows 服务的 LocalSystem 看不到用户会话里的映射盘，WinRM 网络登录也无法用
    cmdkey 持久化凭据，因此每次备份前用 `net use` 在进程内建立连接。凭据存放在
    config.json 的 backup 段（该文件已在 .gitignore 中排除）。
"""
import base64
import hashlib
import json
import os
import re
import shlex
import subprocess
import time

# 备份目录名：20261116_171619
TS_DIR_RE = re.compile(r"^\d{8}_\d{6}$")


class FileChecks(object):
    SCRIPT = "/opt/llm-gateway/filecheck.py"

    def __init__(self, client, backup_conf=None):
        self.client = client
        self.script = self.SCRIPT
        self.conf = backup_conf or {}
        self.nas_share = (self.conf.get("nas_share") or "").rstrip("\\")
        self.nas_target = self.conf.get("nas_target") or "12-modelServer_backup"
        self.nas_user = self.conf.get("nas_user") or ""
        self.nas_pass = self.conf.get("nas_pass") or ""
        self.local_root = self.conf.get("fallback_local") or ""
        self.keep_days = int(self.conf.get("keep_days") or 30)
        self.last_error = ""

    # ------------------------------------------------------------ 远端调用
    def _call(self, mode, timeout=90):
        cmd = "python3 %s --mode %s 2>/dev/null" % (self.script, mode)
        try:
            out, err, code = self.client.exec(cmd, timeout=timeout)
        except Exception as exc:
            self.last_error = "SSH 执行失败：%s" % str(exc)[:120]
            return {"ok": False, "error": self.last_error, "items": []}
        text = (out or "").strip()
        if not text:
            self.last_error = "无输出（exit=%s）%s" % (code, (err or "")[:80])
            return {"ok": False, "error": self.last_error, "items": []}
        try:
            data = json.loads(text.splitlines()[-1])
        except ValueError:
            self.last_error = "返回非 JSON：%s" % text[:120]
            return {"ok": False, "error": self.last_error, "items": []}
        self.last_error = ""
        data.setdefault("items", [])
        return data

    def storage(self):
        d = self._call("storage")
        d["server_time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        return d

    # ------------------------------------------------------------ NAS
    def nas_root(self):
        if not self.nas_share:
            return ""
        return os.path.join(self.nas_share, self.nas_target)

    def _ensure_nas(self, timeout=25):
        """确保 NAS 共享可访问。已连接时 net use 会报 1219，属正常。"""
        if not self.nas_share:
            return False, "未配置 nas_share"
        msg = ""
        try:
            r = subprocess.run(
                ["net", "use", self.nas_share,
                 "/user:%s" % self.nas_user, self.nas_pass],
                capture_output=True, timeout=timeout)
            msg = ((r.stdout or b"") + (r.stderr or b"")).decode("gbk", "replace").strip()
        except Exception as exc:
            return False, "net use 异常：%s" % str(exc)[:80]

        root = self.nas_root()
        if root and os.path.isdir(root):
            return True, ""
        return False, (msg[:120] or "共享不可访问")

    def pick_root(self):
        """返回 (根目录, 位置标识, 说明)。NAS 优先，失败回退本地。"""
        ok, why = self._ensure_nas()
        if ok:
            return self.nas_root(), "nas", ""
        if self.local_root:
            try:
                os.makedirs(self.local_root, exist_ok=True)
            except Exception:
                pass
            return self.local_root, "local", "NAS 不可达（%s），已回退本地" % (why or "未知")
        return "", "", "NAS 不可达且未配置本地回退"

    # ------------------------------------------------------------ 扫描备份
    @staticmethod
    def _latest_ts_dir(base):
        """只认 YYYYMMDD_HHMMSS 形式的目录。

        docker_backup 下还有 image/ 这类非时间戳目录（存镜像 tar），
        若不过滤，"image" 因字母序排在数字之后会被误判为最新备份。
        """
        if not base or not os.path.isdir(base):
            return "", {}
        dirs = []
        for d in os.listdir(base):
            if not TS_DIR_RE.match(d):
                continue
            if os.path.isdir(os.path.join(base, d)):
                dirs.append(d)
        if not dirs:
            return "", {}
        dirs.sort(reverse=True)
        newest = dirs[0]
        path = os.path.join(base, newest)
        files = {}
        try:
            for fn in os.listdir(path):
                fp = os.path.join(path, fn)
                if os.path.isfile(fp):
                    files[fn] = {
                        "size": os.path.getsize(fp),
                        "mtime": time.strftime("%Y-%m-%d %H:%M",
                                               time.localtime(os.path.getmtime(fp))),
                    }
        except Exception:
            pass
        return newest, files

    def _scan_root(self, root):
        """返回 (最新时间戳, {文件名: 信息}, 总字节)。合并 conf 与 docker 两个子目录。"""
        if not root or not os.path.isdir(root):
            return "", {}, 0
        conf_ts, conf_files = self._latest_ts_dir(os.path.join(root, "conf_backup"))
        dock_ts, dock_files = self._latest_ts_dir(os.path.join(root, "docker_backup"))
        files = {}
        files.update(conf_files)
        files.update(dock_files)
        ts = max(conf_ts, dock_ts)
        total = sum(x["size"] for x in files.values())
        return ts, files, total

    # ------------------------------------------------------------ 备份检查
    def backup(self):
        d = self._call("backup")
        if not d.get("ok"):
            return d

        items = d.get("items") or []
        for it in items:
            p = it.get("path") or ""
            bn = p.rsplit("/", 1)[-1] if "/" in p else ""
            if it.get("id") == "docker_inspect":
                bn = "docker-inspect-llm-gateway.json"
            it["_basename"] = bn

        nas_ts, nas_files, nas_bytes = self._scan_root(self.nas_root())
        loc_ts, loc_files, loc_bytes = self._scan_root(self.local_root)

        use_nas = bool(nas_files)
        files = nas_files if use_nas else loc_files
        origin = "nas" if use_nas else ("local" if loc_files else "none")

        for it in items:
            bn = it.get("_basename") or ""
            rec = files.get(bn)
            it["no_file"] = (it.get("id") == "docker_image")
            it["backup"] = bool(rec) or it["no_file"]
            it["backup_size"] = rec["size"] if rec else 0
            it["backup_mtime"] = rec["mtime"] if rec else ""
            if not it.get("mtime") and rec:
                it["mtime"] = rec["mtime"]

        done = sum(1 for x in items if x.get("backup"))
        d["backup_dir"] = nas_ts if use_nas else loc_ts
        d["backup_origin"] = origin
        d["nas_root"] = self.nas_root()
        d["local_root"] = self.local_root
        d["backup_bytes"] = nas_bytes if use_nas else loc_bytes
        d["summary"] = {
            "total": len(items),
            "exists": sum(1 for x in items if x.get("exists")),
            "backed_up": done,
            "missing": sum(1 for x in items
                           if not x.get("backup") and not x.get("no_file")),
            "no_file": sum(1 for x in items if x.get("no_file")),
            "origin": origin,
        }
        d["server_time"] = time.strftime("%Y-%m-%d %H:%M:%S")
        return d

    # ------------------------------------------------------------ 执行备份
    def _read_remote(self, path, timeout=40):
        cmd = "base64 -w0 %s 2>/dev/null" % shlex.quote(path)
        try:
            out, err, code = self.client.exec(cmd, timeout=timeout)
        except Exception:
            return None
        txt = (out or "").strip()
        if not txt:
            return None
        try:
            return base64.b64decode(txt)
        except Exception:
            return None

    def run_backup(self):
        """配置进 conf_backup，容器定义进 docker_backup。"""
        info = self._call("backup")
        if not info.get("ok"):
            return {"ok": False, "error": info.get("error") or "无法获取清单"}

        root, origin, note = self.pick_root()
        if not root:
            return {"ok": False, "error": note or "无可用备份目录"}

        ts = time.strftime("%Y%m%d_%H%M%S")
        conf_dir = os.path.join(root, "conf_backup", ts)
        dock_dir = os.path.join(root, "docker_backup", ts)
        try:
            os.makedirs(conf_dir, exist_ok=True)
            os.makedirs(dock_dir, exist_ok=True)
        except Exception as exc:
            return {"ok": False, "error": "创建目录失败：%s" % str(exc)[:120]}

        manifest = {"ts": time.strftime("%Y-%m-%d %H:%M:%S"), "dir": ts,
                    "origin": origin, "root": root, "files": []}
        ok_cnt, fail = 0, []

        for it in info.get("items") or []:
            if not it.get("exists"):
                continue
            iid = it.get("id")
            if iid == "docker_image":
                continue
            if iid == "docker_inspect":
                try:
                    out, err, code = self.client.exec(
                        "docker inspect llm-gateway 2>/dev/null", timeout=40)
                    data = (out or "").encode("utf-8")
                except Exception:
                    data = None
                name = "docker-inspect-llm-gateway.json"
                target_dir = dock_dir
                subdir = "docker_backup"
            else:
                data = self._read_remote(it["path"])
                name = (it.get("path") or "").rsplit("/", 1)[-1]
                is_docker = (it.get("group") == "容器")
                target_dir = dock_dir if is_docker else conf_dir
                subdir = "docker_backup" if is_docker else "conf_backup"

            if not data or not name:
                fail.append(it.get("path"))
                continue
            try:
                with open(os.path.join(target_dir, name), "wb") as f:
                    f.write(data)
                ok_cnt += 1
                manifest["files"].append({
                    "name": name,
                    "source": it.get("path"),
                    "group": it.get("group"),
                    "priority": it.get("priority"),
                    "subdir": subdir,
                    "size": len(data),
                    "sha256": hashlib.sha256(data).hexdigest()[:16],
                })
            except Exception as exc:
                fail.append("%s (%s)" % (it.get("path"), str(exc)[:40]))

        manifest["total"] = ok_cnt
        manifest["failed"] = fail
        for d in (conf_dir, dock_dir):
            try:
                with open(os.path.join(d, "manifest.json"), "w", encoding="utf-8") as f:
                    json.dump(manifest, f, ensure_ascii=False, indent=2)
            except Exception:
                pass

        return {"ok": True, "dir": ts, "origin": origin, "root": root, "note": note,
                "conf_dir": conf_dir, "dock_dir": dock_dir,
                "saved": ok_cnt, "failed": fail,
                "bytes": sum(x["size"] for x in manifest["files"])}
