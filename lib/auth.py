# -*- coding: utf-8 -*-
"""用户与会话管理

设计要点：
- 密码用 PBKDF2-HMAC-SHA256 加盐存储，绝不落明文
- 会话 token 存在服务端，Cookie 里只放随机串；服务重启后可恢复
- 同时支持 Cookie 会话与 Basic Auth，保证外部脚本（同步、部署）继续可用
- 登录失败按「用户+来源 IP」计数，超限临时锁定
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time

PBKDF2_ROUNDS = 200_000
SESSION_TTL = 7 * 24 * 3600          # 7 天
MAX_FAIL = 5                          # 连续失败上限
LOCK_SECONDS = 300                    # 锁定时长
MIN_PW_LEN = 8


def _b64(raw):
    return base64.b64encode(raw).decode("ascii")


def _unb64(txt):
    return base64.b64decode(txt.encode("ascii"))


def hash_password(password, salt=None, rounds=PBKDF2_ROUNDS):
    """返回可 JSON 序列化的凭据记录。"""
    salt = salt or secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return {"salt": _b64(salt), "hash": _b64(dk), "rounds": rounds}


def verify_password(password, rec):
    try:
        salt = _unb64(rec["salt"])
        rounds = int(rec.get("rounds") or PBKDF2_ROUNDS)
        dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
        return hmac.compare_digest(dk, _unb64(rec["hash"]))
    except Exception:
        return False


def _atomic_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
    os.replace(tmp, path)


class UserStore:
    """用户表，落在 data/users.json。"""

    def __init__(self, path, default_user="admin", default_password=""):
        self.path = path
        self.lock = threading.RLock()
        self.users = {}
        self._load(default_user, default_password)

    # ---------- 持久化 ----------
    def _load(self, default_user, default_password):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            for it in data.get("users") or []:
                u = (it.get("user") or "").strip()
                if u:
                    self.users[u] = it
        except Exception:
            self.users = {}

        if not self.users and default_user:
            rec = hash_password(default_password or secrets.token_urlsafe(12))
            rec.update({
                "user": default_user,
                "role": "admin",
                "enabled": True,
                "created": time.strftime("%Y-%m-%d %H:%M:%S"),
                "last_login": "",
                "must_change": False,
            })
            self.users[default_user] = rec
            self._save()

    def _save(self):
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        _atomic_json(self.path, {"users": list(self.users.values())})
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass

    # ---------- 查询 ----------
    def get(self, user):
        with self.lock:
            return self.users.get((user or "").strip())

    def listing(self):
        """对外展示用，不含任何凭据字段。"""
        with self.lock:
            out = []
            for u in self.users.values():
                out.append({
                    "user": u.get("user", ""),
                    "role": u.get("role", "admin"),
                    "enabled": bool(u.get("enabled", True)),
                    "created": u.get("created", ""),
                    "last_login": u.get("last_login", ""),
                    "must_change": bool(u.get("must_change", False)),
                })
            out.sort(key=lambda x: (x["role"] != "admin", x["user"]))
            return out

    def count_admin(self):
        with self.lock:
            return sum(1 for u in self.users.values()
                       if u.get("role") == "admin" and u.get("enabled", True))

    # ---------- 校验 ----------
    def check(self, user, password):
        """返回 (ok, reason, record)。"""
        rec = self.get(user)
        if not rec:
            # 防止用户枚举：仍做一次哈希运算
            hash_password(password or "", rounds=PBKDF2_ROUNDS)
            return False, "用户名或密码错误", None
        if not rec.get("enabled", True):
            return False, "该账号已被禁用", None
        if not verify_password(password or "", rec):
            return False, "用户名或密码错误", None
        return True, "", rec

    def touch_login(self, user):
        with self.lock:
            rec = self.users.get(user)
            if rec:
                rec["last_login"] = time.strftime("%Y-%m-%d %H:%M:%S")
                self._save()

    # ---------- 变更 ----------
    def set_password(self, user, password):
        if len(password or "") < MIN_PW_LEN:
            raise ValueError("密码至少 %d 位" % MIN_PW_LEN)
        with self.lock:
            rec = self.users.get(user)
            if not rec:
                raise ValueError("用户不存在：%s" % user)
            rec.update(hash_password(password))
            rec["must_change"] = False
            self._save()

    def create(self, user, password, role="admin"):
        user = (user or "").strip()
        if not user:
            raise ValueError("用户名不能为空")
        if len(user) > 32:
            raise ValueError("用户名最长 32 位")
        if not all(c.isalnum() or c in "._-" for c in user):
            raise ValueError("用户名只允许字母、数字、点、下划线、短横线")
        if len(password or "") < MIN_PW_LEN:
            raise ValueError("密码至少 %d 位" % MIN_PW_LEN)
        role = role if role in ("admin", "viewer", "group") else "admin"
        with self.lock:
            if user in self.users:
                raise ValueError("用户已存在：%s" % user)
            rec = hash_password(password)
            rec.update({
                "user": user,
                "role": role,
                "enabled": True,
                "created": time.strftime("%Y-%m-%d %H:%M:%S"),
                "last_login": "",
                "must_change": False,
            })
            self.users[user] = rec
            self._save()
            return {"user": user, "role": role}

    def delete(self, user):
        with self.lock:
            rec = self.users.get(user)
            if not rec:
                raise ValueError("用户不存在：%s" % user)
            if rec.get("role") == "admin" and self.count_admin() <= 1:
                raise ValueError("不能删除最后一个启用的管理员")
            del self.users[user]
            self._save()

    def set_enabled(self, user, enabled):
        with self.lock:
            rec = self.users.get(user)
            if not rec:
                raise ValueError("用户不存在：%s" % user)
            if not enabled and rec.get("role") == "admin" and self.count_admin() <= 1:
                raise ValueError("不能禁用最后一个启用的管理员")
            rec["enabled"] = bool(enabled)
            self._save()


class SessionStore:
    """服务端会话表，落在 data/sessions.json。"""

    def __init__(self, path, ttl=SESSION_TTL):
        self.path = path
        self.ttl = ttl
        self.lock = threading.RLock()
        self.sessions = {}
        self._load()

    def _load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                data = json.load(f)
            now = time.time()
            for tok, it in (data.get("sessions") or {}).items():
                if float(it.get("expire") or 0) > now:
                    self.sessions[tok] = it
        except Exception:
            self.sessions = {}

    def _save(self):
        try:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            _atomic_json(self.path, {"sessions": self.sessions})
            try:
                os.chmod(self.path, 0o600)
            except OSError:
                pass
        except Exception:
            pass

    def create(self, user, ip=""):
        tok = secrets.token_urlsafe(32)
        now = time.time()
        with self.lock:
            self.sessions[tok] = {
                "user": user,
                "ip": ip,
                "created": now,
                "expire": now + self.ttl,
            }
            self._prune()
            self._save()
        return tok

    def get(self, tok, renew=True):
        if not tok:
            return None
        with self.lock:
            it = self.sessions.get(tok)
            if not it:
                return None
            now = time.time()
            if float(it.get("expire") or 0) <= now:
                self.sessions.pop(tok, None)
                self._save()
                return None
            if renew:
                it["expire"] = now + self.ttl
            return it

    def drop(self, tok):
        with self.lock:
            if self.sessions.pop(tok, None) is not None:
                self._save()

    def drop_user(self, user):
        with self.lock:
            for tok in [t for t, v in self.sessions.items() if v.get("user") == user]:
                self.sessions.pop(tok, None)
            self._save()

    def _prune(self):
        now = time.time()
        for tok in [t for t, v in self.sessions.items()
                    if float(v.get("expire") or 0) <= now]:
            self.sessions.pop(tok, None)


class LoginGuard:
    """登录失败限速，按 user + ip 计数。"""

    def __init__(self, max_fail=MAX_FAIL, lock_seconds=LOCK_SECONDS):
        self.max_fail = max_fail
        self.lock_seconds = lock_seconds
        self.lock = threading.RLock()
        self.fails = {}          # key -> [count, first_ts, locked_until]

    def _key(self, user, ip):
        return "%s|%s" % ((user or "").lower(), ip or "")

    def blocked(self, user, ip):
        with self.lock:
            it = self.fails.get(self._key(user, ip))
            if not it:
                return 0
            left = float(it[2]) - time.time()
            return int(left) if left > 0 else 0

    def fail(self, user, ip):
        with self.lock:
            k = self._key(user, ip)
            it = self.fails.setdefault(k, [0, time.time(), 0])
            it[0] += 1
            if it[0] >= self.max_fail:
                it[2] = time.time() + self.lock_seconds
                it[0] = 0
            return it[0]

    def reset(self, user, ip):
        with self.lock:
            self.fails.pop(self._key(user, ip), None)
