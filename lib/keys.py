# -*- coding: utf-8 -*-
"""API Key 管理：通过 SSH 读写 203.0.113.10 的 api_keys.json。

安全约束：
- 任何写操作前先备份（api_keys.json.bak.YYYYMMDD_HHMMSS）
- 写入使用「临时文件 + os.replace」原子替换，避免并发读到半截文件
- 写后回读校验，结构异常即报错（备份保留可手工恢复）
- 完整 Key 只在「新建/重置」的那一次响应里返回，之后一律脱敏

参数传递：远端脚本固定不变，参数用 base64(JSON) 走 argv[1]，
避免 str.format 与脚本内花括号冲突。
"""
import base64
import json
import re

from .node import NodeError

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
OWNER_RE = re.compile(r"^[\w\u4e00-\u9fa5][\w\u4e00-\u9fa5 .·\-()（）]{0,23}$")

REMOTE_SCRIPT = r'''
import json, os, sys, time, secrets, string, shutil, base64

PARAMS = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
PATH = PARAMS["path"]
ACTION = PARAMS["action"]
NAME = PARAMS.get("name") or ""
NOTE = PARAMS.get("note") or ""
OWNER = PARAMS.get("owner") or ""
CATEGORY = (PARAMS.get("category") or "app").strip()
if CATEGORY not in ("personal", "app"):
    CATEGORY = "app"
# 精确封禁：按 (UA 指纹, IP) 组合，只拒这一个客户端，同一 Key 的其他接入不受影响
DENY_UA = (PARAMS.get("deny_ua") or "").strip()
DENY_IP = (PARAMS.get("deny_ip") or "").strip()
DENY_OP = (PARAMS.get("deny_op") or "add").strip()


def load():
    with open(PATH, "r", encoding="utf-8") as f:
        d = json.load(f)
    if isinstance(d, dict) and "keys" in d:
        return d
    if isinstance(d, list):
        return {"keys": d}
    return {"keys": []}


def save(d):
    tmp = PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f, ensure_ascii=False, indent=2)
    shutil.copymode(PATH, tmp)
    os.replace(tmp, PATH)


def backup():
    b = PATH + ".bak." + time.strftime("%Y%m%d_%H%M%S")
    shutil.copy2(PATH, b)
    return b


def gen_key():
    alpha = string.ascii_letters + string.digits
    return "sk-" + "".join(secrets.choice(alpha) for _ in range(32))


def mask(k):
    return (k[:6] + "***" + k[-4:]) if isinstance(k, str) and len(k) > 12 else "***"


def emit(obj):
    print(json.dumps(obj, ensure_ascii=False))


try:
    d = load()
    keys = d["keys"]
    result = {"ok": True, "action": ACTION}

    if ACTION == "list":
        out = []
        for it in keys:
            full = it.get("key", "") or ""
            out.append({
                "name": it.get("name", ""),
                "owner": it.get("owner", ""),
                "key_masked": mask(full),
                # 前 11 位指纹：与 nginx 日志里的 key 字段同源，用于关联最后使用时间
                "key_fp": full[:11] if len(full) >= 11 else "",
                "category": it.get("category", "app"),
                "enabled": bool(it.get("enabled", True)),
                "created": it.get("created", ""),
                "last_used": it.get("last_used", ""),
                "note": it.get("note", ""),
                # 精确封禁列表，供前端把对应客户端标为「已封禁」
                "deny_pairs": it.get("deny_pairs") or [],
            })
        result["keys"] = out
        result["count"] = len(out)
        emit(result)
        raise SystemExit(0)

    if ACTION == "create":
        if not NAME:
            raise ValueError("name 必填")
        if any(k.get("name") == NAME for k in keys):
            raise ValueError("名称已存在：" + NAME)
        new = {
            "name": NAME,
            "owner": OWNER,
            "key": gen_key(),
            "enabled": True,
            "created": time.strftime("%Y-%m-%d %H:%M:%S"),
            "last_used": "",
            "note": NOTE,
            "category": CATEGORY,
        }
        bak = backup()
        keys.append(new)
        save(d)
        result.update({"name": NAME, "owner": OWNER, "key": new["key"],
                       "category": CATEGORY, "backup": bak})
        emit(result)
        raise SystemExit(0)

    if ACTION in ("enable", "disable", "rotate", "delete", "set_owner",
                  "set_category", "set_deny"):
        idx = next((i for i, k in enumerate(keys) if k.get("name") == NAME), None)
        if idx is None:
            raise ValueError("找不到该 Key：" + NAME)
        bak = backup()
        newkey = ""

        if ACTION == "enable":
            keys[idx]["enabled"] = True
            save(d)
        elif ACTION == "disable":
            keys[idx]["enabled"] = False
            save(d)
        elif ACTION == "delete":
            keys.pop(idx)
            save(d)
        elif ACTION == "rotate":
            keys[idx]["key"] = gen_key()
            keys[idx]["last_used"] = ""
            save(d)
            newkey = keys[idx]["key"]
        elif ACTION == "set_owner":
            keys[idx]["owner"] = OWNER
            save(d)
        elif ACTION == "set_category":
            keys[idx]["category"] = CATEGORY
            save(d)
        elif ACTION == "set_deny":
            if not DENY_UA or not DENY_IP:
                raise ValueError("deny_ua 与 deny_ip 都不能为空")
            pairs = keys[idx].get("deny_pairs") or []
            if DENY_OP == "add":
                if not any(p.get("ua") == DENY_UA and p.get("ip") == DENY_IP for p in pairs):
                    pairs.append({"ua": DENY_UA, "ip": DENY_IP})
            else:
                pairs = [p for p in pairs
                         if not (p.get("ua") == DENY_UA and p.get("ip") == DENY_IP)]
            if pairs:
                keys[idx]["deny_pairs"] = pairs
            else:
                keys[idx].pop("deny_pairs", None)
            save(d)

        with open(PATH, "r", encoding="utf-8") as f:
            chk = json.load(f)
        if "keys" not in chk:
            raise ValueError("回读校验失败：结构异常")

        result.update({"name": NAME, "backup": bak, "key": newkey})
        if ACTION != "delete":
            result["owner"] = keys[idx].get("owner", "")
            result["category"] = keys[idx].get("category", "app")
        emit(result)
        raise SystemExit(0)

    raise ValueError("未知 action：" + ACTION)

except SystemExit:
    raise
except Exception as e:
    emit({"ok": False, "error": "%s: %s" % (type(e).__name__, e)})
'''


class KeyManager:
    def __init__(self, client, remote_path):
        self.client = client
        self.path = remote_path

    def _run(self, action, name="", note="", owner="", category="",
             deny_ua="", deny_ip="", deny_op="add"):
        params = {
            "path": self.path,
            "action": action,
            "name": name,
            "note": note or "",
            "owner": owner or "",
            "category": category or "",
            "deny_ua": deny_ua or "",
            "deny_ip": deny_ip or "",
            "deny_op": deny_op or "add",
        }
        pb64 = base64.b64encode(json.dumps(params, ensure_ascii=False).encode("utf-8")).decode()
        sb64 = base64.b64encode(REMOTE_SCRIPT.encode("utf-8")).decode()
        cmd = "echo %s | base64 -d | python3 - %s" % (sb64, pb64)
        out, err, code = self.client.exec(cmd, timeout=30)
        text = (out or "").strip()
        line = text.splitlines()[-1] if text else ""
        try:
            res = json.loads(line)
        except Exception:
            raise NodeError("Key 操作返回无法解析：%s / %s"
                            % (text[:200], (err or "")[:200]))
        if not res.get("ok"):
            raise NodeError(res.get("error") or "Key 操作失败")
        return res

    def list(self):
        return self._run("list")

    def create(self, name, note="", owner="", category="app"):
        if not NAME_RE.match(name or ""):
            raise ValueError("名称只允许字母、数字、点、下划线、短横线，1–32 位")
        if owner and not OWNER_RE.match(owner):
            raise ValueError("使用人只允许中英文、数字、空格与 .·-()，1–24 位")
        return self._run("create", name=name, note=note, owner=owner,
                         category=category)

    def set_deny(self, name, ua, ip, op="add"):
        """精确封禁/解封某个 (UA 指纹, IP) 组合。

        只影响该 Key 的这一条接入：同一 Key 的其他 UA 或 IP 完全不受影响。
        """
        if not NAME_RE.match(name or ""):
            raise ValueError("名称格式非法")
        ua = (ua or "").strip()
        ip = (ip or "").strip()
        if not ua or not ip:
            raise ValueError("UA 与 IP 都不能为空")
        if op not in ("add", "remove"):
            raise ValueError("op 只能是 add 或 remove")
        return self._run("set_deny", name=name, deny_ua=ua, deny_ip=ip, deny_op=op)

    def action(self, name, action, owner="", category=""):
        if not NAME_RE.match(name or ""):
            raise ValueError("名称格式非法")
        if action not in ("enable", "disable", "rotate", "delete",
                          "set_owner", "set_category"):
            raise ValueError("不支持的操作：%s" % action)
        if action == "set_owner" and not OWNER_RE.match(owner or ""):
            raise ValueError("使用人只允许中英文、数字、空格与 .·-()，1–24 位")
        if action == "set_category" and category not in ("personal", "app"):
            raise ValueError("分类只能是 personal 或 app")
        return self._run(action, name=name, owner=owner, category=category)

    def fingerprint_map(self):
        """建立「Key 前 11 位 -> 显示名」映射，用于日志按 Key 归属。

        nginx 记录的是 Authorization 里 Bearer 之后的第 1–11 位字符。
        优先用使用人，没有则用 name。
        """
        d = self.client.read_json(self.path)
        keys = d.get("keys", []) if isinstance(d, dict) else d
        mapping = {}
        for it in keys or []:
            k = it.get("key") or ""
            if len(k) >= 11:
                mapping[k[:11]] = it.get("owner") or it.get("name") or k[:11]
        return mapping

    def category_map(self):
        """指纹 -> 分类（personal / app），供使用统计标注。"""
        d = self.client.read_json(self.path)
        keys = d.get("keys", []) if isinstance(d, dict) else d
        m = {}
        for it in keys or []:
            k = it.get("key") or ""
            if len(k) >= 11:
                m[k[:11]] = it.get("category", "app")
        return m

    def fingerprint_detail(self):
        """指纹 -> {owner, name, category, enabled}，供日志审计标注「是谁在调」。"""
        d = self.client.read_json(self.path)
        keys = d.get("keys", []) if isinstance(d, dict) else d
        m = {}
        for it in keys or []:
            k = it.get("key") or ""
            if len(k) < 11:
                continue
            m[k[:11]] = {
                "owner": it.get("owner") or "",
                "name": it.get("name") or "",
                "category": it.get("category") or "app",
                "enabled": bool(it.get("enabled", True)),
            }
        return m

    def raw_keys(self):
        """返回完整 Key 清单（含 owner），供同步脚本使用。"""
        d = self.client.read_json(self.path)
        keys = d.get("keys", []) if isinstance(d, dict) else d
        return keys or []
