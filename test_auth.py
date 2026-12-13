# -*- coding: utf-8 -*-
"""认证模块单元测试"""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lib import auth

ok = 0
bad = 0


def check(name, cond, extra=""):
    global ok, bad
    if cond:
        ok += 1
        print("  PASS  %s" % name)
    else:
        bad += 1
        print("  FAIL  %s %s" % (name, extra))


tmp = tempfile.mkdtemp(prefix="authtest_")
upath = os.path.join(tmp, "users.json")
spath = os.path.join(tmp, "sessions.json")

print("=== 1. 密码哈希 ===")
h1 = auth.hash_password("TestPass@2026")
h2 = auth.hash_password("TestPass@2026")
check("盐随机，两次哈希不同", h1["hash"] != h2["hash"])
check("正确密码校验通过", auth.verify_password("TestPass@2026", h1))
check("错误密码校验失败", not auth.verify_password("kimi@930258", h1))
check("明文不出现在记录里", "TestPass@2026" not in str(h1))

print("\n=== 2. 用户表初始化 ===")
us = auth.UserStore(upath, "admin", "TestPass@2026")
check("默认 admin 已创建", us.get("admin") is not None)
check("初始密码可用", us.check("admin", "TestPass@2026")[0])
check("文件已落盘", os.path.isfile(upath))
check("admin 计数 = 1", us.count_admin() == 1)

print("\n=== 3. 新建 / 删除 / 禁用 ===")
us.create("ops01", "Ops@2026pass", "admin")
check("新账号可登录", us.check("ops01", "Ops@2026pass")[0])
try:
    us.create("ops01", "whatever1")
    check("重名应报错", False)
except ValueError:
    check("重名被拒绝", True)

us.set_enabled("ops01", False)
check("禁用后无法登录", not us.check("ops01", "Ops@2026pass")[0])
us.set_enabled("ops01", True)

# 非法用户名
for bad_name in ("a b", "x/y", "", "z" * 40):
    try:
        us.create(bad_name, "whatever1")
        check("非法用户名 %r 应被拒" % bad_name, False)
    except ValueError:
        check("非法用户名 %r 被拒" % bad_name, True)

# 短密码
try:
    us.create("ops02", "123")
    check("短密码应被拒", False)
except ValueError:
    check("短密码被拒", True)

print("\n=== 4. 最后一个管理员保护 ===")
us.delete("ops01")
check("删除普通管理员成功", us.get("ops01") is None)
try:
    us.delete("admin")
    check("删除最后一个管理员应被拒", False)
except ValueError:
    check("删除最后一个管理员被拒", True)
try:
    us.set_enabled("admin", False)
    check("禁用最后一个管理员应被拒", False)
except ValueError:
    check("禁用最后一个管理员被拒", True)

print("\n=== 5. 改密码 ===")
us.set_password("admin", "NewPass@2026")
check("新密码可登录", us.check("admin", "NewPass@2026")[0])
check("旧密码失效", not us.check("admin", "TestPass@2026")[0])
try:
    us.set_password("admin", "short")
    check("短密码应被拒", False)
except ValueError:
    check("改密短密码被拒", True)

print("\n=== 6. 落盘与重新加载 ===")
us2 = auth.UserStore(upath, "admin", "ignored")
check("重载后账号仍在", us2.get("admin") is not None)
check("重载后新密码有效", us2.check("admin", "NewPass@2026")[0])
check("重载不覆盖已有用户", us2.check("admin", "TestPass@2026")[0] is False)

print("\n=== 7. 会话 ===")
ss = auth.SessionStore(spath, ttl=3600)
tok = ss.create("admin", "127.0.0.1")
check("token 长度 > 30", len(tok) > 30)
check("会话可取回", (ss.get(tok) or {}).get("user") == "admin")
check("无效 token 返回 None", ss.get("bogus") is None)

ss2 = auth.SessionStore(spath, ttl=3600)
check("会话可跨重启恢复", (ss2.get(tok) or {}).get("user") == "admin")

ss.drop_user("admin")
check("按用户清理会话", ss.get(tok) is None)

# 过期
ss3 = auth.SessionStore(os.path.join(tmp, "s2.json"), ttl=-1)
t3 = ss3.create("admin", "")
check("过期会话取不到", ss3.get(t3) is None)

print("\n=== 8. 登录限速 ===")
g = auth.LoginGuard(max_fail=3, lock_seconds=60)
check("初始未锁定", g.blocked("u", "1.1.1.1") == 0)
g.fail("u", "1.1.1.1")
g.fail("u", "1.1.1.1")
check("2 次失败仍未锁", g.blocked("u", "1.1.1.1") == 0)
g.fail("u", "1.1.1.1")
check("第 3 次失败后锁定", g.blocked("u", "1.1.1.1") > 0)
check("其他 IP 不受影响", g.blocked("u", "2.2.2.2") == 0)
g.reset("u", "1.1.1.1")
check("reset 后解除", g.blocked("u", "1.1.1.1") == 0)

print("\n=== 9. 展示字段不含凭据 ===")
lst = us.listing()
keys = set()
for it in lst:
    keys |= set(it.keys())
check("listing 无 salt/hash", not ({"salt", "hash"} & keys), str(keys))
check("listing 含必须有字段", {"user", "role", "enabled"} <= keys)

shutil.rmtree(tmp, ignore_errors=True)

print("\n" + "=" * 46)
print("  通过 %d / 失败 %d" % (ok, bad))
sys.exit(1 if bad else 0)
