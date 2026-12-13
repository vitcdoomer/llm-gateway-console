# -*- coding: utf-8 -*-
"""配置中心（lib/configs.py）结构自检

背景：2026-11-13 用 str.replace 往 BASELINE_WHY 插内容时，锚点
`"OMP_THREADS":` 在 ENV_META / DESC / BASELINE_WHY 里各出现一次，
replace 替换了全部匹配，导致：
  - ENV_META 混入 21 个字符串值 -> /api/config/scan 直接 500
  - DESC 被插入 23 个多余键，且 PORT/TP/... 的用途说明被推荐理由覆盖
Python 字典字面量**重复键不报错**，后者静默覆盖前者，所以一路没被发现。

本测试把这几类结构约束固化下来，任何一次改动跑一遍就能拦住。
"""
import ast
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from lib import configs as C          # noqa: E402

SRC = os.path.join(os.path.dirname(os.path.abspath(__file__)), "lib", "configs.py")
ok = fail = 0


def check(name, cond, detail=""):
    global ok, fail
    if cond:
        ok += 1
        print("  ✓ %s" % name)
    else:
        fail += 1
        print("  ✗ %s %s" % (name, detail))


print("== 1. 字典字面量不得有重复键（AST 层） ==")
with open(SRC, encoding="utf-8") as f:
    tree = ast.parse(f.read())
for node in tree.body:
    if not (isinstance(node, ast.Assign) and isinstance(node.targets[0], ast.Name)
            and isinstance(node.value, ast.Dict)):
        continue
    name = node.targets[0].id
    keys = [k.value for k in node.value.keys if isinstance(k, ast.Constant)]
    dup = sorted({k for k in keys if keys.count(k) > 1})
    check("%s 无重复键" % name, not dup, "重复：%s" % dup)

print("\n== 2. 四个元数据表的结构 ==")
check("ENV_META 每项都是 dict",
      all(isinstance(v, dict) for v in C.ENV_META.values()),
      str([k for k, v in C.ENV_META.items() if not isinstance(v, dict)]))
check("BASELINE_WHY 每项都是 str",
      all(isinstance(v, str) for v in C.BASELINE_WHY.values()),
      str([k for k, v in C.BASELINE_WHY.items() if not isinstance(v, str)]))
check("DESC 每项都是 str", all(isinstance(v, str) for v in C.DESC.values()))

print("\n== 3. DESC 只能描述 ENV_ORDER 里的变量 ==")
extra = sorted(set(C.DESC) - set(C.ENV_ORDER))
check("DESC 无越界键", not extra, "多出：%s" % extra)
missing = sorted(set(C.ENV_ORDER) - set(C.DESC))
check("ENV_ORDER 每项都有用途说明", not missing, "缺：%s" % missing)

print("\n== 4. 用途说明要短，不能是推荐理由 ==")
long_desc = {k: v for k, v in C.DESC.items() if len(v) > 45}
check("DESC 长度均 ≤45 字", not long_desc,
      str({k: v[:24] + "…" for k, v in long_desc.items()}))

print("\n== 5. 推荐理由不以推荐值开头（避免 UI 出现「为什么推荐 X：X …」） ==")
dup_head = []
for k, why in C.BASELINE_WHY.items():
    meta = C.ENV_META.get(k)
    base = meta.get("baseline") if isinstance(meta, dict) else None
    if base and str(why).startswith(str(base)):
        dup_head.append((k, base))
check("无重复开头", not dup_head, str(dup_head))

raw = {"env": {k: "x" for k in C.ENV_ORDER}, "compose": {}, "nginx": {},
       "snippet": {}, "unit": {}, "sysd": {}, "runtime": {},
       "changes": [], "perms": {}}
data = C.build(raw)

print("\n== 8. 每个配置项的可编辑/只读说明完整 ==")
items = [i for g in data["groups"] for i in g["items"]]
no_desc = [i["key"] for i in items if not i.get("desc")]
no_why = [i["key"] for i in items if not i.get("editable") and not i.get("why")]
no_base_why = [i["key"] for i in items if i.get("baseline") and not i.get("baseline_why")]
check("均有用途说明", not no_desc, str(no_desc))
check("只读项均有只读原因", not no_why, str(no_why))
check("有推荐值均有推荐依据", not no_base_why, str(no_base_why))

print("\n== 9. 可编辑项必须在服务端白名单内 ==")
edit = [i["key"] for i in items if i.get("editable")]
out_of_scope = [k for k in edit if k not in C.EDITABLE]
check("可编辑项都在 EDITABLE 白名单", not out_of_scope, str(out_of_scope))
check("EDITABLE 不能被悄悄放大", len(C.EDITABLE) == 7,
      "当前 %d 个：%s" % (len(C.EDITABLE), sorted(C.EDITABLE)))

print("\n" + "=" * 46)
print("通过 %d / 失败 %d" % (ok, fail))
if fail:
    sys.exit(1)
print("ALL OK")
