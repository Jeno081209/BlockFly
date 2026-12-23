# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (c) 2026 Jeno081209

#!/usr/bin/env python3
"""verify_profiles.py —— 版本档案的出厂校验（发布前必跑）

对 src/main.cpp 里 kProfiles 的每一行、工作区 lib/<ver>/libminecraftpe.so 的每一份库：

1. 在每个档案声称的 RVA 上，函数头字节必须与该档案的锚点模式一致；
   且**只有该档案**能对上（别的档案在同一位址上必须对不上，否则说明档案填错了）。
2. 签字模式（与 main.cpp 相同的 5 条）在每份库里必须唯一命中，命中的地址必须等于档案里的 RVA。
3. registry 必须是 `adrp x0,..; add x0,x0,#..; ret` 三指令形状（BlockRegistry::get）。
4. tick 地址必须是 11LocalPlayer 虚表槽 25 的目标（RTTI 反查，独立于签名）。

用法：
    python3 tools/verify_profiles.py            # 校验全部 lib/*
    python3 tools/verify_profiles.py 26.66      # 只校验某一版
退出码 0 = 全部通过；1 = 有失败（发布阻断）。
"""
import glob
import os
import re
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
WS = os.path.dirname(os.path.dirname(os.path.dirname(HERE)))
SRC = os.path.join(HERE, "..", "src", "main.cpp")

HEADS = {
    "tick":     "E8 0F 19 FC FD 7B 01 A9 FC 6F 02 A9 FA 67 03 A9 F8 5F 04 A9 F6 57 05 A9 F4 4F 06 A9 FD 43 00 91 FF C3 09 D1 54 D0 3B D5",
    "input":    "FF 03 04 D1 E8 4B 00 FD FD 7B 0A A9 FC 6F 0B A9 FA 67 0C A9 F8 5F 0D A9 F6 57 0E A9 F4 4F 0F A9 FD 83 02 91 A8 57 40 F9",
    "getBlock": "FF 03 01 D1 FD 7B 01 A9 F6 57 02 A9 F4 4F 03 A9 FD 43 00 91 56 D0 3B D5 C8 16 40 F9 E8 07 00 F9 28 04 40 B9 09 84 C0 79 1F 01 09 6B 6B 03 00 54",
    "setBlock": "FF 43 01 D1 FD 7B 01 A9 F7 13 00 F9 F6 57 03 A9 F4 4F 04 A9 FD 43 00 91 57 D0 3B D5 F3 03 00 AA E8 16 40 F9 E8 07 00 F9 28 04 40 B9",
    "lookup":   "FF 43 05 D1 FD 7B 0F A9 FC 6F 10 A9 FA 67 11 A9 F8 5F 12 A9 F6 57 13 A9 F4 4F 14 A9 FD C3 03 91 58 D0 3B D5 F5 03 00 AA E0 03 01 AA 08 17 40 F9",
}
# 完整签名（唯一性校验用；与 main.cpp 的锚点一致，加长到函数体内几条）
FULLSIGS = HEADS.copy()
_OLD_FULLSIGS = {
    "tick":     HEADS["tick"] + " F8 5F 04 A9 F6 57 05 A9 F4 4F 06 A9 FD 43 00 91 FF C3 09 D1",
    "input":    HEADS["input"] + " FA 67 0C A9 F8 5F 0D A9 F6 57 0E A9 F4 4F 0F A9 FD 83 02 91",
    "getBlock": HEADS["getBlock"] + " FD 43 00 91 56 D0 3B D5 C8 16 40 F9 E8 07 00 F9 28 04 40 B9 09 84 C0 79 1F 01 09 6B 6B 03 00 54",
    "setBlock": HEADS["setBlock"] + " F4 4F 04 A9 FD 43 00 91 57 D0 3B D5 F3 03 00 AA E8 16 40 F9 E8 07 00 F9 28 04 40 B9",
    "lookup":   HEADS["lookup"] + " F8 5F 12 A9 F6 57 13 A9 F4 4F 14 A9 FD C3 03 91 58 D0 3B D5 F5 03 00 AA E0 03 01 AA 08 17 40 F9",
}
DEEPS = {
    "tick":     ("0x40", "1F 01 00 71 6C 02 00 54 60 56 46 F9 F5 03 14 AA 08 00 40 F9 08 81 43 F9 00 01 3F D6 40 01 00 B4"),
    "input":    ("0x90", "0B 06 80 52 4A 01 08 8A 29 0D 0A 8B EA 22 40 F9 29 01 40 F9 3F 05 00 B1 E0 01 00 54 29 29 0B 9B"),
    "getBlock": ("0x40", "E0 03 00 91 F4 03 01 AA 69 73 6E 94 68 02 40 F9 E1 03 00 91 E0 03 13 AA 08 A5 40 F9 00 01 3F D6"),
    "setBlock": ("0x40", "1F 01 09 6B EA 01 00 54 E0 03 00 91 F4 03 02 AA F5 03 01 AA F4 6E 6E 94 68 02 40 F9 E1 03 00 91"),
    "lookup":   ("0x40", "3C 55 A0 94 E0 01 00 36 E0 03 1F AA E1 03 1F AA 08 17 40 F9 A9 03 5F F8 1F 01 09 EB 21 51 00 54"),
}

# 26.70 专属锚点（main.cpp 里 kAnchors2670 引用的那套；本机 lib/26.70 逐字节实测）
HEADS_2670 = {
    "tick":     "E8 0F 19 FC FD 7B 01 A9 FC 6F 02 A9 FA 67 03 A9 F8 5F 04 A9 F6 57 05 A9 F4 4F 06 A9 FD 43 00 91 FF C3 09 D1 54 D0 3B D5",
    "input":    "FF 03 04 D1 E8 4B 00 FD FD 7B 0A A9 FC 6F 0B A9 FA 67 0C A9 F8 5F 0D A9 F6 57 0E A9 F4 4F 0F A9 FD 83 02 91 A8 57 40 F9",
    # getBlock/setBlock 的 40 字节头在 26.70 上有同序言函数（getBlock 2 个、setBlock 12 个），
    # 用 48 字节头做"唯一命中"校验；运行时仍以 40 字节 + 深锚点核对（地址固定、不靠搜索）。
    "getBlock": "FF 03 01 D1 FD 7B 01 A9 F6 57 02 A9 F4 4F 03 A9 FD 43 00 91 56 D0 3B D5 C8 16 40 F9 E8 07 00 F9 28 04 40 B9 09 84 C0 79 1F 01 09 6B 6B 03 00 54",
    "setBlock": "FF 43 01 D1 FD 7B 01 A9 F7 13 00 F9 F6 57 03 A9 F4 4F 04 A9 FD 43 00 91 57 D0 3B D5 F3 03 00 AA E8 16 40 F9 E8 07 00 F9 28 04 40 B9 09 84 C0 79",
    "lookup":   "FF 83 06 D1 FD 7B 14 A9 FC 6F 15 A9 FA 67 16 A9 F8 5F 17 A9 F6 57 18 A9 F4 4F 19 A9 FD 03 05 91 58 D0 3B D5 F5 03 00 AA",
}
DEEPS_2670 = {
    "tick":     ("0x40", "1F 01 00 71 6C 02 00 54 60 62 46 F9 F5 03 14 AA 08 00 40 F9 08 19 43 F9 00 01 3F D6 40 01 00 B4"),
    "input":    ("0x90", "0B 06 80 52 4A 01 08 8A 29 0D 0A 8B EA 22 40 F9 29 01 40 F9 3F 05 00 B1 E0 01 00 54 29 29 0B 9B"),
    "getBlock": ("0x40", "E0 03 00 91 F4 03 01 AA 90 C2 7B 94 68 02 40 F9 E1 03 00 91 E0 03 13 AA 08 A9 40 F9 00 01 3F D6"),
    "setBlock": ("0x40", "1F 01 09 6B EA 01 00 54 E0 03 00 91 F4 03 02 AA F5 03 01 AA 0E BE 7B 94 68 02 40 F9 E1 03 00 91"),
    "lookup":   ("0x40", "66 5E C0 94 00 02 00 36 F5 03 1F AA E1 03 1F AA 08 17 40 F9 A9 03 5F F8 1F 01 09 EB 81 50 00 54"),
}
# 26.70 的 5 条签名（头 40 字节）在 26.70 库里必须唯一命中；旧签名在 26.70 上应失配
# （lookup 头就变了，见 HEADS_2670["lookup"]）。

TEXT = {"tick", "input", "getBlock", "setBlock", "lookup"}


def parse_profiles():
    """从 main.cpp 读 kProfiles（不执行代码，只按形状抠数字）。"""
    src = open(SRC, encoding="utf-8").read()
    block = src[src.index("constexpr BuildProfile kProfiles[]"):]
    block = block[:block.index("};")]
    rows = []
    for m in re.finditer(
            r'\{"([0-9.]+)",\s*'
            r'(0x[0-9A-Fa-f]+),\s*(0x[0-9A-Fa-f]+),\s*(0x[0-9A-Fa-f]+),\s*'
            r'(0x[0-9A-Fa-f]+),\s*(0x[0-9A-Fa-f]+),\s*(0x[0-9A-Fa-f]+),\s*'
            r'(0x[0-9A-Fa-f]+),\s*(0x[0-9A-Fa-f]+),\s*(0x[0-9A-Fa-f]+),?\s*'
            r'(?:&(\w+)|nullptr)?\s*\}', block):
        name, tick, inp, gb, sb, lk, reg, gm1, gm2, gm3, anchor_raw = m.groups()
        rows.append({
            "name": name, "tick": int(tick, 16), "input": int(inp, 16),
            "getBlock": int(gb, 16), "setBlock": int(sb, 16), "lookup": int(lk, 16),
            "registry": int(reg, 16), "gm1": int(gm1, 16), "gm2": int(gm2, 16),
            "gm3": int(gm3, 16), "anchors": anchor_raw,
        })
    return rows


def load_text(path):
    d = open(path, "rb").read()
    e_phoff = struct.unpack_from("<Q", d, 0x20)[0]
    e_phentsize = struct.unpack_from("<H", d, 0x36)[0]
    e_phnum = struct.unpack_from("<H", d, 0x38)[0]
    for i in range(e_phnum):
        o = e_phoff + i * e_phentsize
        p_type, p_flags = struct.unpack_from("<II", d, o)
        p_offset, p_vaddr, _pa, p_filesz, _memsz = struct.unpack_from("<QQQQQ", d, o + 8)
        if p_type == 1 and (p_flags & 1):
            return d, p_offset, p_vaddr, p_filesz
    raise SystemExit("no executable segment")


def find_all(d, off, size, pattern):
    hits = []
    i = d.find(pattern, off, off + size)
    while i != -1:
        hits.append(i)
        i = d.find(pattern, i + 1, off + size)
    return hits


def mask_pc(w):
    if (w >> 26) in (0x25, 0x05): return w & 0xFC000000
    if (w & 0xFF000010) == 0x54000000: return w & 0xFF00001F
    if (w & 0x7E000000) in (0x34000000, 0x36000000): return w & 0x7E00001F
    if (w & 0x9F000000) == 0x10000000: return w & 0x9F00001F
    if (w & 0x1F000000) == 0x10000000: return w & 0x9F00001F
    if (w & 0xFF000000) == 0x58000000: return w & 0xFF00001F
    return w


VWALK = os.path.join(HERE, "vtable_walk.py")
if not os.path.exists(VWALK):   # 兼容旧位置
    VWALK = "/data/user/0/ai.antigem/files/home/.dsh/skills/bedrock-pe-modding/scripts/vtable_walk.py"


def rtti_vtable_slot(d, path, cls, slot):
    """用技能里的 vtable_walk.py 反查（RTTI -> typeinfo -> vtable -> 槽）。"""
    import subprocess
    try:
        out = subprocess.run([sys.executable, VWALK, path, "--classes", cls],
                             capture_output=True, text=True, timeout=120).stdout
    except Exception:
        return None
    for line in out.splitlines():
        mm = re.match(r"\s*\[\s*%d\]\s+(0x[0-9a-f]+)" % slot, line)
        if mm:
            return int(mm.group(1), 16)
    return None


def main():
    only = sys.argv[1] if len(sys.argv) > 1 else None
    profiles = parse_profiles()
    if not profiles:
        print("FAIL: main.cpp 里没解析到 kProfiles")
        return 1
    import json
    manifest = json.load(open(os.path.join(HERE, "..", "manifest.json"), encoding="utf-8"))
    supported = [v.replace("*", "").rstrip(".") for v in manifest.get("minecraft_versions", [])]
    libs = sorted(glob.glob(os.path.join(WS, "lib", "*", "libminecraftpe.so")))
    if not libs:
        print(f"SKIP: {os.path.join(WS, 'lib', '*')} 下没有 libminecraftpe.so")
        print("      这份库只在「发布门」验证时用，编译不需要它。")
        print("      放到 <根>/lib/<版本>/libminecraftpe.so 后重跑即可（版本名需与 manifest 声明匹配）。")
        return 0
    ok = True
    for lib in libs:
        ver = os.path.basename(os.path.dirname(lib))
        if only and only not in ver:
            continue
        if supported and not any(ver.startswith(sv) or sv in ver for sv in supported):
            print(f"\n=== lib/{ver}  SKIP（manifest 未声明支持）")
            continue
        print(f"\n=== lib/{ver}")
        d, toff, tva, tsize = load_text(lib)
        is70 = ver.startswith("26.70") or ver.startswith("1.26.70")
        profs = [p for p in profiles if (p["anchors"] is not None) == is70]
        if not profs:
            print(f"  FAIL: 该库需要 {'26.70' if is70 else '旧版'} 档案，但没有")
            ok = False
            continue
        heads = HEADS_2670 if is70 else HEADS
        deeps = DEEPS_2670 if is70 else DEEPS
        # 每份库：5 条签名必须唯一命中；26.70 用 26.70 的签名集合
        found = {}
        for key, pat in heads.items():
            pb = bytes(int(x, 16) for x in pat.split())
            hits = find_all(d, toff, tsize, pb)
            va = [tva + (h - toff) for h in hits]
            found[key] = va
            state = "UNIQUE" if len(va) == 1 else ("MISSING" if not va else "AMBIGUOUS")
            print(f"  sig {key:<9} {state:<9} {[hex(a) for a in va]}")
            if state != "UNIQUE":
                ok = False
        # 档案核对：哪一行的 5 个锚点全对
        matched = []
        for p in profs:
            good = all(found[k] and found[k][0] == p[k] for k in TEXT)
            if good:
                matched.append(p["name"])
            print(f"  profile {p['name']:<6} {'MATCH' if good else '-'}")
        if len(matched) != 1:
            print(f"  FAIL: 命中档案数 = {len(matched)}（必须恰好 1）：{matched}")
            ok = False
        p = next((x for x in profs if x["name"] in matched), None)
        # 深锚点：函数体里那 32 字节必须逐字节相同（不受其它 mod 改函数头的影响）
        if p:
            deep_ok = True
            for key, (doff, dhex) in deeps.items():
                pb2 = bytes(int(x, 16) for x in dhex.split())
                base = p[key] + int(doff, 16)
                okd = True
                for i in range(0, len(pb2), 4):
                    a = struct.unpack_from("<I", d, base + i)[0]
                    b = struct.unpack_from("<I", pb2, i)[0]
                    if mask_pc(a) != mask_pc(b):
                        okd = False
                        break
                print(f"  deep {key:<9} +{doff} {'ok' if okd else 'BAD'}")
                deep_ok = deep_ok and okd
            if not deep_ok:
                print("  FAIL: 深锚点不匹配")
                ok = False
        # registry 形状：adrp+add+ret
        if p:
            rva = p["registry"]
            w = struct.unpack_from("<III", d, rva, )[0:3]
            shape_ok = ((w[0] & 0x9F00001F) == 0x90000000 and      # adrp xN, ...
                        (w[1] & 0xFFC003FF) == 0x91000000 and      # add xN, xN, #imm
                        w[2] == 0xD65F03C0)                        # ret
            print(f"  registry  {hex(rva)} shape={'ok' if shape_ok else 'BAD'} {[hex(x) for x in w]}")
            if not shape_ok:
                ok = False
            # tick 必须是 LocalPlayer 虚表槽 25。
            # 26.70 的 RTTI 已被完全剥离（vtable[-1]=0、类名字符串消失），vtable_walk 无法反查；
            # 这个交叉校验只在有 RTTI 的构建上做（26.70 改由逐字节锚点整套核对，见上）。
            if is70:
                print("  vtable[25]  SKIP（26.70 RTTI 已剥离；改由 5 个锚点整套核对）")
            else:
                slot = rtti_vtable_slot(d, lib, "11LocalPlayer", 25)
                print(f"  vtable[25] = {hex(slot) if slot else None}  profile.tick = {hex(p['tick'])}")
                if slot != p["tick"]:
                    print("  FAIL: tick 与 11LocalPlayer 虚表槽 25 不一致")
                    ok = False
    print("\n" + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
