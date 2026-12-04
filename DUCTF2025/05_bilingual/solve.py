#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solver & Unicorn Windows-PE64 Verifier for: [DownUnderCTF 2025] bilingual
Target Script SHA-256 : a43bae13701a7b37b354956fa59efd7d3675ef18a20fecbc7a38502d0feb5088
Embedded DLL SHA-256  : 43cb1302dbd2fc90b91963fd76b3c26b3b9a4f0078fd5a2e003e4da9ed096f84

演算法鏈（逆向自 bilingual.py + 內嵌 Windows PE64 DLL helper.dll）：
1. Check1(pw) @ 0x1800016f0：檢查 pw[0] ^ 0x43 == 11 -> 'H'，寫入全局金鑰槽 key[0] = pw[0] | 0x72 (0x7a)。
2. Check2(cb) @ 0x180001720：透過 Python 回呼 cb(i)=ord(pw[i-3])+3 驗證 pw[5]='p'、pw[6]='h'，
   寫入 key[1] = ~(116 + 30) & 0xff = 0x6d。
3. Check3(tbl) @ 0x1800017b0：動態組裝 Python 表達式驗證 pw[4]='0'、pw[7]==pw[8]、pw[8]+2==pw[11]，
   且 pw[7], pw[8], pw[11] 介於 '1'..'8' (49..56)。
4. Check4(tbl) @ 0x180001ae0：
   - 用 key[0:2] (0x7a, 0x6d) RC4 解密 blob1 -> "int(KEY[0:4])"，對齊 djb2-XOR 雜湊，得 v7 = 6859；
   - 依序寫入 key[3] = (v7>>3)^0x36 (0x6f)、key[4]=pw[1]、key[5]=pw[2]、key[6]=pw[1]^pw[2]^pw[3]^0x10
     （key[2], key[7] 保留 .data 初始值 0xcc）；
   - 用完整 8-byte key RC4 解密 blob2 ("ord(PASSWORD[9])") 與 blob3 ("int(KEY[0:2], 16)") 並校驗雜湊；
   - 原地竄改 UTF-16LE 字串為 "int(KEY[11:13])" 與 "ord(PASSWORD[10])"，鎖定 pw[9]='n'、pw[10]='a'。
5. Decrypt(pw, 12, buf, 54) @ 0x180001fb0：以 12-byte 密碼作為 RC4 金鑰解密 FLAG。
"""

import base64
import os
import string
import struct
from Crypto.Cipher import ARC4

# ── 1. 提取自 bilingual.py 與 helper.dll 的常數 ──
PY_KEY = "68592cb91784620be98eca41f825260c"
FLAG_CT = base64.b64decode(
    "jqsD0um75+TyJR3z0GbHwBQ+PLIdSJ+rojVscEL4IYkCOZ6+a5H1duhcq+Ub9Oa+ZWKuL703"
)

# Check4 @ 0x180001c0f..0x180001e3e 棧上組裝的三組 RC4 加密 UTF-16LE 表達式與對應 djb2-XOR 雜湊
BLOB1 = struct.pack(
    "<6iH", -198566158, 704114465, 395741979, -1875735688, -1252477817, 1220144609, (-9922) & 0xFFFF
)
BLOB1_HASH = 1653858040

BLOB2 = struct.pack(
    "<8i", 1522657744, 824708254, 1750934616, -412119724, -438838282, 1177045952, -847338265, 1106573319
)
BLOB2_HASH = 111126941

BLOB3 = struct.pack(
    "<8iH",
    1524492758, 824708238, 1750672451, -412644002, -442311791, 1177635744, -848845680, 1105983595,
    (-27616) & 0xFFFF,
)
BLOB3_HASH = (-1479199083) & 0xFFFFFFFF


def djb2_xor_utf16(buf: bytes) -> int:
    """復現 sub_180001630：掃描 UTF-16LE 字串結尾並計算 djb2-XOR (h = h*33 ^ byte)。"""
    n = 0
    while n + 2 <= len(buf) and (buf[n] != 0 or buf[n + 1] != 0):
        n += 2
    h = 5381
    for b in buf[:n]:
        h = (((h * 33) & 0xFFFFFFFF) ^ b) & 0xFFFFFFFF
    return h


def recover_p123(k0: int, k1: int, k3: int) -> tuple[int, int, int, str, str]:
    """
    透過 Check4 的 blob2 / blob3 雙重 UTF-16LE 結構與 djb2-XOR 雜湊搜尋 pw[1..3]。
    因偶數位元組高字節必為 0x00，先對小寫字母空間 (26^3 = 17,576) 篩選即可於毫秒級命中。
    """
    alphabets = [b"abcdefghijklmnopqrstuvwxyz", string.printable[:95].encode("ascii")]
    key = bytearray([k0, k1, 0xCC, k3, 0, 0, 0, 0xCC])
    for alpha in alphabets:
        for p1 in alpha:
            key[4] = p1
            for p2 in alpha:
                key[5] = p2
                for p3 in alpha:
                    key[6] = p1 ^ p2 ^ p3 ^ 0x10
                    dec2 = ARC4.new(bytes(key)).decrypt(BLOB2)
                    if dec2[1] != 0 or dec2[3] != 0 or dec2[5] != 0:
                        continue
                    if djb2_xor_utf16(dec2) == BLOB2_HASH:
                        dec3 = ARC4.new(bytes(key)).decrypt(BLOB3)
                        if djb2_xor_utf16(dec3) == BLOB3_HASH:
                            return p1, p2, p3, dec2.decode("utf-16le"), dec3.decode("utf-16le")
    raise RuntimeError("Failed to recover pw[1..3]")


def solve() -> tuple[str, str, list[str]]:
    # Step 1: Check1 -> pw[0] & key[0]
    p0 = 0x43 ^ 11
    k0 = p0 | 0x72

    # Step 2: Check2 -> pw[5], pw[6] & key[1]
    p5 = (k0 ^ 9) - 3
    p6 = (116 - 9) - 3
    k1 = (~(116 + 30)) & 0xFF

    # Step 3: Check4 blob1 -> "int(KEY[0:4])" & key[3]
    dec1 = ARC4.new(bytes([k0, k1])).decrypt(BLOB1)
    assert djb2_xor_utf16(dec1) == BLOB1_HASH
    expr1 = dec1.decode("utf-16le")
    v7 = int(eval(expr1, {"KEY": PY_KEY}))  # 6859
    k3 = ((v7 >> 3) ^ 0x36) & 0xFF

    # Step 4: 還原 pw[1..3] 並解密 blob2 / blob3
    p1, p2, p3, expr2, expr3 = recover_p123(k0, k1, k3)

    # Step 5: Check4 原地修改字串後的兩條約束 -> pw[9], pw[10]
    mutated_expr1 = expr1[:8] + "11:13" + expr1[11:]  # "int(KEY[11:13])"
    v8 = v7 & 0xFF
    p9 = int(eval(mutated_expr1, {"KEY": PY_KEY})) ^ (v8 & 0x64)
    p10 = int(eval(expr3, {"KEY": PY_KEY})) - 7

    # Step 6: Check3 -> pw[4]='0', pw[7]==pw[8]=d, pw[11]=d+2 (48 < d < d+2 < 57)
    p4 = ord("0")
    for d in range(49, 55):
        cand = bytes([p0, p1, p2, p3, p4, p5, p6, d, d, p9, p10, d + 2]).decode("ascii")
        pt = ARC4.new(cand.encode("utf-8")).decrypt(FLAG_CT)
        if all(32 <= b < 127 for b in pt):
            return cand, f"DUCTF{{{pt.decode('ascii')}}}", [expr1, expr2, expr3]

    raise RuntimeError("No valid printable flag found")


def verify_with_unicorn(dll_path: str, password: str, expected_flag_inner: bytes) -> bool:
    """
    跨平台指令級驗證：在 macOS 上用 pefile + Unicorn 映射 Windows PE64 DLL (helper.dll)，
    實作 Windows x64 ABI 模擬與 Python 回呼橋接，真實執行 Check1 / Check2 / Check4 / Decrypt。
    """
    import pefile
    from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_64, Uc
    from unicorn.x86_const import (
        UC_X86_REG_RAX,
        UC_X86_REG_RCX,
        UC_X86_REG_RDX,
        UC_X86_REG_R8,
        UC_X86_REG_R9,
        UC_X86_REG_RSP,
    )

    pe = pefile.PE(dll_path)
    base = pe.OPTIONAL_HEADER.ImageBase  # 0x180000000
    img_size = (pe.OPTIONAL_HEADER.SizeOfImage + 0xFFF) & ~0xFFF

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(base, img_size)
    mu.mem_write(base, pe.get_memory_mapped_image())

    stack_base, stack_size = 0x70000000, 0x20000
    mu.mem_map(stack_base, stack_size)

    # 配置參數與回呼 stub 區
    scratch = 0x71000000
    mu.mem_map(scratch, 0x4000)
    cb_check2 = scratch + 0x100
    cb_eval = scratch + 0x110
    cb_table = scratch + 0x120
    ret_sentinel = scratch + 0x200
    buf_pw_w = scratch + 0x400
    buf_pw_a = scratch + 0x500
    buf_ct = scratch + 0x600

    mu.mem_write(cb_check2, b"\xc3")
    mu.mem_write(cb_eval, b"\xc3")
    mu.mem_write(cb_table, struct.pack("<Q", cb_eval))
    mu.mem_write(buf_pw_w, (password + "\x00").encode("utf-16le"))
    mu.mem_write(buf_pw_a, password.encode("utf-8") + b"\x00")
    mu.mem_write(buf_ct, FLAG_CT)

    # 將 IAT 導入表中的 memcpy / memset 指向模擬 stub
    iat_base = scratch + 0x1000
    iat_dispatch: dict[int, str] = {}
    idx = 0
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        for imp in entry.imports:
            if imp.name:
                addr = iat_base + idx * 8
                iat_dispatch[addr] = imp.name.decode("ascii")
                mu.mem_write(addr, b"\xc3")
                mu.mem_write(imp.address, struct.pack("<Q", addr))
                idx += 1

    def read_wstr(uc, ptr: int) -> str:
        raw = bytes(uc.mem_read(ptr, 256))
        end = 0
        while end + 2 <= len(raw) and (raw[end] != 0 or raw[end + 1] != 0):
            end += 2
        return raw[:end].decode("utf-16le")

    def hook_stubs(uc, address, size, user_data):
        if address == cb_check2:
            arg_i = uc.reg_read(UC_X86_REG_RCX)
            uc.reg_write(UC_X86_REG_RAX, ord(password[arg_i - 3]) + 3)
        elif address == cb_eval:
            expr = read_wstr(uc, uc.reg_read(UC_X86_REG_RCX))
            val = int(eval(expr, {"PASSWORD": password, "KEY": PY_KEY}))
            uc.reg_write(UC_X86_REG_RAX, val & 0xFFFFFFFFFFFFFFFF)
        elif address in iat_dispatch:
            fn = iat_dispatch[address]
            if fn == "memset":
                dst, val, cnt = uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX) & 0xFF, uc.reg_read(UC_X86_REG_R8)
                uc.mem_write(dst, bytes([val]) * cnt)
                uc.reg_write(UC_X86_REG_RAX, dst)
            elif fn == "memcpy":
                dst, src, cnt = uc.reg_read(UC_X86_REG_RCX), uc.reg_read(UC_X86_REG_RDX), uc.reg_read(UC_X86_REG_R8)
                uc.mem_write(dst, bytes(uc.mem_read(src, cnt)))
                uc.reg_write(UC_X86_REG_RAX, dst)

    mu.hook_add(UC_HOOK_CODE, hook_stubs, begin=scratch, end=scratch + 0x2000)

    def call_win64(va: int, rcx: int = 0, rdx: int = 0, r8: int = 0, r9: int = 0) -> int:
        rsp = stack_base + stack_size - 0x100
        mu.mem_write(rsp, struct.pack("<Q", ret_sentinel))
        mu.reg_write(UC_X86_REG_RSP, rsp)
        mu.reg_write(UC_X86_REG_RCX, rcx)
        mu.reg_write(UC_X86_REG_RDX, rdx)
        mu.reg_write(UC_X86_REG_R8, r8)
        mu.reg_write(UC_X86_REG_R9, r9)
        mu.emu_start(va, ret_sentinel)
        return mu.reg_read(UC_X86_REG_RAX)

    assert call_win64(0x1800016F0, buf_pw_w) == 1, "Check1 failed in Unicorn"
    assert call_win64(0x180001720, cb_check2) == 1, "Check2 failed in Unicorn"
    assert call_win64(0x180001AE0, cb_table) == 1, "Check4 failed in Unicorn"
    call_win64(0x180001FB0, buf_pw_a, len(password), buf_ct, len(FLAG_CT))
    decrypted = bytes(mu.mem_read(buf_ct, len(FLAG_CT)))
    return decrypted == expected_flag_inner


if __name__ == "__main__":
    pw, flag, exprs = solve()
    print(f"[+] Decrypted Check4 Exprs : {exprs}")
    print(f"[+] Recovered Password     : {pw}")
    print(f"[+] Flag                   : {flag}")

    dll_file = os.path.join(
        os.path.dirname(__file__), "..", "..", "binaries", "05_ductf25_bilingual", "hello.bin"
    )
    if os.path.exists(dll_file):
        inner = flag[len("DUCTF{") : -1].encode("ascii")
        assert verify_with_unicorn(dll_file, pw, inner)
        print("[+] Unicorn Windows-PE64 DLL emulation (Check1/Check2/Check4/Decrypt + callbacks) passed!")
