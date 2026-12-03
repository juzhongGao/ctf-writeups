#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solver & Unicorn x86-64 Verifier for: [DownUnderCTF 2025] rocky
Target Binary SHA-256: ae6ede4dbcb1d20afb12028b1030cba92be65dff474b5cb559e787a269d4dec1

演算法鏈（逆向自 main @ 0x12e3 & decrypt_bytestring @ 0x1205）：
1. 讀取最長 16 字元輸入 s（fgets(s, 17, stdin) 並去除 '\n'）
2. 計算標準 MD5(s)，比對小端序常數：
     qword[0] = 0xD2F969F60C4D9270
     qword[1] = 0x1F35021256BDCA3C
   即目標 MD5 = 70924d0cf669f9d23ccabd561202351f
3. 以 key = s (16 bytes)、iv = reverse_string(s) (16 bytes) 對 .data 段
   precomputed @ 0x5060（112 bytes）執行 AES-128-CBC 解密並印出明文。
"""

import hashlib
import os
import struct
import sys
from Crypto.Cipher import AES

# ── 1. 提取自二進位檔的常數（對應虛擬位址 VA） ──
# main @ 0x12ff - 0x1303: 兩個 64-bit little-endian 常數組成的 16-byte MD5
TARGET_MD5_QWORDS = (0xD2F969F60C4D9270, 0x1F35021256BDCA3C)
TARGET_MD5 = struct.pack("<2Q", *TARGET_MD5_QWORDS)

# .data @ 0x5060 (size = 0x70 = 112 bytes): AES-128-CBC 密文
PRECOMPUTED_CT = bytes.fromhex(
    "2658c0fb83c34084b82de60a89394b76"
    "f459bb188bbf8e418cf95ff599534f92"
    "7691f00d9001c52b53e0ce624e092e7f"
    "36786cc764efadaf7f01e45e24ffc77e"
    "7077662e1693062c7093d49805bf3833"
    "202afab6f3eff484e96a417f5b57baac"
    "e9a017f2c09a29e75310c2dd3ad796d1"
)

# 內建候選字典（題名 "rocky" 雙關 rockyou.txt 中長度為 16 的詞條；亦可傳入外部字典檔路徑）
BUILTIN_WORDLIST = [
    b"EyeOfTheTiger123",
    b"rockybalboa12345",
    b"italianstallion!",
    b"emergencycall911",
]


def find_key(wordlist_path: str | None = None) -> bytes:
    """從字典（僅篩選 16-byte 候選詞以滿足 AES-128 完整金鑰長度）匹配目標 MD5。"""
    if wordlist_path and os.path.exists(wordlist_path):
        with open(wordlist_path, "rb") as f:
            for line in f:
                cand = line.rstrip(b"\r\n")
                if len(cand) == 16 and hashlib.md5(cand).digest() == TARGET_MD5:
                    return cand

    for cand in BUILTIN_WORDLIST:
        if len(cand) == 16 and hashlib.md5(cand).digest() == TARGET_MD5:
            return cand

    raise RuntimeError("Key not found in candidate list")


def decrypt_flag(key: bytes) -> bytes:
    """復現 reverse_string + AES_CBC_decrypt_buffer 解密流程。"""
    assert len(key) == 16, "AES-128 key must be 16 bytes"
    iv = key[::-1]
    raw = AES.new(key, AES.MODE_CBC, iv=iv).decrypt(PRECOMPUTED_CT)
    pad_len = raw[-1]
    if 1 <= pad_len <= 16 and raw.endswith(bytes([pad_len]) * pad_len):
        raw = raw[:-pad_len]
    return raw.rstrip(b" \x00")


def verify_with_unicorn(elf_path: str, key: bytes, expected_plain: bytes) -> bool:
    """
    可選交叉驗證：若本機存在原始 ELF，使用 Unicorn 直接載入 x86-64 機器碼，
    依序呼叫二進位內的 md5String / reverse_string / AES_init_ctx_iv / AES_CBC_decrypt_buffer。
    """
    import lief
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
    from unicorn.x86_const import (
        UC_X86_REG_RAX,
        UC_X86_REG_RDI,
        UC_X86_REG_RDX,
        UC_X86_REG_RIP,
        UC_X86_REG_RSI,
        UC_X86_REG_RSP,
    )

    elf = lief.parse(elf_path)
    mu = Uc(UC_ARCH_X86, UC_MODE_64)

    base = 0x400000
    mu.mem_map(base, 0x10000)
    for seg in elf.segments:
        if seg.type == lief.ELF.Segment.TYPE.LOAD:
            mu.mem_write(base + seg.virtual_address, bytes(seg.content))

    stack_base, stack_size = 0x7F0000, 0x20000
    mu.mem_map(stack_base, stack_size)

    # 在模擬記憶體配置參數緩衝區與偽返回位址
    buf_key = 0x7F1000
    buf_rev = 0x7F1100
    buf_md5 = 0x7F1200
    buf_ctx = 0x7F1300
    buf_ct  = 0x7F1500
    ret_sentinel = 0x400FFF

    # 將外部符號重定位指向 stub 區段 (0x900000)，由 Unicorn Hook 攔截處理
    stub_base = 0x900000
    mu.mem_map(stub_base, 0x1000)
    stub_dispatch: dict[int, str] = {}
    for idx, rel in enumerate(elf.pltgot_relocations):
        stub_addr = stub_base + idx * 8
        stub_dispatch[stub_addr] = rel.symbol.name
        mu.mem_write(stub_addr, b"\xc3")  # ret
        mu.mem_write(base + rel.address, struct.pack("<Q", stub_addr))

    def hook_stubs(uc, address, size, user_data):
        sym = stub_dispatch.get(address)
        if sym == "strlen":
            s_ptr = uc.reg_read(UC_X86_REG_RDI)
            mem = uc.mem_read(s_ptr, 128)
            uc.reg_write(UC_X86_REG_RAX, mem.index(0))
        elif sym == "memcpy":
            dst = uc.reg_read(UC_X86_REG_RDI)
            src = uc.reg_read(UC_X86_REG_RSI)
            cnt = uc.reg_read(UC_X86_REG_RDX)
            uc.mem_write(dst, bytes(uc.mem_read(src, cnt)))
            uc.reg_write(UC_X86_REG_RAX, dst)

    from unicorn import UC_HOOK_CODE
    mu.hook_add(UC_HOOK_CODE, hook_stubs, begin=stub_base, end=stub_base + 0x100)

    def call_fn(fn_rva: int, rdi: int = 0, rsi: int = 0, rdx: int = 0):
        rsp = stack_base + stack_size - 0x100
        mu.mem_write(rsp, struct.pack("<Q", ret_sentinel))
        mu.reg_write(UC_X86_REG_RSP, rsp)
        mu.reg_write(UC_X86_REG_RDI, rdi)
        mu.reg_write(UC_X86_REG_RSI, rsi)
        mu.reg_write(UC_X86_REG_RDX, rdx)
        mu.emu_start(base + fn_rva, ret_sentinel)

    mu.mem_write(buf_key, key + b"\x00")
    mu.mem_write(buf_ct, bytes(mu.mem_read(base + 0x5060, 0x70)))

    # 1) md5String(key, buf_md5) @ 0x2ce4
    call_fn(0x2CE4, buf_key, buf_md5)
    assert bytes(mu.mem_read(buf_md5, 16)) == TARGET_MD5

    # 2) reverse_string(key, buf_rev) @ 0x1199
    call_fn(0x1199, buf_key, buf_rev)
    assert bytes(mu.mem_read(buf_rev, 16)) == key[::-1]

    # 3) AES_init_ctx_iv(buf_ctx, buf_key, buf_rev) @ 0x1687
    call_fn(0x1687, buf_ctx, buf_key, buf_rev)

    # 4) AES_CBC_decrypt_buffer(buf_ctx, buf_ct, 0x70) @ 0x263c
    call_fn(0x263C, buf_ctx, buf_ct, 0x70)
    emu_out = bytes(mu.mem_read(buf_ct, 0x70))
    return emu_out.startswith(expected_plain)


if __name__ == "__main__":
    wordlist = sys.argv[1] if len(sys.argv) > 1 else None
    recovered_key = find_key(wordlist)
    assert hashlib.md5(recovered_key).digest() == TARGET_MD5

    flag = decrypt_flag(recovered_key)
    assert flag.startswith(b"DUCTF{") and flag.endswith(b"}")

    print(f"[+] Target MD5 : {TARGET_MD5.hex()}")
    print(f"[+] Matched Key: {recovered_key.decode()}")
    print(f"[+] Flag       : {flag.decode()}")

    default_elf = os.path.join(
        os.path.dirname(__file__), "..", "..", "binaries", "01_ductf25_rocky", "rocky"
    )
    if os.path.exists(default_elf):
        assert verify_with_unicorn(default_elf, recovered_key, flag)
        print("[+] Unicorn x86-64 instruction-level verification passed!")
