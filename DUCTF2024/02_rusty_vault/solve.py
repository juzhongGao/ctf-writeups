#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solver & Binary Extractor Verifier for: [DownUnderCTF 2024] rusty_vault
Target Binary SHA-256: 57603cfb0b1d38b9da1d292f14ad4aefdadcbcca24df3e665e5ed9b8a9ccd9f5

演算法鏈（逆向自 rusty_vault::main @ 0x8cf0）：
1. 程式以硬編碼 32-byte 金鑰 (.rodata @ 0x4a074) 初始化 Aes256Gcm。
2. 讀取使用者輸入並經內聯 str::trim_end() 去除尾端空白字元。
3. 以硬編碼 12-byte Nonce (.rodata @ 0x4a068) 執行 AEAD 加密：
     out = Aes256Gcm(key).encrypt(nonce, trimmed_input)
4. 比對 out 長度是否為 60 bytes (44B 密文 + 16B GHASH tag)，且內容等於由
   .rodata @ 0x4a000..0x4a030 (3 個 XMM 向量) 與 .text @ 0x8d49..0x8d57
   (2 個指令立即數) 拼接而成的 60-byte 目標緩衝區。
"""

import os
import struct
from Crypto.Cipher import AES

# ── 1. 提取自二進位檔的常數 ──
# .rodata @ 0x4a000..0x4a030 (48 bytes: xmmword_4A000 / 4A010 / 4A020)
TARGET_HEAD_48 = bytes.fromhex(
    "faa65632c37130cd2916160f394fe765"
    "2efa05dbccea4712c8f47fed9030f6ad"
    "abb150a7a2cfb5d13b2eb39afe36a08e"
)

# .text @ 0x8d49 (mov rax, imm64) & 0x8d57 (mov dword ptr [rbx+38h], imm32)
TARGET_TAIL_QWORD = 0x6179CBE7049F1890
TARGET_TAIL_DWORD = 0x385BD95C
TARGET_BLOB_60 = TARGET_HEAD_48 + struct.pack("<QI", TARGET_TAIL_QWORD, TARGET_TAIL_DWORD)

# .rodata @ 0x4a068 (12-byte AES-GCM Nonce)
AES_GCM_NONCE = bytes.fromhex("ff067245c6ae7b9fc136d48e")

# .rodata @ 0x4a074 (32-byte AES-256 Key)
AES_256_KEY = bytes.fromhex(
    "9587e8e7dec03c28a28ca1f735272381"
    "6c216e10714a620b9e367893389690cf"
)


def solve() -> bytes:
    """利用硬編碼 Key 與 Nonce 執行 AES-256-GCM 逆向解密並驗證 16-byte Tag。"""
    ciphertext, tag = TARGET_BLOB_60[:-16], TARGET_BLOB_60[-16:]
    cipher = AES.new(AES_256_KEY, AES.MODE_GCM, nonce=AES_GCM_NONCE)
    return cipher.decrypt_and_verify(ciphertext, tag)


def forward_check(candidate: bytes) -> bool:
    """正向重現 rusty_vault::main 的 trim_end + Aes256Gcm::encrypt 比對邏輯。"""
    trimmed = candidate.decode("utf-8").rstrip().encode("utf-8")
    ct, tag = AES.new(AES_256_KEY, AES.MODE_GCM, nonce=AES_GCM_NONCE).encrypt_and_digest(trimmed)
    out = ct + tag
    return len(out) == 60 and out == TARGET_BLOB_60


def verify_against_elf(elf_path: str) -> bool:
    """
    可選交叉驗證：若本機存在原始 ELF，使用 LIEF + Capstone 直接從 .rodata 區段與
    .text 指令流自動反組譯提取立即數，驗證與腳本內嵌常數 100% 一致。
    """
    import capstone
    import lief
    from capstone.x86 import X86_OP_IMM

    elf = lief.parse(elf_path)
    head = bytes(elf.get_content_from_virtual_address(0x4A000, 48))
    nonce = bytes(elf.get_content_from_virtual_address(0x4A068, 12))
    key = bytes(elf.get_content_from_virtual_address(0x4A074, 32))

    # 反組譯 0x8d49..0x8d5e 提取 mov 立即數
    code = bytes(elf.get_content_from_virtual_address(0x8D49, 0x15))
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True
    imms = []
    for insn in md.disasm(code, 0x8D49):
        for op in insn.operands:
            if op.type == X86_OP_IMM:
                imms.append(op.imm & ((1 << (op.size * 8)) - 1))

    return (
        head == TARGET_HEAD_48
        and nonce == AES_GCM_NONCE
        and key == AES_256_KEY
        and imms == [TARGET_TAIL_QWORD, TARGET_TAIL_DWORD]
    )


if __name__ == "__main__":
    flag = solve()
    assert forward_check(flag), "Forward AES-256-GCM verification failed!"

    print(f"[+] AES-256 Key  : {AES_256_KEY.hex()}")
    print(f"[+] GCM Nonce    : {AES_GCM_NONCE.hex()}")
    print(f"[+] Recovered Pw : {flag.decode()}")
    print("[+] GHASH tag & forward encryption self-check passed!")

    default_elf = os.path.join(
        os.path.dirname(__file__), "..", "..", "binaries", "02_ductf24_rusty_vault", "rusty_vault"
    )
    if os.path.exists(default_elf):
        assert verify_against_elf(default_elf)
        print("[+] LIEF + Capstone ELF constant & immediate extraction verified!")
