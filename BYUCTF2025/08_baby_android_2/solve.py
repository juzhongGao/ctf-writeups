#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solver & ARM64 Unicorn Verifier for: [BYUCTF 2025] Baby Android 2 (baby_android-2.apk)
Target SHA-256 (baby_android-2.apk)            : f788c02d8b859b2766c1cffced384acd023324db7098beb9f0cf33234f64b029
Target SHA-256 (arm64-v8a/libbabyandroid.so)   : a3767eb7f0bfa8e893129e14cd0658f26a36ea9c0b4a38ab22e9649b2f623ff4

說明：
- 內嵌自 arm64-v8a/libbabyandroid.so 提取的 47-byte 查表常數（.rodata @ 0x13094）
  與完整 352-byte 原版 ARM64 JNI 驗證函式機器碼（Java_byuctf_babyandroid_FlagChecker_check @ 0x1dbd0）。
- 無需原始 APK 或 .so，即可 100% 獨立求解並以 Unicorn Engine 直接模擬原版 ARM64 機器碼驗證。
"""

from __future__ import annotations

import struct

# ── 1. 提取自 arm64-v8a/libbabyandroid.so 的查表常數與原版 ARM64 機器碼 ──
TABLE_VA = 0x13094
TABLE_BYTES = b"bycnu)_aacGly~}tt+?=<_ML?f^i_vETkG+b{nDJrVp6=)="
FLAG_LEN = 23
MODULUS = 47

FUNC_VA = 0x1DBD0
FUNC_BYTES = bytes.fromhex(
    "ffc301d1fd7b06a9fd83019148d03bd5081540f9a8831ff8e01b00f9e11700f9"
    "e21300f9e01b40f9e11340f9e2031faa64920094e10300aaa08300d1e00700f9"
    "64920094e00740f9a8ffffd008510291e80f00f971000094085c00f1e0000054"
    "01000014e8031f2aa8c31d3828008052e81700b92c000014e8031f2ae81300b9"
    "01000014e81340b9085900712c04005401000014e11380b9a08300d168000094"
    "08004039e90f40f9ea1340b94a7d0a1bab2b88528bc9b5724b7d2b9b6bfd60d3"
    "6c010a0b8b7d05136b7d4c0bec0580526b7d0c1b4a010b6b29c96a380801096b"
    "e000005401000014e8031f2aa8c31d3828008052e81700b90b00001401000014"
    "e81340b908050011e81300b9deffff170100001428008052a8c31d38e81700b9"
    "01000014a08300d12e920094a0c35d38e00700b948d03bd5081540f9a9835ff8"
    "080109ebc100005401000014e00740b9fd7b46a9ffc30191c0035fd625920094"
)


# ── 2. 逆向求解與純 Python 正向驗證模型 ──
def solve() -> bytes:
    """依據 flag[i] == TABLE_BYTES[(i * i) % 47] 直接還原 23 位元組 Flag。"""
    assert len(TABLE_BYTES) == MODULUS
    indices = [(i * i) % MODULUS for i in range(FLAG_LEN)]
    # 質數 p=47 的二次剩餘 {0^2, 1^2, ..., 22^2} mod 47 兩兩互異（無碰撞）
    assert len(set(indices)) == FLAG_LEN
    return bytes(TABLE_BYTES[idx] for idx in indices)


def forward_check_python(candidate: bytes) -> bool:
    """對齊 arm64 除法魔數 0xAE4C415D 之正向驗證模型。"""
    if len(candidate) != FLAG_LEN:
        return False
    for i in range(FLAG_LEN):
        sq = i * i
        # 驗證編譯器無除法優化 ((int32_t)sq * (int32_t)0xAE4C415D >> 32) + sq >> 5 等價於 sq // 47
        magic_signed = -0x51B3BEA3  # int32(0xAE4C415D)
        hi = (sq * magic_signed) >> 32
        t = (hi + sq) & 0xFFFFFFFF
        if t >= 0x80000000:
            t -= 0x100000000
        q = (t >> 5) + (1 if t < 0 else 0)
        rem = sq - q * MODULUS
        assert rem == sq % MODULUS
        if candidate[i] != TABLE_BYTES[rem]:
            return False
    return True


# ── 3. Unicorn Engine 真實 ARM64 機器碼模擬驗證 ──
def forward_check_unicorn_arm64(candidate: bytes) -> bool:
    """以 Unicorn ARM64 直接執行 0x1dbd0 原版機器碼驗證 JNI 函式回傳值。"""
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_TPIDR_EL0,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
        UC_ARM64_REG_X2,
    )

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, size in (
        (0x13000, 0x2000),   # .rodata (TABLE_VA = 0x13094)
        (0x1D000, 0x2000),   # .text (FUNC_VA = 0x1DBD0 + std::string 內聯輔助)
        (0x42000, 0x2000),   # .plt stubs + 返回哨兵
        (0x500000, 0x2000),  # 輸入字串緩衝與假 JNI 指標
        (0x600000, 0x2000),  # TPIDR_EL0 TLS（含 stack canary @ +0x28）
        (0x700000, 0x10000), # 堆疊區
    ):
        mu.mem_map(base, size)

    mu.mem_write(TABLE_VA, TABLE_BYTES + b"\x00")
    mu.mem_write(FUNC_VA, FUNC_BYTES)

    ret_insn = struct.pack("<I", 0xD65F03C0)  # ARM64: RET
    stubs = (0x42590, 0x425A0, 0x1DDE8, 0x1DE0C, 0x425B0, 0x425C0)
    for stub in stubs:
        mu.mem_write(stub, ret_insn)

    str_buf = 0x500000
    mu.mem_write(str_buf, candidate + b"\x00")
    mu.mem_write(0x600028, struct.pack("<Q", 0xDEADBEEFCAFEBABE))
    mu.reg_write(UC_ARM64_REG_TPIDR_EL0, 0x600000)

    def hook_stub(uc: Uc, addr: int, size: int, user_data: object) -> None:
        if addr == 0x42590:      # _JNIEnv::GetStringUTFChars
            uc.reg_write(UC_ARM64_REG_X0, str_buf)
        elif addr == 0x425A0:    # std::string::basic_string(const char*)
            this_ptr = uc.reg_read(UC_ARM64_REG_X0)
            s_ptr = uc.reg_read(UC_ARM64_REG_X1)
            uc.mem_write(this_ptr, struct.pack("<QQ", s_ptr, len(candidate)))
        elif addr == 0x1DDE8:    # std::string::size()
            this_ptr = uc.reg_read(UC_ARM64_REG_X0)
            _, slen = struct.unpack("<QQ", uc.mem_read(this_ptr, 16))
            uc.reg_write(UC_ARM64_REG_X0, slen)
        elif addr == 0x1DE0C:    # std::string::operator[](size_t)
            this_ptr = uc.reg_read(UC_ARM64_REG_X0)
            idx = uc.reg_read(UC_ARM64_REG_X1)
            s_ptr, _ = struct.unpack("<QQ", uc.mem_read(this_ptr, 16))
            uc.reg_write(UC_ARM64_REG_X0, s_ptr + idx)
        elif addr == 0x425B0:    # std::string::~basic_string()
            pass
        elif addr == 0x425C0:    # __stack_chk_fail
            raise RuntimeError("__stack_chk_fail triggered!")

    for stub in stubs:
        mu.hook_add(UC_HOOK_CODE, hook_stub, begin=stub, end=stub)

    sentinel = 0x42000
    mu.reg_write(UC_ARM64_REG_SP, 0x708000)
    mu.reg_write(UC_ARM64_REG_LR, sentinel)
    mu.reg_write(UC_ARM64_REG_X0, 0x501000)  # JNIEnv*
    mu.reg_write(UC_ARM64_REG_X1, 0x501100)  # jclass
    mu.reg_write(UC_ARM64_REG_X2, 0x501200)  # jstring

    mu.emu_start(FUNC_VA, sentinel)
    return (mu.reg_read(UC_ARM64_REG_X0) & 0xFF) == 1


if __name__ == "__main__":
    flag = solve()
    assert forward_check_python(flag), "Python 正向驗證失敗！"
    assert not forward_check_python(flag[:-1] + b"!"), "負例驗證（尾字元不符）失敗！"
    assert not forward_check_python(flag[:-1]), "負例驗證（長度不符）失敗！"

    print(f"[+] Recovered flag : {flag.decode('ascii')}")
    print("[+] Python model check passed!")

    try:
        assert forward_check_unicorn_arm64(flag) is True
        assert forward_check_unicorn_arm64(flag[:-1] + b"!") is False
        assert forward_check_unicorn_arm64(b"byuctf{wrong_len}") is False
        print("[+] Unicorn ARM64 native JNI emulation passed! (valid=1, wrong_char=0, wrong_len=0)")
    except ImportError:
        print("[!] 未安裝 unicorn，已略過 ARM64 機器碼模擬驗證。")
