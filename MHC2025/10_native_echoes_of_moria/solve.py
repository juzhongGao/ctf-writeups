#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solver & ARM64 Unicorn Verifier for: [MHC CTF 2025] Native Echoes Of Moria (NativeEchoesOfMoria_release_1.0.0.apk)
Target SHA-256 (APK)                        : 811c1d7bdf65d71783d5435844ba36a656f165c50d3c2758cb0b89b99c4b2aba
Target SHA-256 (arm64-v8a/libnative-lib.so) : 32d70ce1c55468f19c8f298150e6972631b0d0802f16d78a43068456aaa9dd29

說明：
- 內嵌自 arm64-v8a/libnative-lib.so 提取的 .rodata 兩段密文字串（0x15429 與 0x15a9f）
  與完整 472-byte 原版 ARM64 機器碼（_Z15getFlagInternalv @ 0x21b90 及
  Java_com_just_mobile_sec_challenge4_NativeAccess_getFlag @ 0x21ca4）。
- 無需原始 APK 或 .so，即可 100% 獨立還原並透過 Unicorn Engine (ARM64) 直接模擬
  libc++ SSO 小字串構造、basic_string::append 與 JNI NewStringUTF 流程。
"""

from __future__ import annotations

import struct

# ── 1. 提取自 arm64-v8a/libnative-lib.so 的內聯立即數、.rodata 片段與 ARM64 機器碼 ──
SSO_PREFIX_U32 = 0x3D43484D  # 0x21bb4..0x21bb8: "MHC=" (little-endian)
SSO_PREFIX_U16 = 0x007B      # 0x21bc0: "{\x00"

PART1_VA = 0x15429
PART1_BYTES = b"zx0ac9sczhu3\x00"

PART2_VA = 0x15A9F
PART2_BYTES = b"v4ulh3f2qi3o}\x00"

CODE_VA = 0x21B90  # _Z15getFlagInternalv (0x21b90) + Java_..._getFlag (0x21ca4)
CODE_BYTES = bytes.fromhex(
    "ff8301d1fd7b04a9f44f05a9fd03019154d03bd5f30308aa49018052881640f9"
    "a8831ff8a809895268a8a772e9230039690f8052e89300b8e9d30078a1ffff90"
    "21a41091e02300914aa90094080840f90000c03de81b00f9e00b803d1ffc00a9"
    "1f0000f9a1ffff90217c2a91e083009140a90094080840f90000c03d1f0000f9"
    "1ffc00a9e98340396002803d680a00f969000036e01b40f93aa90094e8234039"
    "68000036e00f40f936a90094881640f9a9835ff81f0109ebc1020054f44f45a9"
    "fd7b44a9ff830191c0035fd6e8834039f30300aaa8000036e01b40f929a90094"
    "02000014f30300aae823403968000036e00f40f923a90094881640f9a9835ff8"
    "1f0109eb61000054e00313aa5c99009420a90094ff4301d1fd7b02a9f51b00f9"
    "f44f04a9fd83009154d03bd5f30300aaf5030091881640f9a8831ff8e8030091"
    "08a90094e8034039690240f9ab0240b2ea0b40f91f010072289d42f961018a9a"
    "e00313aa00013fd6e8034039c8000036e80b40f9f30300aae00308aa01a90094"
    "e00313aa881640f9a9835ff81f0109eb21020054f44f44a9f51b40f9fd7b42a9"
    "ff430191c0035fd6e8034039f30300aa68000036e00b40f9f2a80094881640f9"
    "a9835ff81f0109eb61000054e00313aa2b990094efa80094"
)


# ── 2. 靜態常數還原模型 ──
def solve() -> bytes:
    """還原 _Z15getFlagInternalv 的 SSO 前綴與兩次 basic_string::append 拼接結果。"""
    prefix = SSO_PREFIX_U32.to_bytes(4, "little") + SSO_PREFIX_U16.to_bytes(2, "little")[:1]
    return prefix + PART1_BYTES.rstrip(b"\x00") + PART2_BYTES.rstrip(b"\x00")


# ── 3. Unicorn Engine 真實 ARM64 機器碼模擬驗證（含 libc++ SSO 記憶體佈局） ──
def emulate_get_flag_arm64() -> bytes:
    """
    以 Unicorn ARM64 直接執行 Java_com_just_mobile_sec_challenge4_NativeAccess_getFlag (0x21ca4)
    → _Z15getFlagInternalv (0x21b90)，攔截 JNIEnv->NewStringUTF (+0x538) 捕獲最終回傳字串。
    """
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_TPIDR_EL0,
        UC_ARM64_REG_X0,
        UC_ARM64_REG_X1,
    )

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, size in (
        (0x15000, 0x2000),   # .rodata (PART1 @ 0x15429, PART2 @ 0x15a9f)
        (0x21000, 0x2000),   # .text (_Z15getFlagInternalv @ 0x21b90, getFlag @ 0x21ca4)
        (0x4C000, 0x2000),   # .plt stubs (0x4c0f0, 0x4c100, 0x4c110, 0x4c120)
        (0x500000, 0x4000),  # 假 JNIEnv*、vtable、簡易堆積配置區
        (0x600000, 0x2000),  # TPIDR_EL0 TLS（stack canary @ +0x28）
        (0x700000, 0x10000), # 堆疊區
    ):
        mu.mem_map(base, size)

    mu.mem_write(PART1_VA, PART1_BYTES)
    mu.mem_write(PART2_VA, PART2_BYTES)
    mu.mem_write(CODE_VA, CODE_BYTES)

    # PLT 0x4c0f0 -> 直接跳轉至 _Z15getFlagInternalv (0x21b90)
    # 計算 ARM64 無條件分支指令 B (target - pc)
    b_off = (0x21B90 - 0x4C0F0) >> 2
    b_insn = struct.pack("<I", 0x14000000 | (b_off & 0x03FFFFFF))
    mu.mem_write(0x4C0F0, b_insn)

    ret_insn = struct.pack("<I", 0xD65F03C0)  # RET
    jni_env_ptr = 0x500000
    jni_vtable = 0x500100
    stub_new_str_utf = 0x502000

    mu.mem_write(jni_env_ptr, struct.pack("<Q", jni_vtable))
    mu.mem_write(jni_vtable + 0x538, struct.pack("<Q", stub_new_str_utf))  # NewStringUTF
    for va in (0x4C100, 0x4C110, 0x4C120, stub_new_str_utf):
        mu.mem_write(va, ret_insn)

    mu.mem_write(0x600028, struct.pack("<Q", 0xCAFEBABE12345678))
    mu.reg_write(UC_ARM64_REG_TPIDR_EL0, 0x600000)

    heap_cursor = [0x503000]
    captured: list[bytes] = []

    def read_cstr(uc: Uc, ptr: int) -> bytes:
        raw = bytes(uc.mem_read(ptr, 128))
        return raw.split(b"\x00", 1)[0]

    def read_libcxx_string(uc: Uc, obj_ptr: int) -> bytes:
        header = bytes(uc.mem_read(obj_ptr, 24))
        if (header[0] & 1) == 0:
            # libc++ SSO 短字串：byte0 = len << 1，字元於 +1..+len
            slen = header[0] >> 1
            return header[1 : 1 + slen]
        # libc++ 長字串：{cap|1, size, data_ptr}
        _, slen, data_ptr = struct.unpack("<QQQ", header)
        return bytes(uc.mem_read(data_ptr, slen))

    def write_libcxx_string(uc: Uc, obj_ptr: int, content: bytes) -> None:
        if len(content) <= 22:
            buf = bytearray(24)
            buf[0] = len(content) << 1
            buf[1 : 1 + len(content)] = content
            uc.mem_write(obj_ptr, bytes(buf))
        else:
            cap = (len(content) + 16) & ~0xF
            data_ptr = heap_cursor[0]
            heap_cursor[0] += cap + 16
            uc.mem_write(data_ptr, content + b"\x00")
            uc.mem_write(obj_ptr, struct.pack("<QQQ", cap | 1, len(content), data_ptr))

    def hook_stub(uc: Uc, addr: int, size: int, user_data: object) -> None:
        if addr == 0x4C100:  # std::__ndk1::basic_string::append(const char*)
            this_ptr = uc.reg_read(UC_ARM64_REG_X0)
            cstr_ptr = uc.reg_read(UC_ARM64_REG_X1)
            merged = read_libcxx_string(uc, this_ptr) + read_cstr(uc, cstr_ptr)
            write_libcxx_string(uc, this_ptr, merged)
            uc.reg_write(UC_ARM64_REG_X0, this_ptr)
        elif addr == 0x4C110:  # operator delete(void*)
            pass
        elif addr == 0x4C120:  # __stack_chk_fail
            raise RuntimeError("__stack_chk_fail triggered!")
        elif addr == stub_new_str_utf:  # (*env)->NewStringUTF(env, cstr)
            cstr_ptr = uc.reg_read(UC_ARM64_REG_X1)
            captured.append(read_cstr(uc, cstr_ptr))
            uc.reg_write(UC_ARM64_REG_X0, 0x501234)  # fake jstring

    for va in (0x4C100, 0x4C110, 0x4C120, stub_new_str_utf):
        mu.hook_add(UC_HOOK_CODE, hook_stub, begin=va, end=va)

    sentinel = 0x4C800
    mu.reg_write(UC_ARM64_REG_SP, 0x708000)
    mu.reg_write(UC_ARM64_REG_LR, sentinel)
    mu.reg_write(UC_ARM64_REG_X0, jni_env_ptr)
    mu.reg_write(UC_ARM64_REG_X1, 0x501000)

    mu.emu_start(0x21CA4, sentinel)
    assert len(captured) == 1, f"預期捕獲 1 次 NewStringUTF，實際 {len(captured)} 次"
    return captured[0]


if __name__ == "__main__":
    flag = solve()
    print(f"[+] Recovered flag (Static) : {flag.decode('ascii')} (len={len(flag)})")

    try:
        emu_flag = emulate_get_flag_arm64()
        assert emu_flag == flag, f"Unicorn 輸出不符: {emu_flag!r}"
        print(f"[+] Unicorn ARM64 NewStringUTF : {emu_flag.decode('ascii')}")
        print("[+] ARM64 native JNI emulation & libc++ SSO verification passed!")
    except ImportError:
        print("[!] 未安裝 unicorn，已略過 ARM64 機器碼模擬驗證。")
