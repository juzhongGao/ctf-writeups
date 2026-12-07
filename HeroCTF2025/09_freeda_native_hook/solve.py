#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solver & ARM64 Unicorn Verifier for: [HeroCTF 2025] Freeda Native Hook (app-ctf.apk / libv3.so)
Target SHA-256 (app-ctf.apk)             : cce14ee43b8626a198ad1ae1490408757104da1083f384bc46d2996c8c6a3bf0
Target SHA-256 (arm64-v8a/libv3.so)      : 878d68cb5e221a46dbeedf14345cdc6e42697d16b6a7c8554cebd8a21345638a

說明：
- 內嵌自 arm64-v8a/libv3.so 提取的兩組 48-byte 密文表（.rodata @ 0xbb1 與 0xbe1）
  及完整 1,016-byte 原版 ARM64 機器碼（get_flag @ 0x2810、decode_flag @ 0x285c、
  Java_com_heroctf_freeda3_utils_NativeGate_nCheck @ 0x2b2c）。
- 無需原始 APK 或 .so，即可 100% 獨立解密並透過 Unicorn Engine (ARM64) 直接模擬原版 JNI 驗證流程。
"""

from __future__ import annotations

import struct

# ── 1. 提取自 arm64-v8a/libv3.so 的常數表與原版 ARM64 機器碼 ──
FLAG_LEN = 48
KEY_U32 = 0x5F9D7BC3
KEY_BYTES = KEY_U32.to_bytes(4, "little")  # (0xC3, 0x7B, 0x9D, 0x5F)

TABLE_A_VA = 0xBB1
TABLE_A = bytes.fromhex(
    "171105b3c142d01e387c6b4e227590a3380fcd84acf287ad"
    "c178f91d926b994f81c105b2f16d693adbc3be340fc8611f"
)
TABLE_B_VA = 0xBE1
TABLE_B = bytes.fromhex(
    "31d91f31891339b22debb6d7af6d5692affef1752b508cdb"
    "ec92064e74a9ee8654884e0fe0976fccc3adeb41ac223726"
)
ROOT_MSG_VA = 0xA20
ROOT_MSG = b"Root detected - flag unavailable\x00"

CODE_VA = 0x2810  # get_flag (0x2810) + decode_flag (0x285c) + nCheck (0x2b2c)
CODE_BYTES = bytes.fromhex(
    "fd7bbea9f30b00f9fd030091130000f0683e40b9c80000350e01009420010034"
    "0b00009428008052683e00b91f2003d5403e0110f30b40f9fd7bc2a8c0035fd6"
    "1f2003d5600eff10fbffff17ff0301d1fd7b02a9f31b00f9fd83009148d03bd5"
    "090000f06c5595520a1540f970928452e3031f2a02008012eb0080524c55a572"
    "aa831ff8aa0380521f2003d5ad18ff302e4140b93049b272110000f0e01f8052"
    "1f2003d5a13a0110ee0b00b91f2003d50e19ff30ef0b40b90f06805218000014"
    "a5431fb8a63300d14200044aff430039660440b3e5434039a500034ae5430039"
    "e5434039c5004039e63340394400054a4200254ae503064bc60800120400240a"
    "a50800128424c61a4220c51a8200022a22c82338e203032a230080527f040071"
    "cc03005403040035627c309bbf431fb8642c0a1b42fc60d3857c2c9b4200030b"
    "467c0253a7fc60d3a5fc7fd3c27c420ba6435fb8a50c870b420c024bc600034a"
    "a4900f1ba6431fb86200020ba5435fb845040011a2c96438c4c96438e5330039"
    "2612413965788f52a5f3ab72a6f9ff34254140b9cbffff177f08007100020054"
    "540000145fb80071ac010054427c40934304009164080012e203032a9f080071"
    "ed0100549f1000714c0200549f0c0071600200549f10007111000014bf431f38"
    "44041c32a3435f386300044aa3431f38a3435f3863008052c9ffff1764070034"
    "9f040071c00000549f080071040000149f140071400000549f180071447c309b"
    "bf431fb8452c0a1b84fc60d3a67c2c9b8400020b877c0253d3fc60d3c6fc7fd3"
    "e47c440ba7435fb8c60c930b840c044be700024ac5940f1ba7431fb84400040b"
    "a6435fb886040011a4c96538c5c96538e63300392712413966788f52a6f3ab72"
    "47000034264140b9a6431fb8e703022ab33300d1ff430039f30440b38400054a"
    "e6434039c600024ae6430039e643403966024039e73340398500064a8400264a"
    "e603074b0500250ae7080012c6080012a524c71a8420c61aa400042a24682338"
    "230080528effff17e303022a8fffff17090000f03fe10039081540f9a9835ff8"
    "1f0109eba1000054fd7b42a9f31b40f9ff030191c0035fd682000094020600b4"
    "fd7bbda9f50b00f9f44f02a9fd030091080000b0f30302aaf40300aa08b147f9"
    "a80f00f9a80f40f900013fd6880240f9f50300aae00314aae10313aa08a142f9"
    "00013fd61fc00071e1030054880240f9e00314aae10313aae2031faa08a542f9"
    "00013fd6200300b4a82e40a9e20300aa092840a9e10313aa0c3441a93f0108eb"
    "a82641a940014bfa0a2c42a9e00314aa800148faa83242a9a00149fa890240f9"
    "400148fa28a942f960014cfaf5179f1a00013fd6e003152a04000014e0031f2a"
    "c0035fd6e0031f2af44f42a9f50b40f9fd7bc3a8c0035fd6"
)


# ── 2. 純 Python 還原解密公式 ──
def ror8(val: int, rot: int) -> int:
    rot &= 7
    return ((val >> rot) | ((val << ((8 - rot) & 7)) & 0xFF)) & 0xFF


def solve() -> bytes:
    """依據 decode_flag (0x285c) 的代數結構直接解密 48-byte Flag。"""
    out = bytearray(FLAG_LEN)
    for i in range(FLAG_LEN):
        idx = (29 * i + 7) % FLAG_LEN
        rot = (i % 7) + 1
        combined = (TABLE_A[idx] ^ TABLE_B[idx] ^ KEY_BYTES[i & 3]) ^ 0xFF
        out[i] = ror8(combined, rot)
    return bytes(out)


# ── 3. Unicorn Engine 真實 ARM64 機器碼模擬驗證（get_flag + nCheck） ──
def emulate_ncheck_arm64(candidate: bytes, check_root_clean: bool = True) -> tuple[bool, bytes]:
    """
    以 Unicorn ARM64 直接執行 libv3.so 原版 Java_com_heroctf_freeda3_utils_NativeGate_nCheck (0x2b2c)
    及其呼叫的 get_flag (0x2810) / decode_flag (0x285c)。
    回傳 (nCheck 布林結果, get_flag 回傳之緩衝內容)。
    """
    from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
    from unicorn.arm64_const import (
        UC_ARM64_REG_LR,
        UC_ARM64_REG_SP,
        UC_ARM64_REG_TPIDR_EL0,
        UC_ARM64_REG_X0,
    )

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0x0, 0x10000)       # ELF 虛擬空間（.rodata / .text / .plt / .got / .bss）
    mu.mem_map(0x500000, 0x4000)   # 假 JNIEnv*、vtable、輸入緩衝與 JNI stub 區
    mu.mem_map(0x600000, 0x2000)   # TPIDR_EL0 TLS（stack canary @ +0x28）
    mu.mem_map(0x700000, 0x10000)  # 堆疊區

    # 寫入 .rodata、.text 與 .got @ 0x3f60 -> get_flag (0x2810)
    mu.mem_write(ROOT_MSG_VA, ROOT_MSG)
    mu.mem_write(TABLE_A_VA, TABLE_A)
    mu.mem_write(TABLE_B_VA, TABLE_B)
    mu.mem_write(CODE_VA, CODE_BYTES)
    mu.mem_write(0x3F60, struct.pack("<Q", 0x2810))

    # 寫入 PLT stub (check_root @ 0x2c60, __stack_chk_fail @ 0x2d30) 與 JNI vtable
    ret_insn = struct.pack("<I", 0xD65F03C0)  # RET
    jni_env_ptr = 0x500000
    jni_vtable = 0x500100
    stub_utf_len = 0x502000
    stub_utf_chars = 0x502004
    stub_rel_chars = 0x502008
    str_buf = 0x503000

    mu.mem_write(jni_env_ptr, struct.pack("<Q", jni_vtable))
    mu.mem_write(jni_vtable + 0x540, struct.pack("<Q", stub_utf_len))    # GetStringUTFLength
    mu.mem_write(jni_vtable + 0x548, struct.pack("<Q", stub_utf_chars))  # GetStringUTFChars
    mu.mem_write(jni_vtable + 0x550, struct.pack("<Q", stub_rel_chars))  # ReleaseStringUTFChars
    mu.mem_write(str_buf, candidate + b"\x00")

    for va in (0x2C60, 0x2D30, stub_utf_len, stub_utf_chars, stub_rel_chars):
        mu.mem_write(va, ret_insn)

    mu.mem_write(0x600028, struct.pack("<Q", 0x1122334455667788))
    mu.reg_write(UC_ARM64_REG_TPIDR_EL0, 0x600000)

    def hook_stub(uc: Uc, addr: int, size: int, user_data: object) -> None:
        if addr == 0x2C60:  # check_root(): 1=環境乾淨, 0=偵測到 Root/Frida
            uc.reg_write(UC_ARM64_REG_X0, 1 if check_root_clean else 0)
        elif addr == stub_utf_len:
            uc.reg_write(UC_ARM64_REG_X0, len(candidate))
        elif addr == stub_utf_chars:
            uc.reg_write(UC_ARM64_REG_X0, str_buf)
        elif addr == stub_rel_chars:
            pass
        elif addr == 0x2D30:
            raise RuntimeError("__stack_chk_fail triggered!")

    for va in (0x2C60, 0x2D30, stub_utf_len, stub_utf_chars, stub_rel_chars):
        mu.hook_add(UC_HOOK_CODE, hook_stub, begin=va, end=va)

    sentinel = 0x9000
    mu.reg_write(UC_ARM64_REG_SP, 0x708000)
    mu.reg_write(UC_ARM64_REG_LR, sentinel)
    mu.reg_write(UC_ARM64_REG_X0, jni_env_ptr)  # JNIEnv*
    # x1 = jclass, x2 = jstring (非 NULL 即可)
    from unicorn.arm64_const import UC_ARM64_REG_X1, UC_ARM64_REG_X2
    mu.reg_write(UC_ARM64_REG_X1, 0x501000)
    mu.reg_write(UC_ARM64_REG_X2, 0x501100)

    mu.emu_start(0x2B2C, sentinel)
    res = (mu.reg_read(UC_ARM64_REG_X0) & 0xFF) == 1
    buf_va = 0x5008 if check_root_clean else ROOT_MSG_VA
    buf = bytes(mu.mem_read(buf_va, FLAG_LEN + 1)).split(b"\x00", 1)[0]
    return res, buf


if __name__ == "__main__":
    flag = solve()
    print(f"[+] Recovered flag (Python): {flag.decode('ascii')} (len={len(flag)})")

    try:
        ok_valid, dec_buf = emulate_ncheck_arm64(flag, check_root_clean=True)
        assert dec_buf == flag, f"Unicorn 解密結果不一致: {dec_buf!r}"
        assert ok_valid is True, "正例 nCheck 驗證失敗！"

        ok_bad_char, _ = emulate_ncheck_arm64(flag[:-1] + b"!", check_root_clean=True)
        assert ok_bad_char is False, "負例（尾字元錯誤）失敗！"

        ok_bad_len, _ = emulate_ncheck_arm64(b"Hero{short}", check_root_clean=True)
        assert ok_bad_len is False, "負例（長度錯誤）失敗！"

        ok_rooted, root_msg = emulate_ncheck_arm64(flag, check_root_clean=False)
        assert ok_rooted is False and root_msg == b"Root detected - flag unavailable"

        print("[+] Unicorn ARM64 native emulation passed!")
        print("    clean+valid=1, clean+bad_char=0, clean+bad_len=0, rooted+valid=0")
    except ImportError:
        print("[!] 未安裝 unicorn，已略過 ARM64 機器碼模擬驗證。")
