#!/usr/bin/env python3
"""
DaVinciCTF 2025 — VinciVault (iOS Fat Mach-O: armv7 / arm64 / arm64e, Objective-C) 獨立解題與驗證腳本

本腳本 100% 獨立離線執行（不依賴原始 VinciVault.ipa 或任何外部檔案）：
1. 以純數學循環 XOR 還原 `-[DVCTFRootViewController decryptFlagWithKey:]` 中的 18 元素密文陣列。
2. 額外內嵌 `VinciVault`（arm64 slice @ 0x10000588c..0x100005e2c）的 1,440 位元組原始 ARM64 機器碼，
   透過 Unicorn Engine (UC_ARCH_ARM64) 與輕量 Objective-C Runtime (`_objc_msgSend`) 分派器，
   直接執行原始二進位函式並交叉驗證回傳字串。
"""

import base64
import struct

from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM, Uc
from unicorn.arm64_const import (
    UC_ARM64_REG_LR,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W2,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
)

# 靜態逆向提取之密碼與 18 位元組 XOR 密文（三架構 armv7 / arm64 / arm64e 一致）
PASSWORD = "SherbetLemon"
CIPHERTEXT = [
    0x17, 0x3E, 0x26, 0x26, 0x24, 0x1E, 0x3D, 0x13, 0x09,
    0x5D, 0x19, 0x5D, 0x0C, 0x2A, 0x56, 0x41, 0x10, 0x18,
]

# `-[DVCTFRootViewController decryptFlagWithKey:]` 原始 ARM64 機器碼（1,440 bytes）
DECRYPT_ARM64_B64 = (
    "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"
    "gweR/XtBqfxvwqiVAAAU"
)

# 原始 Mach-O arm64 虛擬位址常數
FN_ADDR = 0x10000588C
STUB_STACK_CHK_FAIL = 0x100006058
STUB_OBJC_AUTORELEASE_RV = 0x10000607C
STUB_OBJC_MSGSEND = 0x100006088
STUB_OBJC_RELEASE = 0x1000060A0
STUB_OBJC_RETAIN = 0x1000060AC
STUB_OBJC_RETAIN_RV = 0x1000060B8
STUB_OBJC_STORE_STRONG = 0x1000060C4

GOT_STACK_CHK_GUARD = 0x100008000
CFSTRING_FMT_C = 0x100008138

# __objc_selrefs 與 __objc_classrefs 槽位
SEL_MAP = {
    0x100009118: (0x30000001, "numberWithInt:"),
    0x100009120: (0x30000002, "arrayWithObjects:count:"),
    0x100009128: (0x30000003, "string"),
    0x100009130: (0x30000004, "count"),
    0x100009138: (0x30000005, "objectAtIndexedSubscript:"),
    0x100009140: (0x30000006, "intValue"),
    0x100009148: (0x30000007, "length"),
    0x100009150: (0x30000008, "characterAtIndex:"),
    0x100009158: (0x30000009, "appendFormat:"),
}
CLASS_NSNUMBER = 0x40000001
CLASS_NSARRAY = 0x40000002
CLASS_NMUTSTR = 0x40000003

CANARY_STORAGE_ADDR = 0x10000A000
RETURN_SENTINEL = 0x100007F00
STACK_BASE = 0x100100000
STACK_SIZE = 0x10000
ARM64_RET = struct.pack("<I", 0xD65F03C0)


def decrypt_math(key: str) -> str:
    """純數學循環 XOR 解密。"""
    return "".join(chr(c ^ ord(key[i % len(key)])) for i, c in enumerate(CIPHERTEXT))


def verify_with_unicorn(key: str) -> str:
    """以 Unicorn ARM64 直接執行 `-[DVCTFRootViewController decryptFlagWithKey:]` 機器碼。"""
    code = base64.b64decode(DECRYPT_ARM64_B64)
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(0x100004000, 0x10000)
    mu.mem_map(STACK_BASE, STACK_SIZE)
    mu.mem_write(FN_ADDR, code)

    stubs = [
        STUB_STACK_CHK_FAIL,
        STUB_OBJC_AUTORELEASE_RV,
        STUB_OBJC_MSGSEND,
        STUB_OBJC_RELEASE,
        STUB_OBJC_RETAIN,
        STUB_OBJC_RETAIN_RV,
        STUB_OBJC_STORE_STRONG,
        RETURN_SENTINEL,
    ]
    for addr in stubs:
        mu.mem_write(addr, ARM64_RET)

    # 設置 stack canary、selector 表與 classref 指標
    mu.mem_write(CANARY_STORAGE_ADDR, struct.pack("<Q", 0x1122334455667788))
    mu.mem_write(GOT_STACK_CHK_GUARD, struct.pack("<Q", CANARY_STORAGE_ADDR))

    sel_by_id: dict[int, str] = {}
    for slot_va, (sel_id, sel_name) in SEL_MAP.items():
        mu.mem_write(slot_va, struct.pack("<Q", sel_id))
        sel_by_id[sel_id] = sel_name

    mu.mem_write(0x1000091B8, struct.pack("<Q", CLASS_NSNUMBER))
    mu.mem_write(0x1000091C0, struct.pack("<Q", CLASS_NSARRAY))
    mu.mem_write(0x1000091C8, struct.pack("<Q", CLASS_NMUTSTR))

    # 輕量 Foundation 物件表（NSNumber / NSArray / NSString / NSMutableString）
    objs: dict[int, object] = {}
    next_h = [0x50000000]

    def alloc(val: object) -> int:
        h = next_h[0]
        next_h[0] += 0x10
        objs[h] = val
        return h

    key_handle = alloc(key)
    objs[CFSTRING_FMT_C] = "%C"

    def hook_runtime(uc: Uc, address: int, size: int, user_data: object) -> None:
        if address == STUB_OBJC_STORE_STRONG:
            # objc_storeStrong(id *location, id obj)
            loc = uc.reg_read(UC_ARM64_REG_X0)
            val = uc.reg_read(UC_ARM64_REG_X1)
            uc.mem_write(loc, struct.pack("<Q", val))
        elif address == STUB_OBJC_MSGSEND:
            recv = uc.reg_read(UC_ARM64_REG_X0)
            sel = sel_by_id.get(uc.reg_read(UC_ARM64_REG_X1), "")
            if sel == "numberWithInt:":
                val = uc.reg_read(UC_ARM64_REG_W2) & 0xFFFFFFFF
                uc.reg_write(UC_ARM64_REG_X0, alloc(val))
            elif sel == "arrayWithObjects:count:":
                ptr = uc.reg_read(UC_ARM64_REG_X2)
                cnt = uc.reg_read(UC_ARM64_REG_X3)
                raw = uc.mem_read(ptr, cnt * 8)
                handles = list(struct.unpack(f"<{cnt}Q", raw))
                uc.reg_write(UC_ARM64_REG_X0, alloc(handles))
            elif sel == "string":
                uc.reg_write(UC_ARM64_REG_X0, alloc([]))  # NSMutableString 以字元 list 模擬
            elif sel == "count":
                uc.reg_write(UC_ARM64_REG_X0, len(objs[recv]))
            elif sel == "objectAtIndexedSubscript:":
                idx = uc.reg_read(UC_ARM64_REG_X2)
                uc.reg_write(UC_ARM64_REG_X0, objs[recv][idx])
            elif sel == "intValue":
                uc.reg_write(UC_ARM64_REG_X0, int(objs[recv]))
            elif sel == "length":
                uc.reg_write(UC_ARM64_REG_X0, len(objs[recv]))
            elif sel == "characterAtIndex:":
                idx = uc.reg_read(UC_ARM64_REG_X2)
                uc.reg_write(UC_ARM64_REG_X0, ord(objs[recv][idx]))
            elif sel == "appendFormat:":
                # ARM64 Apple ABI: vararg 第一個引數位於 [sp]
                sp = uc.reg_read(UC_ARM64_REG_SP)
                ch_code = struct.unpack("<Q", uc.mem_read(sp, 8))[0] & 0xFFFF
                objs[recv].append(chr(ch_code))
            else:
                raise RuntimeError(f"未預期 selector: {sel!r}")
        elif address == STUB_STACK_CHK_FAIL:
            raise RuntimeError("Stack canary mismatch!")
        # _objc_retain / _objc_retainAutoreleasedReturnValue / _objc_autoreleaseReturnValue / _objc_release 直接保留 x0 返回

    for addr in stubs:
        if addr != RETURN_SENTINEL:
            mu.hook_add(UC_HOOK_CODE, hook_runtime, begin=addr, end=addr)

    # 呼叫 -[DVCTFRootViewController decryptFlagWithKey:@"SherbetLemon"]
    mu.reg_write(UC_ARM64_REG_SP, STACK_BASE + STACK_SIZE - 0x100)
    mu.reg_write(UC_ARM64_REG_LR, RETURN_SENTINEL)
    mu.reg_write(UC_ARM64_REG_X0, 0x60000000)  # self
    mu.reg_write(UC_ARM64_REG_X1, 0x300000FF)  # _cmd
    mu.reg_write(UC_ARM64_REG_X2, key_handle)  # key = @"SherbetLemon"

    mu.emu_start(FN_ADDR, RETURN_SENTINEL)
    ret_handle = mu.reg_read(UC_ARM64_REG_X0)
    return "".join(objs[ret_handle])


def main() -> None:
    flag_math = decrypt_math(PASSWORD)
    flag_unicorn = verify_with_unicorn(PASSWORD)

    assert flag_math == flag_unicorn, f"不一致: {flag_math!r} != {flag_unicorn!r}"
    assert flag_math.startswith("DVCTF{") and flag_math.endswith("}")

    print(f"[+] 通關密碼 (checkPassword)      : {PASSWORD}")
    print(f"[+] 數學循環 XOR 解密 (18 bytes)  : {flag_math}")
    print(f"[+] Unicorn ARM64 原始機器碼實機驗證: {flag_unicorn}")
    print("[+] 雙重驗證 100% 吻合！")


if __name__ == "__main__":
    main()
