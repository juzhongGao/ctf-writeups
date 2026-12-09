#!/usr/bin/env python3
"""
DownUnderCTF 2025 — skippy.exe (Windows PE32+ x86-64 / MinGW GCC + tiny-AES-c) 獨立解題與驗證腳本

本腳本 100% 獨立離線執行（不依賴原始 skippy.exe 或任何外部檔案）：
1. 以純數學還原：將 main 堆疊上內嵌的 16B Key 與 16B IV 各自逐位元組右移 1 位元（>> 1），
   並以標準 AES-128-CBC 解密 .data 區段 96 位元組 precomputed 密文。
2. 額外內嵌 skippy.exe 的原始 x86-64 機器碼（decryptor / stone / sandwich / decrypt_bytestring /
   main 以及完整的 tiny-AES-c，0x140001460..0x140002b70）、.data (precomputed) 與 .rdata (sbox/rsbox/Rcon)，
   透過 Unicorn Engine (UC_ARCH_X86, UC_MODE_64) 直接從 main 實機執行：
   - .rdata 以唯讀權限（UC_PROT_READ）映射、0x0 保持未映射；
   - 掛載記憶體存取違規 hook 模擬「跳過」7 次故意製造的崩潰（2 次 NULL 指標讀取 + 5 次 .rdata 唯讀寫入），
   - 最終攔截 puts() 取得原生 Windows x86-64 機器碼解密輸出的完整 Flag 進行交叉驗證。
"""

import base64
import struct
import zlib

from Crypto.Cipher import AES
from unicorn import (
    UC_ARCH_X86,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE_PROT,
    UC_MODE_64,
    UC_PROT_ALL,
    UC_PROT_READ,
    Uc,
)
from unicorn.x86_const import (
    UC_X86_REG_R8,
    UC_X86_REG_RAX,
    UC_X86_REG_RCX,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSP,
)

# main (0x14000169c..0x1400016e4) 在堆疊上構造的左移 1 位元混淆金鑰與 IV
KEY_ENC_RAW = struct.pack("<QQ", 0xE8BEF2E0E0D2D6E6, 0xBED0E6EAC4BECAD0)
IV_ENC_RAW = struct.pack("<QQ", 0xDEDEE4C2CEDCC2D6, 0xDEDEDEDEDEDEDEDE)

# .data @ 0x14000a000 (precomputed, 96 bytes)
DATA_B64 = (
    "rickG3/9LIsyZfIq0bBj8JFba5XcwO7BTeLFY/dxVZQAfSvHXl1hTl5RGQ9K0f0hxcSxq4mkpyXF"
    "uO08s3YwcnstKrci3JMzJkclxrXdsA3Tw9pjE/Hi9N9RgNXzgxhD"
)

# .text @ 0x140001460..0x140002b70 (核心函式 + 完整 tiny-AES-c，zlib 壓縮)
TEXT_ZLIB_B64 = (
    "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"
    "R24Rzw0wGAn+92+9/7On"
)

# .rdata @ 0x14000b000..0x14000b280 (提示字串 + AES sbox/rsbox/Rcon，zlib 壓縮)
RDATA_ZLIB_B64 = (
    "eNoLzVDIz9DT01MIzs4sKKhUKE5NLVZIVMgrzclRqMrPS1XIzFMoyUhVKE+sBKriYlBN4WIAAf8M"
    "hbx8RZiuTKCepPzSEoWSfIWSoswCRQbVYoi65Jry6k/Z+UcNGNO1/11fXXaq6WTtr0j3D2uvLFo/"
    "Z0nRge1/J6uZ2X8/Y7L06cfCG4aiLMeVD0tMY53FLtTw6LX6plLOZh0p6byoBUHW1zZrPtZvCb7I"
    "8Fbhz8borNP7LL18Is5feL/qt7OvcavrT6b6AJv5KwIXO/RPmmvxdc+2W4oC/z9fOssj/CZ+uov4"
    "keV1timxksUJjf53lLQmdLi92yFyL4779gMjKy5PNpWYQ5fXJE2c+qTy+Qnz3N6rfitzwr68Sq1a"
    "x7GrQlVPZtmWYy/ulsh77+3uKrDbmubB/I0v0TR8Z9tB2XkPf8wQzLzZN2W2XPvLc6Ea93sWdvLu"
    "f+aU4ThTl39DyG6xIM6sqwZmSy32Oyye1/j5+u+ax5ZNs/X/t5v0ObscuffydEj1FKNlh5Rt3/lM"
    "5Xb6ddiPQ29hmsZNlU1l0Ys8c7svqhb9+JbSljFD7MqSmDOxqdsm5RR4BPx9u/NWnKhb+PLeuS0T"
    "bqxm6Nlzmev7kwjWHZtd2S7oyPWfsudnOrh+LzOjcFe21URBR//0O6+mfzp/7sOWZ8XT1pQoPV9r"
    "2vrop/kLmdL7ee4fpQplNY925m9P4lslsU/6T5id97FLlQqzbh/4V3E26ov83RXGHezHDTcKCUSq"
    "N7yJTwisXym51YtX92nV/Mkn57xf8MDad53W1w0nXu+2aQ6emSiuzVK3q/ya2sNMkeRQRZ7aXkYm"
    "Fg4BBYcGaTMGbAAAv/kcFA=="
)

# 原始 PE 虛擬位址常數
VA_TEXT_START = 0x140001460
VA_MAIN = 0x14000168F
VA_NULL_DEREF = 0x1400014B9      # mov eax, dword ptr [rax] (2 bytes)
VA_RO_WRITE = 0x140001570        # mov byte ptr [rax], dl   (2 bytes)
VA_DATA = 0x14000A000
VA_IMP_IOB = 0x14000A130
VA_RDATA = 0x14000B000

# 外部 C 執行期 stub 位址
STUB_MAIN_INIT = 0x140002C40
STUB_CHKSTK_MS = 0x140003C40
STUB_FPRINTF = 0x140003C80
STUB_PRINTF = 0x1400065C0
STUB_FFLUSH = 0x140009A18
STUB_FWRITE = 0x140009A38
STUB_MEMCPY = 0x140009A50
STUB_PUTS = 0x140009A60
STUB_IOB_FUNC = 0x140009AA0
RETURN_SENTINEL = 0x140009F00

STACK_BASE = 0x7FFFF0000000
STACK_SIZE = 0x20000
X64_RET = b"\xc3"


def solve_math() -> tuple[bytes, bytes, str]:
    """純數學還原：右移還原 Key/IV 並以 AES-128-CBC 解密 96 位元組 precomputed。"""
    key = bytes(b >> 1 for b in KEY_ENC_RAW)
    iv = bytes(b >> 1 for b in IV_ENC_RAW)
    ct = base64.b64decode(DATA_B64)
    pt = AES.new(key, AES.MODE_CBC, iv).decrypt(ct)
    pad = pt[-1]
    assert 1 <= pad <= 16 and pt[-pad:] == bytes([pad]) * pad, f"非標準 PKCS#7 填充: {pt[-16:]!r}"
    return key, iv, pt[:-pad].decode("ascii")


def verify_with_unicorn() -> tuple[str, list[tuple[str, int]]]:
    """使用 Unicorn x86-64 從 main 實機執行原始 skippy.exe，遇到故意觸發的記憶體例外時自動跳過。"""
    text_bytes = zlib.decompress(base64.b64decode(TEXT_ZLIB_B64))
    data_bytes = base64.b64decode(DATA_B64)
    rdata_bytes = zlib.decompress(base64.b64decode(RDATA_ZLIB_B64))

    mu = Uc(UC_ARCH_X86, UC_MODE_64)

    # 分別以精確權限映射區段：.text (RWX), .data (RW), .rdata (唯讀！用來真實觸發 stone 寫入保護例外)
    mu.mem_map(0x140001000, 0x9000, UC_PROT_ALL)
    mu.mem_map(0x14000A000, 0x1000, UC_PROT_ALL)
    mu.mem_map(0x14000B000, 0x1000, UC_PROT_READ)
    mu.mem_map(STACK_BASE, STACK_SIZE, UC_PROT_ALL)

    mu.mem_write(VA_TEXT_START, text_bytes)
    mu.mem_write(VA_DATA, data_bytes)
    mu.mem_write(VA_IMP_IOB, struct.pack("<Q", STUB_IOB_FUNC))
    mu.mem_write(VA_RDATA, rdata_bytes)

    stubs = [
        STUB_MAIN_INIT,
        STUB_CHKSTK_MS,
        STUB_FPRINTF,
        STUB_PRINTF,
        STUB_FFLUSH,
        STUB_FWRITE,
        STUB_MEMCPY,
        STUB_PUTS,
        STUB_IOB_FUNC,
        RETURN_SENTINEL,
    ]
    for addr in stubs:
        mu.mem_write(addr, X64_RET)

    puts_outputs: list[bytes] = []
    skipped_faults: list[tuple[str, int]] = []

    def hook_stubs(uc: Uc, address: int, size: int, user_data: object) -> None:
        if address == STUB_MEMCPY:
            dst = uc.reg_read(UC_X86_REG_RCX)
            src = uc.reg_read(UC_X86_REG_RDX)
            cnt = uc.reg_read(UC_X86_REG_R8)
            uc.mem_write(dst, bytes(uc.mem_read(src, cnt)))
            uc.reg_write(UC_X86_REG_RAX, dst)
        elif address == STUB_PUTS:
            ptr = uc.reg_read(UC_X86_REG_RCX)
            buf = bytes(uc.mem_read(ptr, 128)).split(b"\x00", 1)[0]
            puts_outputs.append(buf)
            uc.reg_write(UC_X86_REG_RAX, len(buf))
        elif address == STUB_IOB_FUNC:
            uc.reg_write(UC_X86_REG_RAX, 0x14000A800)  # 假 stderr FILE*

    for addr in (STUB_MEMCPY, STUB_PUTS, STUB_IOB_FUNC):
        mu.hook_add(UC_HOOK_CODE, hook_stubs, begin=addr, end=addr)

    # 紀錄故意製造的例外並以暫停 + RIP += 2 方式跳過（完整重現除錯器 Skippy 跳躍）
    pending_skip = [None]

    def hook_null_read(uc: Uc, access: int, addr: int, size: int, value: int, ud: object) -> bool:
        rip = uc.reg_read(UC_X86_REG_RIP)
        if rip == VA_NULL_DEREF and addr == 0:
            skipped_faults.append(("NULL_READ (decryptor)", rip))
            pending_skip[0] = rip + 2
            uc.emu_stop()
        return False

    def hook_ro_write(uc: Uc, access: int, addr: int, size: int, value: int, ud: object) -> bool:
        rip = uc.reg_read(UC_X86_REG_RIP)
        if rip == VA_RO_WRITE and VA_RDATA <= addr < VA_RDATA + 0x1000:
            skipped_faults.append(("RO_WRITE (stone)", rip))
            pending_skip[0] = rip + 2
            uc.emu_stop()
        return False

    mu.hook_add(UC_HOOK_MEM_READ_UNMAPPED, hook_null_read)
    mu.hook_add(UC_HOOK_MEM_WRITE_PROT, hook_ro_write)

    # Windows x64 呼叫慣例：在堆疊頂部壓入回傳位址 RETURN_SENTINEL
    rsp = STACK_BASE + STACK_SIZE - 0x200
    mu.mem_write(rsp, struct.pack("<Q", RETURN_SENTINEL))
    mu.reg_write(UC_X86_REG_RSP, rsp)

    pc = VA_MAIN
    while pc != RETURN_SENTINEL:
        pending_skip[0] = None
        try:
            mu.emu_start(pc, RETURN_SENTINEL)
        except Exception:
            if pending_skip[0] is None:
                raise
        if pending_skip[0] is not None:
            pc = pending_skip[0]
        else:
            pc = mu.reg_read(UC_X86_REG_RIP)

    assert len(puts_outputs) == 1, f"未攔截到 puts 輸出: {puts_outputs}"
    raw = puts_outputs[0]
    pad = raw[-1]
    assert 1 <= pad <= 16 and raw[-pad:] == bytes([pad]) * pad
    return raw[:-pad].decode("ascii"), skipped_faults


def main() -> None:
    key, iv, flag_math = solve_math()
    flag_unicorn, faults = verify_with_unicorn()

    assert flag_math == flag_unicorn, f"不一致: {flag_math!r} != {flag_unicorn!r}"
    assert len(faults) == 7, f"預期跳過 7 次例外（2 NULL + 5 RO_WRITE），實際 {len(faults)}"
    assert flag_math.startswith("DUCTF{") and flag_math.endswith("}")

    print(f"[+] 還原 AES-128 Key (>> 1) : {key.decode()}")
    print(f"[+] 還原 AES-128 IV  (>> 1) : {iv.decode()}")
    print(f"[+] 數學 AES-128-CBC 解密   : {flag_math}")
    print(f"[+] Unicorn x86-64 實機模擬 : {flag_unicorn}")
    print(f"[+] 模擬共跳過 {len(faults)} 次故意崩潰障礙:")
    for idx, (kind, rip) in enumerate(faults, 1):
        print(f"      #{idx} {kind:24s} @ 0x{rip:x}")
    print("[+] 雙重驗證 100% 吻合！")


if __name__ == "__main__":
    main()
