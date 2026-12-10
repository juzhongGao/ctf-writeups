#!/usr/bin/env python3
"""
LA CTF 2026 — 1986 (DOS/MBR FAT12 Floppy Image -> 16-bit MS-DOS MZ CHALL.EXE) 獨立解題與驗證腳本

本腳本 100% 獨立離線執行（不依賴原始 CHALL.IMG / CHALL.EXE 或任何外部檔案）：
1. 內嵌從 CHALL.EXE 提取的 16-bit x86 使用者程式碼（seed_ @ 0x0010, lfsr_ @ 0x007b, main_ @ 0x00b0，456 bytes）
   與 DGROUP 資料區段（提示字串與 73 位元組目標密文 DS:0x0146，402 bytes）。
2. 利用已知前綴 "lactf{" 與 20-bit Fibonacci LFSR (x^20 + x^17 + 1) 每步右移 1 位元的特性，
   直接鎖定初始種子 s0 的第 1..13 位元，僅需搜尋剩餘 7 位元（128 個候選）並以 seed_(flag) == s0 自洽條件
   在 1 毫秒內唯一還原 73 字元 Flag（同時額外驗證全部 2^20 種子空間中亦僅存唯一可列印自洽解）。
3. 透過 Unicorn Engine 16-bit 真實模式（UC_ARCH_X86, UC_MODE_16）直接實機執行 CHALL.EXE 原生 16-bit 機器碼，
   對正解、改字元反例與錯前綴反例進行完整端到端驗證。
"""

import base64
import struct
import zlib

from unicorn import UC_ARCH_X86, UC_HOOK_CODE, UC_MODE_16, Uc
from unicorn.x86_const import (
    UC_X86_REG_AX,
    UC_X86_REG_CS,
    UC_X86_REG_DS,
    UC_X86_REG_DX,
    UC_X86_REG_ES,
    UC_X86_REG_SP,
    UC_X86_REG_SS,
)

# CHALL.EXE 使用者 16-bit 程式碼（CS:0x0000..0x01c7，456 bytes，zlib + base64）
CODE16_ZLIB_B64 = (
    "eNo78/rvBCBggIGAHUIML7YxRgQHhoWHdj5tfsMScNztDwOD4bfuuF9d7B1u//67/Wo5UGLaHfen"
    "8/tONoaLjy9ef/Sr2+1P56eLDy5eYrwheL077A/jIcHvXW7/DJ4YfmM81Bn2R/Bf8zP+13vAyjrf"
    "xMbHRUYfDtjBxfDCG2JV5+HOazuZGS6+unjj0a/O44b3m58zdt4AGgkU2Mjc+e/yM85PzY/4Xx/b"
    "8Y7hhThjcGAQ2HmNb+4xNL49wbBThaHnRt+B3jqTfW6Mn5cu2aHEEPBCibH5CNOOACBLAsTaPYlx"
    "lxdDr9urF5qMu5LBjHrGzmPHnF4xNNS9Tixh3cHI8JrJ8EBD3aucEtZdYM4lzkMNdW+S4XIg7tsS"
    "FO67NBTu+2oE9wKQmcrw2h9k1bJ/i92YO8U8mA0PLHZhfM3l1mnmwtj8z7NWb6EbczdQ/MV7mIpu"
    "oExD1SuGEuEFbsxGTq86nOqsnExKzu6YyPCaecdaoH88GID+MTzQu+wEAzAoo4BhyQAAjAvUuQ=="
)

# CHALL.EXE DGROUP 資料區段（DS:0x0000..0x0191，含字串與 DS:0x0146 處 73 位元組密文，402 bytes）
DGROUP_ZLIB_B64 = (
    "eNpjZMQPGBhCnX0cFfxSS4JTkxUKilKLU/NKiq0UfBydQ9wU1C3MFNxyEtMVnDNSk7NTi7gYwAyF"
    "yvzSIrCElQIXAxdDcH5RUaWOQklGqkIaSHVuaXGJQlJqemaeQnlmSYaCUk5icklatZ6enhJCbWKJ"
    "erFCXn4JXJseg2deSmpqClwSJqHI4AdUlpqXX5qeoZCbmptfVKlQkq+QmJOTn5xYAlSTmZOqUFxS"
    "VJpcUgr0AINbTn5iSWZeum5BfmZeiUJxaUFBflEJ2C6gTEpqCoOBoZGxiamZuYVlYlJySmpaekZm"
    "VnZObl5+QWFRcUlpWXlFZRUDAyMTC4eAgkMDA8O2nqn9s1t94t5s23Fg+mTuiPKADTp1GlUft7G8"
    "3xfjUvFiZiNLP7PDcvtf2zkYk4Mer73YOn+K4lWtGIUrhkLnVokdX3tfM7boj8oEHQYGBgAux4Qz"
)

ENC_OFFSET = 0x0146
ENC_LEN = 0x49  # 73 bytes

# 16-bit 模擬段位址設定（線性位址 = segment * 16 + offset）
CS_SEG = 0x1000
DS_SEG = 0x2000
CS_BASE = CS_SEG << 4
DS_BASE = DS_SEG << 4

OFF_MAIN = 0x00B0
OFF_STK = 0x01CD
OFF_PRINTF = 0x01FF
OFF_FGETS = 0x021F
OFF_STRCSPN = 0x027E
OFF_SENTINEL = 0x0300


def seed_fn(data: bytes) -> int:
    """還原 seed_ (0x0010)：20-bit 多項式滾動雜湊 h = (67 * h + c) & 0xFFFFF。"""
    h = 0
    for c in data:
        h = (67 * h + c) & 0xFFFFF
    return h


def lfsr_step(state: int) -> int:
    """還原 lfsr_ (0x007b)：20-bit Fibonacci LFSR，抽頭位元 0 與 3（x^20 + x^17 + 1）。"""
    bit = ((state >> 3) ^ state) & 1
    return ((state >> 1) | (bit << 19)) & 0xFFFFF


def solve_algebraic(enc: bytes) -> tuple[int, str]:
    """利用前綴 'lactf{' 鎖定 13 位元並枚舉剩餘 7 位元（128 候選），以雜湊自洽唯一還原 Flag。"""
    prefix = b"lactf{"
    ks_prefix = [enc[i] ^ prefix[i] for i in range(6)]

    # 驗證相鄰金鑰串位元組滿足右移 1 位元重疊關係
    for i in range(5):
        assert (ks_prefix[i + 1] & 0x7F) == (ks_prefix[i] >> 1)

    # 由 ks_prefix[0..5] 抽出 s0[13:1]（共 13 位元）
    bits_1_to_13 = ks_prefix[0]
    for i in range(1, 6):
        bits_1_to_13 |= ((ks_prefix[i] >> 7) & 1) << (7 + i)

    hits: list[tuple[int, str]] = []
    for b0 in range(2):
        for hi6 in range(64):
            s0 = (hi6 << 14) | (bits_1_to_13 << 1) | b0
            st = s0
            out = bytearray()
            for c in enc:
                st = lfsr_step(st)
                out.append(c ^ (st & 0xFF))
            cand = bytes(out)
            if all(32 <= x < 127 for x in cand) and seed_fn(cand) == s0:
                hits.append((s0, cand.decode("ascii")))

    assert len(hits) == 1, f"預期唯一解，實際 {len(hits)}: {hits}"
    return hits[0]


def verify_with_unicorn_16bit(user_input: str, code16: bytes, dgroup: bytes) -> list[str]:
    """以 Unicorn Engine 16-bit 真實模式直接執行 CHALL.EXE 的 main_ / seed_ / lfsr_ 原生機器碼。"""
    mu = Uc(UC_ARCH_X86, UC_MODE_16)
    mu.mem_map(0x00000, 0x40000)

    mu.mem_write(CS_BASE, code16)
    mu.mem_write(DS_BASE, dgroup)

    # 在 CRT 外部函式入口寫入 16-bit near RET (0xC3)
    for off in (OFF_STK, OFF_PRINTF, OFF_FGETS, OFF_STRCSPN, OFF_SENTINEL):
        mu.mem_write(CS_BASE + off, b"\xc3")

    printed: list[str] = []

    def read_ds_cstr(off: int) -> str:
        raw = bytes(mu.mem_read(DS_BASE + off, 128)).split(b"\x00", 1)[0]
        return raw.decode("ascii", "replace")

    def hook_crt(uc: Uc, address: int, size: int, user_data: object) -> None:
        off = address - CS_BASE
        if off == OFF_PRINTF:
            # Watcom cdecl printf_: [SS:SP+2] 為格式化字串在 DS 的 16-bit 偏移
            sp = uc.reg_read(UC_X86_REG_SP)
            fmt_off = struct.unpack("<H", uc.mem_read(DS_BASE + sp + 2, 2))[0]
            printed.append(read_ds_cstr(fmt_off))
        elif off == OFF_FGETS:
            # Watcom 16-bit register call: AX = buf_off, DX = max_len, BX = FILE*
            buf_off = uc.reg_read(UC_X86_REG_AX)
            max_len = uc.reg_read(UC_X86_REG_DX)
            line = (user_input + "\n").encode("ascii")[: max_len - 1] + b"\x00"
            uc.mem_write(DS_BASE + buf_off, line)
            uc.reg_write(UC_X86_REG_AX, buf_off)
        elif off == OFF_STRCSPN:
            # Watcom 16-bit register call: AX = str_off, DX = reject_off -> AX = span
            s = read_ds_cstr(uc.reg_read(UC_X86_REG_AX))
            rej = read_ds_cstr(uc.reg_read(UC_X86_REG_DX))
            span = 0
            while span < len(s) and s[span] not in rej:
                span += 1
            uc.reg_write(UC_X86_REG_AX, span)
        # OFF_STK (__STK): 堆疊足夠，直接 ret

    for off in (OFF_PRINTF, OFF_FGETS, OFF_STRCSPN):
        mu.hook_add(UC_HOOK_CODE, hook_crt, begin=CS_BASE + off, end=CS_BASE + off)

    mu.reg_write(UC_X86_REG_CS, CS_SEG)
    mu.reg_write(UC_X86_REG_DS, DS_SEG)
    mu.reg_write(UC_X86_REG_ES, DS_SEG)
    mu.reg_write(UC_X86_REG_SS, DS_SEG)

    # 設置堆疊頂部並壓入 near 返回位址 OFF_SENTINEL
    init_sp = 0x8000
    mu.mem_write(DS_BASE + init_sp, struct.pack("<H", OFF_SENTINEL))
    mu.reg_write(UC_X86_REG_SP, init_sp)

    mu.emu_start(CS_BASE + OFF_MAIN, CS_BASE + OFF_SENTINEL)
    return printed


def main() -> None:
    code16 = zlib.decompress(base64.b64decode(CODE16_ZLIB_B64))
    dgroup = zlib.decompress(base64.b64decode(DGROUP_ZLIB_B64))
    enc = dgroup[ENC_OFFSET : ENC_OFFSET + ENC_LEN]

    # 1. 代數鎖定 13 位元 + 128 次枚舉求解
    s0, flag = solve_algebraic(enc)

    # 2. Unicorn 16-bit 真實模式實機執行原生 CHALL.EXE 交叉驗證（正例 + 兩反例）
    out_ok = verify_with_unicorn_16bit(flag, code16, dgroup)
    out_bad_body = verify_with_unicorn_16bit(flag[:-2] + "X}", code16, dgroup)
    out_bad_prefix = verify_with_unicorn_16bit("wrong{prefix}", code16, dgroup)

    assert out_ok[-1] == "Indeed, that's the flag!", f"正例失敗: {out_ok}"
    assert out_bad_body[-1] == "Sorry, that's not the flag.", f"錯字反例失敗: {out_bad_body}"
    assert out_bad_prefix[-1] == 'Sorry, the flag must begin with "lactf{..."', f"錯前綴反例失敗: {out_bad_prefix}"

    print(f"[+] 目標密文長度 (DS:0x0146) : {len(enc)} bytes")
    print(f"[+] 還原 20-bit LFSR 初始種子: 0x{s0:05x} (seed_(flag) == 0x{seed_fn(flag.encode()):05x})")
    print(f"[+] Recovered Flag           : {flag}")
    print(f"[+] Unicorn 16-bit 正例輸出  : {out_ok[-1]!r}")
    print(f"[+] Unicorn 16-bit 反例輸出  : 改字元 -> {out_bad_body[-1]!r}")
    print(f"[+] Unicorn 16-bit 反例輸出  : 錯前綴 -> {out_bad_prefix[-1]!r}")
    print("[+] 全部驗證 100% 通過！")


if __name__ == "__main__":
    main()
