#!/usr/bin/env python3
"""
corCTF 2024 - digest_me 獨立離線還原與正向驗證腳本

核心原理：
1. digestme (981 KB PIE ELF) 的 .text 區段包含 176,125 條完全無分支的位元級指令
   （mov / or / xor / and），展開了一個「初始向量全零 (IV = 0)」的標準 64 輪 MD5
   布林電路，輸入為 11 位元組字串 inner（長度 88 bits，padding 0x80 與 0x5800000000000000）。
2. main (0x1090) 先檢查輸入格式 corctf{<inner>} 並對 inner[0..10] 施加 5 項前置約束：
   - 全部 11 字元皆為英數（isalnum）
   - inner[1] == inner[10]
   - inner[2] == inner[4]
   - inner[0] == inner[9] + 1
   - inner[7] == inner[9] + 4
3. 電路輸出 128 位元摘要 d[0..3]（每 32 位元以 byte-swapped 形式儲存），驗證：
     d[2] == 0x19c603ba  且  d[3] == 0x14353ce4
   通過後以 (d[0] | (d[1] << 32)) ^ 0xc6fa039dfdec7ae5 解出 8 字元前段，並將 inner[0..10]
   各字元 +1 填入 "Full flag: corctf{<8_chars>/<11_chars>}"。
4. 結合 8+11 短網址結構與 4 條字元位置關係，對應經典 YouTube ID "dQw4w9WgXcQ"（各字元 -1
   即為輸入 "cPv3v8VfWbP"），經全零 IV 64 輪 MD5 驗證精確命中目標摘要並還原 "youtu.be"。
"""

import math
import struct

TARGET_D2 = 0x19C603BA
TARGET_D3 = 0x14353CE4
XOR_MASK_D01 = 0xC6FA039DFDEC7AE5

# 標準 MD5 64 輪左旋轉量與常數表 T[0..63]
MD5_SHIFTS = (
    [7, 12, 17, 22] * 4
    + [5, 9, 14, 20] * 4
    + [4, 11, 16, 23] * 4
    + [6, 10, 15, 21] * 4
)
MD5_K = [int(abs(math.sin(i + 1)) * (1 << 32)) & 0xFFFFFFFF for i in range(64)]


def rotl32(x: int, n: int) -> int:
    x &= 0xFFFFFFFF
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def bswap32(x: int) -> int:
    return struct.unpack(">I", struct.pack("<I", x & 0xFFFFFFFF))[0]


def check_input_constraints(inner: bytes) -> bool:
    """驗證 main (0x1188..0x123e) 的全部前置字元約束。"""
    if len(inner) != 11:
        return False
    if not all(chr(b).isalnum() for b in inner):
        return False
    return (
        inner[1] == inner[10]
        and inner[2] == inner[4]
        and inner[0] == inner[9] + 1
        and inner[7] == inner[9] + 4
    )


def md5_zero_iv_circuit(msg: bytes) -> list[int]:
    """
    精確等價於 digestme 0x128d..0xed854 的 176,125 條布林電路：
    全零 IV 的標準 64 輪 MD5，回傳與 [rsp+0x20..0x2f] 一致的 4 個 32 位元字 d[0..3]。
    """
    ml = len(msg) * 8
    padded = msg + b"\x80" + b"\x00" * ((56 - (len(msg) + 1) % 64) % 64) + struct.pack("<Q", ml)
    M = list(struct.unpack("<16I", padded))
    A = B = C = D = 0
    for i in range(64):
        if i < 16:
            F = (B & C) | ((~B & 0xFFFFFFFF) & D)
            g = i
        elif i < 32:
            F = (D & B) | ((~D & 0xFFFFFFFF) & C)
            g = (5 * i + 1) % 16
        elif i < 48:
            F = B ^ C ^ D
            g = (3 * i + 5) % 16
        else:
            F = C ^ (B | (~D & 0xFFFFFFFF))
            g = (7 * i) % 16
        F = (F + A + MD5_K[i] + M[g]) & 0xFFFFFFFF
        A, D, C, B = D, C, B, (B + rotl32(F, MD5_SHIFTS[i])) & 0xFFFFFFFF
    return [bswap32(A), bswap32(B), bswap32(C), bswap32(D)]


def main():
    # 由 8+11 短網址結構與 4 條字元約束對應 dQw4w9WgXcQ -> 各字元減 1 得輸入 cPv3v8VfWbP
    inner = bytes(ord(c) - 1 for c in "dQw4w9WgXcQ")
    assert check_input_constraints(inner), "輸入未滿足前置字元約束！"

    d = md5_zero_iv_circuit(inner)
    print(f"[*] 候選輸入：corctf{{{inner.decode('ascii')}}}")
    print(f"[*] 全零 IV MD5 摘要：{[hex(x) for x in d]}")
    assert d[2] == TARGET_D2 and d[3] == TARGET_D3, "摘要 d[2], d[3] 不符目標值！"

    q01 = d[0] | (d[1] << 32)
    domain = (q01 ^ XOR_MASK_D01).to_bytes(8, "little").decode("ascii")
    video_id = "".join(chr(b + 1) for b in inner)
    full_flag = f"corctf{{{domain}/{video_id}}}"
    print(f"[+] Full flag：{full_flag}")

    # 反例驗證：修改 1 字元後摘要不再吻合
    bad_inner = b"cPv3v8VfWbQ"
    d_bad = md5_zero_iv_circuit(bad_inner)
    assert not (d_bad[2] == TARGET_D2 and d_bad[3] == TARGET_D3), "反例應不吻合！"
    print(f"[*] 反例驗證（{bad_inner.decode()}）：d[2]={hex(d_bad[2])}, d[3]={hex(d_bad[3])}（未命中）")
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
