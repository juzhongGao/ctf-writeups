#!/usr/bin/env python3
"""
SekaiCTF 2024 - x64-extension 獨立離線解密與正向驗證腳本

核心原理：
1. x64_extension 為靜態連結 stripped Linux x86-64 ELF，入口 _start (0x4043c0) 呼叫
   main (0x4048f7)，main 在堆疊準備固定 16 位元組 IV (0xFF..0xF0) 與 32 位元組金鑰
   (0x00..0x1F)，讀取 flag.txt 後呼叫核心 AES-NI 加密函式 0x40450d，將 160 位元組密文
   寫入 flag.txt.enc。
2. 核心函式 0x40450d（含金鑰排程 0x4046f7）以 x86-64 AES-NI 指令實作 14 輪 AES-256-CBC
   與 PKCS#7 填充，唯一魔改處在於 7 條 aeskeygenassist 指令的輪常數 Rcon：
   標準值 [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]
   魔改值 [0x13, 0x33, 0x37, 0xBA, 0xDA, 0x55, 0x66]
3. 本腳本內嵌 160 位元組 flag.txt.enc，實作完整純 Python 魔改 Rcon AES-256-CBC 解密與
   正向加密，驗證重加密結果與原始密文位元組完全一致。
"""

import re

# 從 main (0x404916..0x404975) 提取的固定 IV 與 Key
IV = bytes(range(0xFF, 0xEF, -1))  # ff fe fd fc fb fa f9 f8 f7 f6 f5 f4 f3 f2 f1 f0
KEY = bytes(range(0x20))           # 00 01 02 ... 1f

# 從金鑰排程 0x4046f7 (aeskeygenassist imm8) 提取的 7 個魔改 Rcon
CUSTOM_RCONS = [0x13, 0x33, 0x37, 0xBA, 0xDA, 0x55, 0x66]

# 原始 flag.txt.enc（160 位元組，SHA-256: 59c823184e6a4fa344c4d3224d024d7b3222f25ce92d56da8b311402cf08376f）
CIPHERTEXT = bytes.fromhex(
    "152a3882cd8a3633544d22665ce58aea"
    "1cb25db259647a7e6d70212add246b8e"
    "381145a3603dca8f12b6ec9c0f60d926"
    "e92c839f61700fdc7892593948c1e7c2"
    "6b5cba1c43c28680186215d21e0b6b9e"
    "172c14c74110c435fe786fb4fcddd4aa"
    "baddaa1502b7f7776543f378ccee14ca"
    "5342df3aeceda6314a814dffbe4ec6ef"
    "1768d09db173ff4e24bfecbb55f5af7d"
    "7d6bdf9f9a3b2398b3a4b41c265f7a0d"
)

SBOX = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
]
INV_SBOX = [0] * 256
for _i, _v in enumerate(SBOX):
    INV_SBOX[_v] = _i


def xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if (a & 0x80) else (a << 1)


def gmul(a: int, b: int) -> int:
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        a = xtime(a)
        b >>= 1
    return p


def expand_key_custom(key: bytes, rcons: list[int]) -> list[bytes]:
    """AES-256 金鑰擴展（使用魔改 Rcon 序列）。"""
    words = [key[i : i + 4] for i in range(0, 32, 4)]
    rcon_idx = 0
    while len(words) < 60:
        temp = words[-1]
        if len(words) % 8 == 0:
            rot = temp[1:] + temp[:1]
            sub = bytes(SBOX[b] for b in rot)
            temp = bytes([sub[0] ^ rcons[rcon_idx], sub[1], sub[2], sub[3]])
            rcon_idx += 1
        elif len(words) % 8 == 4:
            temp = bytes(SBOX[b] for b in temp)
        words.append(bytes(a ^ b for a, b in zip(words[-8], temp)))
    return [b"".join(words[i : i + 4]) for i in range(0, 60, 4)]


def shift_rows(s: list[int]) -> list[int]:
    return [
        s[0], s[5], s[10], s[15],
        s[4], s[9], s[14], s[3],
        s[8], s[13], s[2], s[7],
        s[12], s[1], s[6], s[11],
    ]


def inv_shift_rows(s: list[int]) -> list[int]:
    return [
        s[0], s[13], s[10], s[7],
        s[4], s[1], s[14], s[11],
        s[8], s[5], s[2], s[15],
        s[12], s[9], s[6], s[3],
    ]


def mix_columns(s: list[int]) -> list[int]:
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c : 4 * c + 4]
        out[4 * c + 0] = gmul(a0, 2) ^ gmul(a1, 3) ^ a2 ^ a3
        out[4 * c + 1] = a0 ^ gmul(a1, 2) ^ gmul(a2, 3) ^ a3
        out[4 * c + 2] = a0 ^ a1 ^ gmul(a2, 2) ^ gmul(a3, 3)
        out[4 * c + 3] = gmul(a0, 3) ^ a1 ^ a2 ^ gmul(a3, 2)
    return out


def inv_mix_columns(s: list[int]) -> list[int]:
    out = [0] * 16
    for c in range(4):
        a0, a1, a2, a3 = s[4 * c : 4 * c + 4]
        out[4 * c + 0] = gmul(a0, 14) ^ gmul(a1, 11) ^ gmul(a2, 13) ^ gmul(a3, 9)
        out[4 * c + 1] = gmul(a0, 9) ^ gmul(a1, 14) ^ gmul(a2, 11) ^ gmul(a3, 13)
        out[4 * c + 2] = gmul(a0, 13) ^ gmul(a1, 9) ^ gmul(a2, 14) ^ gmul(a3, 11)
        out[4 * c + 3] = gmul(a0, 11) ^ gmul(a1, 13) ^ gmul(a2, 9) ^ gmul(a3, 14)
    return out


def encrypt_block(pt: bytes, rks: list[bytes]) -> bytes:
    s = [a ^ b for a, b in zip(pt, rks[0])]
    for r in range(1, 14):
        s = [SBOX[b] for b in s]
        s = shift_rows(s)
        s = mix_columns(s)
        s = [a ^ b for a, b in zip(s, rks[r])]
    s = [SBOX[b] for b in s]
    s = shift_rows(s)
    return bytes(a ^ b for a, b in zip(s, rks[14]))


def decrypt_block(ct: bytes, rks: list[bytes]) -> bytes:
    s = [a ^ b for a, b in zip(ct, rks[14])]
    s = inv_shift_rows(s)
    s = [INV_SBOX[b] for b in s]
    for r in range(13, 0, -1):
        s = [a ^ b for a, b in zip(s, rks[r])]
        s = inv_mix_columns(s)
        s = inv_shift_rows(s)
        s = [INV_SBOX[b] for b in s]
    return bytes(a ^ b for a, b in zip(s, rks[0]))


def cbc_decrypt(ct: bytes, key: bytes, iv: bytes, rcons: list[int]) -> bytes:
    rks = expand_key_custom(key, rcons)
    prev = iv
    out = bytearray()
    for i in range(0, len(ct), 16):
        blk = ct[i : i + 16]
        dec = decrypt_block(blk, rks)
        out.extend(a ^ b for a, b in zip(dec, prev))
        prev = blk
    pad = out[-1]
    assert 1 <= pad <= 16 and all(b == pad for b in out[-pad:]), f"無效 PKCS#7 填充: {pad}"
    return bytes(out[:-pad])


def cbc_encrypt(pt: bytes, key: bytes, iv: bytes, rcons: list[int]) -> bytes:
    rks = expand_key_custom(key, rcons)
    pad = 16 - (len(pt) % 16)
    padded = pt + bytes([pad] * pad)
    prev = iv
    out = bytearray()
    for i in range(0, len(padded), 16):
        xored = bytes(a ^ b for a, b in zip(padded[i : i + 16], prev))
        enc = encrypt_block(xored, rks)
        out.extend(enc)
        prev = enc
    return bytes(out)


def main():
    pt = cbc_decrypt(CIPHERTEXT, KEY, IV, CUSTOM_RCONS)
    text = pt.decode("utf-8").strip()
    m = re.search(r"SEKAI\{[^}]+\}", text)
    assert m, "未在明文中找到旗標！"
    flag = m.group(0)

    print(f"[*] 魔改 Rcon：{[hex(r) for r in CUSTOM_RCONS]}")
    print(f"[*] 解密明文（{len(pt)} 位元組）：\n    {text}")
    print(f"[+] Flag：{flag}")

    # 正向重加密驗證：須 100% 還原原始 160 位元組 flag.txt.enc
    re_enc = cbc_encrypt(pt, KEY, IV, CUSTOM_RCONS)
    assert re_enc == CIPHERTEXT, "正向重加密結果與原始密文不符！"
    print("[*] 正向重加密驗證：160/160 位元組與 flag.txt.enc 完全一致")
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
