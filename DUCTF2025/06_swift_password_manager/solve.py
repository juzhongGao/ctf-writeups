#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Trilogy Solver & LIEF Verifier for: [DownUnderCTF 2025] SwiftPasswordManager
(ClickMe [Easy] + LoadMe [Medium] + CrackMe [Hard])

Target Binary SHA-256: 72d3d1e6eee075bf2066d99b4d9b833702e907ea1a54f3e684534db3d5adf65d
Target Vault  SHA-256: d70dda38b7bae1083a903def7c881163059a5a10483caab7361cb89a0a778ac1

涵蓋三道共用同一支 8.9 MB SwiftCrossUI Linux ELF 二進位檔的關卡：
1. ClickMe：反編譯停用按鈕閉包 @ 0x35c580，以仿射 XOR 金鑰流 (17 + 38*i) 解密 72-byte Flag。
2. LoadMe ：反編譯 SPMFileManager.save @ 0x3571d0 與 BinaryEncoder @ 0x3560e0，以 43,690 次
            迭代 SHA-256(key || salt) 衍生 AES-256-GCM 金鑰，解密並解析 SPM1 密碼庫。
3. CrackMe：反編譯 String.h() @ 0x355d90 與 0x35e630 驗證閉包，綜合 Swift 小字串比對、
            平方索引雜湊反查、z3 線性方程組、Zip/Reverse 與成對互換偏移還原 37 字元 Flag，
            並通過正反字串雙重 64-bit String.h() 校驗。
"""

import datetime
import hashlib
import os
import struct
import uuid
import z3
from Crypto.Cipher import AES

# ── 1. Part 1 (ClickMe): 提取自 .rodata @ 0x562cc8 + 40 的 72-byte 加密資料 ──
CLICKME_ENC = bytes.fromhex(
    "55621ed7efb49f6e3213d2d1bc9c443e02f2e297614a0a19d4b3997c5700ecd8"
    "8e906f2610ead1846e52392cfdd080785f2322ceac8e7b6418e8d88c9a7e2b1f"
    "cec2ae66762601e6"
)

# ── 2. Part 2 (LoadMe): 題目附檔 passwords.spm (210 bytes) 與主密碼 "DUCTF2025!" ──
PASSWORDS_SPM = bytes.fromhex(
    "53504d310100000020005f48e861d3230216a774dbb4a0eb2da00e03cb578fc7"
    "6c545433a3fe0f13d2a00c0056a39bc47281b9616035e692100032515b011bf6"
    "e005ae4633b3708ce6e8840000004a5537affc72008b01c38dc4a2b312b41a82"
    "a70d654d311c4f95561703bc1d61851a3f7eeff0dfcc91cbbbb794834ce700bf"
    "cef37a7c45d051db38504fb7ce27194c68b64ec46215bdc775a5bbe36b0d70d5"
    "f86e9f4cc0f65a5e4c4e3f075cc4cd366f598b4982f733fbfe9475991cb32c34"
    "05792c53f89b502fcaee153bde1f212984ac"
)
LOADME_MASTER_PW = b"DUCTF2025!"
LOADME_KDF_ROUNDS = 43690  # 0xAAAA (SPMFileManager.save @ 0x3571d0)

# ── 3. Part 3 (CrackMe): 提取自 0x562d40 + 32 的 5 個 UInt64 平方索引雜湊值 ──
CRACKME_SQ_HASHES = [
    0x2100341B8E4EE2E8,
    0x210034688E4EE2B5,
    0x210034748E4EE2C1,
    0x210034638E4EE2B0,
    0x210034058E4EE2D2,
]
CRACKME_FWD_LOW32 = (-661603659) & 0xFFFFFFFF    # 0xd890bab5
CRACKME_REV_HIGH32 = (-2132978810) & 0xFFFFFFFF  # 0x80dd5386


def rol64(x: int, r: int) -> int:
    return ((x << r) | (x >> (64 - r))) & 0xFFFFFFFFFFFFFFFF


def swift_string_h(s: str) -> int:
    """復現 Swift 擴充方法 String.h() -> UInt64 (@ 0x355d90)。"""
    v0 = 2166136261  # FNV-1a 32-bit offset basis
    v1 = 16777619    # FNV-1a 32-bit prime
    for idx, b in enumerate(s.encode("utf-8")):
        v0 = (rol64(v0, 7) ^ b) & 0xFFFFFFFFFFFFFFFF
        v1 = (33 * v1 + b * (idx + 1)) & 0xFFFFFFFFFFFFFFFF
    return (v0 ^ rol64(v1, 32)) & 0xFFFFFFFFFFFFFFFF


def solve_clickme() -> str:
    """Part 1 (ClickMe)：仿射遞增 XOR 金鑰流 k_i = (17 + 38 * i) mod 256。"""
    pt = bytes(((17 + 38 * i) & 0xFF) ^ b for i, b in enumerate(CLICKME_ENC))
    return pt.decode("utf-8")


def parse_login_entries(blob: bytes) -> list[dict]:
    """依 BinaryEncoder.encode([LoginEntry]) (@ 0x3560e0) 逆向解碼二進位條目。"""
    pos = 0
    (count,) = struct.unpack_from("<I", blob, pos)
    pos += 4

    def read_str() -> str:
        nonlocal pos
        (slen,) = struct.unpack_from("<I", blob, pos)
        pos += 4
        val = blob[pos : pos + slen].decode("utf-8")
        pos += slen
        return val

    entries = []
    for _ in range(count):
        entry_uuid = str(uuid.UUID(bytes=blob[pos : pos + 16]))
        pos += 16
        title = read_str()
        username = read_str()
        password = read_str()
        notes = read_str()
        created_ts, modified_ts = struct.unpack_from("<qq", blob, pos)
        pos += 16
        entries.append(
            {
                "uuid": entry_uuid,
                "title": title,
                "username": username,
                "password": password,
                "notes": notes,
                "created": datetime.datetime.fromtimestamp(created_ts, datetime.timezone.utc).isoformat(),
                "modified": datetime.datetime.fromtimestamp(modified_ts, datetime.timezone.utc).isoformat(),
            }
        )
    assert pos == len(blob), f"Trailing bytes in LoginEntry stream: {len(blob) - pos}"
    return entries


def solve_loadme() -> tuple[str, list[dict]]:
    """Part 2 (LoadMe)：解析 SPM1 容器、執行 43,690 輪 SHA-256 KDF 並以 AES-256-GCM 解密。"""
    assert PASSWORDS_SPM[:4] == b"SPM1"
    ver, salt_len = struct.unpack_from("<IH", PASSWORDS_SPM, 4)
    assert ver == 1
    pos = 10
    salt = PASSWORDS_SPM[pos : pos + salt_len]
    pos += salt_len

    (nonce_len,) = struct.unpack_from("<H", PASSWORDS_SPM, pos)
    pos += 2
    nonce = PASSWORDS_SPM[pos : pos + nonce_len]
    pos += nonce_len

    (tag_len,) = struct.unpack_from("<H", PASSWORDS_SPM, pos)
    pos += 2
    tag = PASSWORDS_SPM[pos : pos + tag_len]
    pos += tag_len

    (ct_len,) = struct.unpack_from("<I", PASSWORDS_SPM, pos)
    pos += 4
    ct = PASSWORDS_SPM[pos : pos + ct_len]
    assert pos + ct_len == len(PASSWORDS_SPM)

    key = LOADME_MASTER_PW
    for _ in range(LOADME_KDF_ROUNDS):
        key = hashlib.sha256(key + salt).digest()

    plain = AES.new(key, AES.MODE_GCM, nonce=nonce).decrypt_and_verify(ct, tag)
    entries = parse_login_entries(plain)
    return entries[0]["notes"], entries


def solve_crackme() -> str:
    """Part 3 (CrackMe)：彙整 0x35e630 全部 8 組字元/代數/序列/雜湊約束，還原 29 字元核心串。"""
    chars = ["?"] * 29

    # 1. 直接字元與結尾點號約束 (0x35e630 lines 1075, 1313, 1369, 1506)
    chars[0], chars[26], chars[27], chars[28] = "c", "d", ".", "."

    # 2. compactMap #2 (0x359010): 2 <= i < 8 且 (i + 2) % 3 == 0 -> i in {4, 7} == "5g"
    chars[4], chars[7] = "5", "g"

    # 3. compactMap #1 (0x358ea0): reversed(s[0:8]) 的偶數索引 [s[7], s[5], s[3], s[1]]
    #    t[0]='g', t[1]=105('i'), (t[2]+111)&0xFF == 159('0'), t[3] 為偶數且 (t[3]+103)//2 == 103('h')
    chars[5] = chr(105)
    chars[3] = chr(((-97) & 0xFF) - 111)
    chars[1] = chr(104)

    # 4. 平方索引單字元 String.h() 反查 (0x363090: k=1..5 -> k^2 in {1, 4, 9, 16, 25})
    h_table = {swift_string_h(chr(c)): chr(c) for c in range(32, 127)}
    for k, target_h in enumerate(CRACKME_SQ_HASHES, 1):
        ch = h_table[target_h]
        if chars[k * k] != "?":
            assert chars[k * k] == ch
        chars[k * k] = ch

    # 5. 線性方程組 #1 (s[2], s[6], s[8]) 與 #2 (s[14], s[15], s[24]) — z3 求解
    a, b, c = z3.Ints("s2 s6 s8")
    s1 = z3.Solver()
    s1.add(a + 2 * b + 3 * c == 552, 4 * a + 5 * b + 6 * c == 1404, 6 * a + 8 * b + 9 * c == 2145)
    assert s1.check() == z3.sat
    m1 = s1.model()
    chars[2], chars[6], chars[8] = chr(m1[a].as_long()), chr(m1[b].as_long()), chr(m1[c].as_long())

    x, y, z = z3.Ints("s14 s15 s24")
    s2 = z3.Solver()
    s2.add(x + 2 * y + 3 * z == 383, 4 * x + 5 * y + 6 * z == 959, 9 * (x + z) + 8 * y == 1641)
    assert s2.check() == z3.sat
    m2 = s2.model()
    chars[14], chars[15], chars[24] = chr(m2[x].as_long()), chr(m2[y].as_long()), chr(m2[z].as_long())

    # 6. Zip + flatMap + reversed (0x359280): s[10:14] 與 s[20:24] 交錯反轉 == 0x5F317035345F7368 ("hs_45p1_")
    interleaved = struct.pack("<Q", 0x5F317035345F7368).decode("ascii")[::-1]
    for i in range(4):
        chars[10 + i] = interleaved[2 * i]
        chars[20 + i] = interleaved[2 * i + 1]

    # 7. 相鄰字元互換並 ±1 偏移: chr(s[16+i+1] - 1) + chr(s[16+i] + 1) == 0x655E3171 ("q1^e")
    shifted = struct.pack("<I", 0x655E3171).decode("ascii")
    for i in range(0, 4, 2):
        c_even = chr(ord(shifted[i + 1]) - 1)
        c_odd = chr(ord(shifted[i]) + 1)
        if chars[16 + i] != "?":
            assert chars[16 + i] == c_even
        chars[16 + i], chars[16 + i + 1] = c_even, c_odd

    core = "".join(chars)
    assert "?" not in core

    # 8. 雙重全局 64-bit String.h() 雜湊校驗
    assert (swift_string_h(core) & 0xFFFFFFFF) == CRACKME_FWD_LOW32
    assert ((swift_string_h(core[::-1]) >> 32) & 0xFFFFFFFF) == CRACKME_REV_HIGH32

    return f"DUCTF{{{core}.}}"


def verify_against_binaries(elf_path: str, spm_path: str) -> bool:
    """可選驗證：使用 LIEF 直接從 8.9 MB Swift ELF 提取常數與雜湊陣列，並核對磁碟 passwords.spm。"""
    import lief

    elf = lief.parse(elf_path)
    disk_click = bytes(elf.get_content_from_virtual_address(0x562CC8 + 40, 72))
    disk_hashes = list(struct.unpack("<5Q", bytes(elf.get_content_from_virtual_address(0x562D40 + 32, 40))))
    with open(spm_path, "rb") as fp:
        disk_spm = fp.read()
    return disk_click == CLICKME_ENC and disk_hashes == CRACKME_SQ_HASHES and disk_spm == PASSWORDS_SPM


if __name__ == "__main__":
    flag_click = solve_clickme()
    flag_load, entries = solve_loadme()
    flag_crack = solve_crackme()

    print(f"[1/3 ClickMe] Flag : {flag_click}")
    print(f"[2/3 LoadMe ] Entry: title={entries[0]['title']!r}, user={entries[0]['username']!r}, pw={entries[0]['password']!r}")
    print(f"[2/3 LoadMe ] Flag : {flag_load}")
    print(f"[3/3 CrackMe] Flag : {flag_crack}")
    print("[+] All 3 challenges verified (Affine-XOR + AES-256-GCM GHASH + dual 64-bit String.h)!")

    base_dir = os.path.join(
        os.path.dirname(__file__), "..", "..", "binaries", "06_ductf25_swift_pm"
    )
    elf_file = os.path.join(base_dir, "SwiftPasswordManager.generic", "bin", "swiftpasswordmanager")
    spm_file = os.path.join(base_dir, "passwords.spm")
    if os.path.exists(elf_file) and os.path.exists(spm_file):
        assert verify_against_binaries(elf_file, spm_file)
        print("[+] LIEF Swift ELF static constants & passwords.spm binary integrity verified!")
