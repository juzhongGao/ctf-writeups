#!/usr/bin/env python3
"""
corCTF 2025 - bubble-vm 獨立離線求解與完整 VM 驗證腳本

核心原理：
1. bubble_vm 為 29 指令（字元 'a'..'}'）的 64 位元有號整數 Tape VM，擁有 2,048 格
   記憶體 tape[0..2047]（初始 tape[0] = 0x800）、資料指標 dp 與程式計數器 pc。
2. program2.txt（9,669 指令）要求輸入 corctf{<36_chars>}，並對 36 個內部字元依序執行：
   - 依前一步狀態產生的大小寫翻轉位元 flip（初始 0），對當前字元 c 做 c_eff = c ^ (32 if flip else 0)：
       'H' -> -1,  'h' -> +1,  'a' -> 0,  其餘 -> 5
     存入 6×6 矩陣 B（位於 tape[73, 75, ..., 143]）。
   - 以原始字元 c 更新 64 位元狀態（初始 0xDEADBEEF）5 輪：
       state = (state * 13 + c) & 0xFFFFFFFFFFFFFFFF
     取 flip = (state >> 32) & 1 供下一個字元使用。
3. 最後搭配常數 6×6 路徑圖 P_6 鄰接矩陣 M（det(M) = -1），驗證：
       M * B != 0   且   M * B * B - B == 0
   唯一滿秩解即為 B = M^{-1}（元素全在 {-1, 0, 1}），由 i = 0..35 遞推即直接還原唯一旗標。
4. 本腳本內嵌壓縮後的原始 program2.txt，實作完整 29 指令 bubble_vm 直譯器驗證正反例。
"""

import base64
import zlib

MASK64 = (1 << 64) - 1

# 原始 program2.txt（9,669 位元組，zlib + base64）
PROGRAM2_ZLIB_B64 = (
    "eNrtWgt3qyAM/q0xqdXNnbv2KHWb/vcLWJWXgODW7ZzStbUQYsiDfMEBAbJWayVRN7BWdo8f8gIZ"
    "NXiZ3nOTv4GAOAfocKUTfViQwrWUfWegkVbChd/ysbwjOSxSqJz23N6evY/HrA9l5iVBAboGUkRQ"
    "5UjQom2B/XK4lJlkFF2ZTYZi9dVkWsmtnmR12+6Xw8nimMDM4Yo5/uR0ySCbL9k9WEFqiNH3/cfl"
    "8/TG6HoGqG7X20vdXWF8796LusaufA4+B5+D0YMi6qZ8L+NPuZya1TF3Kdhhk8aAF5tTOezAC7jz"
    "swj6kmlMDViykJ2YxpTp9xhNtGOw05ANvHFxWngVdK+AbiK8aSzntcw3PiH+I8KJn3jxq3F7keaG"
    "bGbiTxhaKAb+YwB9n3Rv2q7M7s4UW2DMI6KVBx0i0viJbCAmFELya/lr6Zu78aA20OiCwWs60o1m"
    "q6zXDN74RjfwQO92vp2M8wiCclmx2Du8OZm/d1SHmv3vN5g5J0EjjoDdxyFo9QeazVVB9Js1yw6b"
    "eXa2PlCbbijP5/bbto8xTEDM1Pt7yu5dy3OVDMm6To+hoG96FOR3/4jgyIm/oHtEBF7QPdToAioQ"
    "7lBEXqHjPERiLQ5gRj8UAZ7nBwhjgQGoFtXdLtRgC9qtKGuBWBO0OKgxhAuvS7lKnt/W94BS1QWH"
    "QgaE/dX51ZdDIvPrIdtfk8ohX8iI5Sdu3AeAg+/Kn4/G4ZkpsfEFk19dwTX/cUQTk/cC+C8OE6RF"
    "VFSRdYQO8mB7tLnss4OQx4SQjFcjvr2qaTKRahgsHhI9EWsJGC+ztjkC1Ucb5SDwn5dmwzl2z9YU"
    "MNxxZM6DOf9ec5vaxkmk6ULKEKJ3lC2oej6nFDNgPsUkqpRDzhI72Ug8+q1IFhHqCJEK1NUpgmuB"
    "8pGxRJbmWWHbWg93FTGrwMNb8eYovhK0X0orbzPEj9/B0wIz67Al9tDh4RX3o5FXILQOGXeUzczw"
    "6bUMZeZDhXmsfeiAt943tFvzuJyKdeAMcq7nehpQfW1vPuczKNOVVfxs7yy18sJ6Ov63evSfyvV8"
    "IT7lE233BziL6K3Tkzvt3QnvOydzWVxQtn+DALb8cKWHgroOzBzxg50isJEWd/H58ELDPagSXcJW"
    "3uTmzW3ufzZx5jax//wHOWK9MQ=="
)

# 6×6 路徑圖 P_6 鄰接矩陣 M（位於 tape[1, 3, ..., 71]）
M = [
    [0, 1, 0, 0, 0, 0],
    [1, 0, 1, 0, 0, 0],
    [0, 1, 0, 1, 0, 0],
    [0, 0, 1, 0, 1, 0],
    [0, 0, 0, 1, 0, 1],
    [0, 0, 0, 0, 1, 0],
]


def s64(v: int) -> int:
    v &= MASK64
    return v - (1 << 64) if v >= (1 << 63) else v


def invert_int_matrix(mat: list[list[int]]) -> list[list[int]]:
    """以高斯-約當消去法計算單模整數矩陣 M（det = ±1）的精確整數反矩陣 M^{-1}。"""
    n = len(mat)
    aug = [list(map(float, mat[i])) + [1.0 if i == j else 0.0 for j in range(n)] for i in range(n)]
    for col in range(n):
        piv = max(range(col, n), key=lambda r: abs(aug[r][col]))
        aug[col], aug[piv] = aug[piv], aug[col]
        scale = aug[col][col]
        aug[col] = [x / scale for x in aug[col]]
        for r in range(n):
            if r != col and aug[r][col] != 0.0:
                f = aug[r][col]
                aug[r] = [aug[r][c] - f * aug[col][c] for c in range(2 * n)]
    return [[int(round(aug[i][n + j])) for j in range(n)] for i in range(n)]


def encode_matrix_to_flag(target_b: list[int]) -> str:
    """依 5 輪 64 位元 LCG 與大小寫翻轉規則，由目標 6×6 矩陣 B 遞推還原 36 字元輸入。"""
    state = 0xDEADBEEF
    flip = 0
    chars = []
    val_to_base = {-1: ord("H"), 0: ord("a"), 1: ord("h")}
    for val in target_b:
        ch = val_to_base[val] ^ (32 if flip else 0)
        chars.append(chr(ch))
        for _ in range(5):
            state = (state * 13 + ch) & MASK64
        flip = (state >> 32) & 1
    return "corctf{" + "".join(chars) + "}"


def run_bubble_vm(program: str, stdin_bytes: bytes, max_steps: int = 500000) -> str:
    """完整實作 bubble_vm 29 條指令的純 Python 直譯器。"""
    code = [ch for ch in program if 0x61 <= ord(ch) <= 0x7D]
    tape = [0] * 0x800
    tape[0] = 0x800
    dp = 0
    pc = 0
    pos = 0
    out = bytearray()

    for _ in range(max_steps):
        if not (0 <= pc < len(code)):
            raise RuntimeError(f"無效指令位址 pc={pc}")
        if not (0 <= dp < 0x800):
            raise RuntimeError(f"無效資料位址 dp={dp}")
        op = code[pc]

        if op == "a":
            tape[dp], tape[dp + 1] = tape[dp + 1], tape[dp]
        elif op == "b":
            tape[dp] = tape[dp + 1]
        elif op == "c":
            dp -= 1
        elif op == "d":
            dp += 1
        elif op == "e":
            if tape[dp + 1] == 0:
                pc += tape[dp] - 1
        elif op == "f":
            if tape[dp + 1] != 0:
                pc += tape[dp] - 1
        elif op == "g":
            tape[dp] = s64(tape[dp] + tape[dp + 1])
        elif op == "h":
            tape[dp] = s64(tape[dp] - tape[dp + 1])
        elif op == "i":
            tape[dp] = s64(tape[dp] * tape[dp + 1])
        elif op == "j":
            a, b = tape[dp], tape[dp + 1]
            q = int(abs(a) // abs(b)) * (-1 if (a < 0) ^ (b < 0) else 1)
            tape[dp] = s64(q)
        elif op == "k":
            a, b = tape[dp], tape[dp + 1]
            q = int(abs(a) // abs(b)) * (-1 if (a < 0) ^ (b < 0) else 1)
            tape[dp] = s64(a - q * b)
        elif op == "l":
            tape[dp] = s64((tape[dp] & MASK64) << (tape[dp + 1] & 63))
        elif op == "m":
            tape[dp] = s64((tape[dp] & MASK64) >> (tape[dp + 1] & 63))
        elif op == "n":
            tape[dp] = s64(tape[dp] >> (tape[dp + 1] & 63))
        elif op == "o":
            tape[dp] = s64(tape[dp] ^ tape[dp + 1])
        elif op == "p":
            tape[dp] = s64(tape[dp] & tape[dp + 1])
        elif op == "q":
            tape[dp] = s64(tape[dp] | tape[dp + 1])
        elif op == "r":
            tape[dp] = 1 if tape[dp] != 0 else 0
        elif op == "s":
            tape[dp] = s64(~tape[dp])
        elif op == "t":
            tape[dp] = s64(tape[dp] + 1)
        elif op == "u":
            tape[dp] = s64(tape[dp] - 1)
        elif op == "v":
            tape[dp] = 0
        elif op == "w":
            tape[dp] = stdin_bytes[pos] if pos < len(stdin_bytes) else -1
            pos += 1
        elif op == "x":
            out.append(tape[dp] & 0xFF)
        elif op == "y":
            break
        elif op == "z":
            tape[dp] = dp
        elif op == "{":
            pass
        elif op == "|":
            val = tape[dp + 1]
            dp = tape[dp]
            tape[dp] = val
        elif op == "}":
            old_pc = pc + 1
            pc = tape[dp] - 1
            tape[dp] = old_pc
        pc += 1

    return out.decode("ascii", errors="replace")


def main():
    m_inv = invert_int_matrix(M)
    print("[*] 計算出 6×6 整數反矩陣 M^{-1}：")
    for row in m_inv:
        print("   ", row)

    flat_b = [x for row in m_inv for x in row]
    flag = encode_matrix_to_flag(flat_b)
    print(f"[+] Flag：{flag}")

    prog = zlib.decompress(base64.b64decode(PROGRAM2_ZLIB_B64)).decode("ascii")
    out_ok = run_bubble_vm(prog, (flag + "\n").encode("ascii"))
    verdict_ok = out_ok.strip().splitlines()[-2]
    print(f"[*] VM 正向驗證（正確旗標）：{verdict_ok!r}")

    zero_flag = encode_matrix_to_flag([0] * 36)
    out_zero = run_bubble_vm(prog, (zero_flag + "\n").encode("ascii"))
    verdict_zero = out_zero.strip().splitlines()[-2]
    print(f"[*] VM 反例驗證（全零矩陣）：{verdict_zero!r}")

    bad_flag = flag[:-2] + "X}"
    out_bad = run_bubble_vm(prog, (bad_flag + "\n").encode("ascii"))
    verdict_bad = out_bad.strip().splitlines()[-2]
    print(f"[*] VM 反例驗證（竄改旗標）：{verdict_bad!r}")

    assert verdict_ok == "Flag accepted", f"正確旗標驗證失敗: {verdict_ok}"
    assert verdict_zero == "Flag rejected", "全零矩陣應被拒絕！"
    assert verdict_bad == "Flag rejected", "竄改旗標應被拒絕！"
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
