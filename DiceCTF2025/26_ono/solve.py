#!/usr/bin/env python3
"""
DiceCTF 2025 - ono 獨立離線求解與四層洋蔥正向驗證腳本

核心原理：
ono（取自西班牙文 oño / 洋蔥）為 4 層 memfd_create + fexecve 巢狀自解密 ELF 鏈，
將 32 位元組旗標切分為 4 個 little-endian uint64（q0, q1, q2, q3），每層透過環境變數
"oooo=%llu" 傳遞下一層金鑰 env_o：
1. Stage 1：以 q0 透過 (data[i] * 0x4c01db400b0c9) ^ rbx 解密內嵌 Stage 2 ELF。
   利用 ELF 64-bit 標頭首 8 位元組 0x00010102464c457f 直接反推 q0 = b"dice{n0w"，
   並經 32 輪 rol64((rbx * 0x28757b2) ^ (rbx * 0x25), 7) 算出 env_o_1。
2. Stage 2：依 str(env_o_1) 十進位字串每位字元奇偶性，對 q1 依序做 rol64(x, 19) 或
   x * 0x539 (mod 2^64)，比對目標 0xf5b5e8549fa67db9。反向求逆即得 q1 = b"_w3r3_c0"，
   並計算 env_o_2 = env_o_1 ^ q1，再以逐位元組滑動 64-bit 乘法解密 Stage 3 ELF。
3. Stage 3：檢查 q2 % 0x539 != 0x320 且 (q2 * A + B) == env_o_2 (mod 2^64)，因 gcd(A, 2^64) = 2，
   於 2 組同餘解中唯一可印 ASCII 解為 q2 = b"oK1nG_w1"；傳遞 env_o_3 = (env_o_2 * A + B) mod 2^64，
   並呼叫 memfrob (XOR 0x2a) 解密 Stage 4 ELF。
4. Stage 4：令 r8 = q3 ^ env_o_3 視為 8×8 二元網格，要求所有 0 格 4-連通，且 7 個線索格
   (1..7) 皆為 1 且其 4-連通 1-島嶼大小分別等於線索值（Nurikabe 謎題）。
   以 z3 建模求解並證明唯一解為 q3 = b"tH_g4s!}"。
"""

import struct
import time
import z3

MASK64 = (1 << 64) - 1
ELF_MAGIC8 = 0x00010102464C457F

# Stage 1 .data @ 0x4080 首個加密 QWORD 與乘數
STAGE1_DATA0 = 0x7F861CD6D160EBC3
STAGE1_MUL = 0x4C01DB400B0C9

# Stage 2 目標值與奇數乘數
STAGE2_TARGET = 0xF5B5E8549FA67DB9
STAGE2_MUL = 0x539

# Stage 3 .data @ 0x4050 (A) 與 @ 0x4048 (B)
STAGE3_A = 0xD4308F96CA525D5A
STAGE3_B = 0x7E34413175C77CE8

# Stage 4 .data @ 0x4060 的 8×8 Nurikabe 線索格 (row, col, island_size)
STAGE4_CLUES = [
    (2, 3, 1),
    (4, 1, 5),
    (4, 7, 7),
    (5, 2, 3),
    (5, 5, 4),
    (6, 4, 6),
    (7, 2, 2),
]


def rol64(x: int, n: int) -> int:
    x &= MASK64
    return ((x << n) | (x >> (64 - n))) & MASK64


def ror64(x: int, n: int) -> int:
    x &= MASK64
    return ((x >> n) | (x << (64 - n))) & MASK64


def solve_stage1() -> tuple[int, int]:
    """利用 ELF 魔數直接反推 q0 與 env_o_1。"""
    q0 = ((STAGE1_DATA0 * STAGE1_MUL) & MASK64) ^ ELF_MAGIC8
    rbx = q0
    for _ in range(32):
        rbx = rol64(((rbx * 0x28757B2) & MASK64) ^ ((rbx * 0x25) & MASK64), 7)
    return q0, rbx


def solve_stage2(env_o_1: int) -> tuple[int, int]:
    """對 Stage 2 的 rol64 / 乘 0x539 運算鏈逐字元求逆，還原 q1 與 env_o_2。"""
    inv_mul = pow(STAGE2_MUL, -1, 1 << 64)
    val = STAGE2_TARGET
    for ch in reversed(str(env_o_1)):
        if ord(ch) & 1:
            val = ror64(val, 0x13)
        else:
            val = (val * inv_mul) & MASK64
    q1 = val
    return q1, env_o_1 ^ q1


def solve_stage3(env_o_2: int) -> tuple[int, int]:
    """求解線性同餘 (q2 * A + B) ≡ env_o_2 (mod 2^64) 並選出可印 ASCII 解 q2。"""
    g = 2  # gcd(STAGE3_A, 2^64) = 2
    mod_half = (1 << 64) // g
    diff = (env_o_2 - STAGE3_B) & MASK64
    assert diff % g == 0
    base = ((diff // g) * pow(STAGE3_A // g, -1, mod_half)) % mod_half
    cands = [base + k * mod_half for k in range(g)]
    valid = [
        c for c in cands
        if c % 0x539 != 0x320 and all(0x20 <= b <= 0x7E for b in struct.pack("<Q", c))
    ]
    assert len(valid) == 1, f"Stage 3 解不唯一: {valid}"
    q2 = valid[0]
    env_o_3 = (env_o_2 * STAGE3_A + STAGE3_B) & MASK64
    return q2, env_o_3


def solve_stage4(env_o_3: int) -> tuple[int, bool]:
    """使用 z3 求解 Stage 4 的 8×8 4-連通 Nurikabe 謎題並證明唯一性。"""
    s = z3.Solver()
    bit = [[z3.Bool(f"b_{r}_{c}") for c in range(8)] for r in range(8)]
    env_bytes = struct.pack("<Q", env_o_3)

    q3_bytes = []
    for r in range(8):
        r8_bv = z3.Concat(*[z3.If(bit[r][c], z3.BitVecVal(1, 1), z3.BitVecVal(0, 1)) for c in range(7, -1, -1)])
        q_bv = r8_bv ^ z3.BitVecVal(env_bytes[r], 8)
        q3_bytes.append(q_bv)
        if r == 7:
            s.add(q_bv == ord("}"))
        else:
            s.add(z3.UGE(q_bv, 0x21), z3.ULE(q_bv, 0x7E))

    comp = [[z3.Int(f"id_{r}_{c}") for c in range(8)] for r in range(8)]
    dist = [[z3.Int(f"d_{r}_{c}") for c in range(8)] for r in range(8)]

    def nbrs(r, c):
        for dr, dc in ((-1, 0), (1, 0), (0, -1), (0, 1)):
            nr, nc = r + dr, c + dc
            if 0 <= nr < 8 and 0 <= nc < 8:
                yield nr, nc

    for r in range(8):
        for c in range(8):
            s.add(comp[r][c] >= 0, comp[r][c] <= 8)
            s.add(z3.Implies(z3.Not(bit[r][c]), comp[r][c] == 0))
            s.add(z3.Implies(bit[r][c], comp[r][c] >= 1))
            for nr, nc in nbrs(r, c):
                s.add(z3.Implies(z3.And(bit[r][c], bit[nr][nc]), comp[r][c] == comp[nr][nc]))

    for idx, (cr, cc, sz) in enumerate(STAGE4_CLUES, 1):
        s.add(bit[cr][cc], comp[cr][cc] == idx, dist[cr][cc] == 0)
        s.add(z3.Sum([z3.If(comp[r][c] == idx, 1, 0) for r in range(8) for c in range(8)]) == sz)
        for r in range(8):
            for c in range(8):
                if (r, c) == (cr, cc):
                    continue
                s.add(z3.Implies(
                    comp[r][c] == idx,
                    z3.And(
                        dist[r][c] >= 1,
                        dist[r][c] < sz,
                        z3.Or(*[z3.And(comp[nr][nc] == idx, dist[nr][nc] == dist[r][c] - 1) for nr, nc in nbrs(r, c)]),
                    ),
                ))

    sea_roots = []
    for r in range(8):
        for c in range(8):
            sea_roots.append(z3.And(z3.Not(bit[r][c]), dist[r][c] == 0))
            s.add(z3.Implies(z3.Not(bit[r][c]), dist[r][c] >= 0))
            s.add(z3.Implies(
                z3.And(z3.Not(bit[r][c]), dist[r][c] > 0),
                z3.And(
                    dist[r][c] < 64,
                    z3.Or(*[z3.And(z3.Not(bit[nr][nc]), dist[nr][nc] == dist[r][c] - 1) for nr, nc in nbrs(r, c)]),
                ),
            ))
    s.add(z3.Sum([z3.If(sr, 1, 0) for sr in sea_roots]) == 1)

    assert s.check() == z3.sat, "Stage 4 無解！"
    m = s.model()
    q3_raw = bytes(m.evaluate(qb).as_long() for qb in q3_bytes)
    q3 = struct.unpack("<Q", q3_raw)[0]

    # 唯一性證明
    s.add(z3.Or(*[qb != m.evaluate(qb) for qb in q3_bytes]))
    is_unique = s.check() == z3.unsat
    return q3, is_unique


def verify_all_stages(flag: str) -> bool:
    """純 Python 完整正向驗證全部 4 層檢查邏輯（含 Stage 4 DFS flood-fill）。"""
    raw = flag.encode("ascii")
    if len(raw) != 32:
        return False
    q0, q1, q2, q3 = struct.unpack("<4Q", raw)

    # Stage 1: 驗證首 8 位元組解密出 ELF 魔數並計算 env_o_1
    if (((STAGE1_DATA0 * STAGE1_MUL) & MASK64) ^ q0) != ELF_MAGIC8:
        return False
    env1 = q0
    for _ in range(32):
        env1 = rol64(((env1 * 0x28757B2) & MASK64) ^ ((env1 * 0x25) & MASK64), 7)

    # Stage 2: 正向檢查十進位偶奇變換
    v = q1
    for ch in str(env1):
        v = rol64(v, 0x13) if (ord(ch) & 1) else ((v * STAGE2_MUL) & MASK64)
    if v != STAGE2_TARGET:
        return False
    env2 = env1 ^ q1

    # Stage 3: 正向檢查模數與 LCG
    if q2 % 0x539 == 0x320 or ((q2 * STAGE3_A + STAGE3_B) & MASK64) != env2:
        return False
    env3 = (env2 * STAGE3_A + STAGE3_B) & MASK64

    # Stage 4: 真實 4-連通 DFS flood-fill 檢查所有 0 格連通與 7 個線索島嶼大小
    r8 = q3 ^ env3
    def flood_fill(pos: int) -> int:
        target_bit = (r8 >> pos) & 1
        seen = {pos}
        stack = [pos]
        while stack:
            cur = stack.pop()
            r, c = divmod(cur, 8)
            for dr, dc in ((-1, 0), (1, 0), (0, -1), (0, 1)):
                nr, nc = r + dr, c + dc
                if 0 <= nr < 8 and 0 <= nc < 8:
                    npos = nr * 8 + nc
                    if npos not in seen and ((r8 >> npos) & 1) == target_bit:
                        seen.add(npos)
                        stack.append(npos)
        return len(seen)

    zeros = [i for i in range(64) if ((r8 >> i) & 1) == 0]
    if zeros and flood_fill(zeros[-1]) != len(zeros):
        return False
    for r, c, sz in STAGE4_CLUES:
        pos = r * 8 + c
        if ((r8 >> pos) & 1) != 1 or flood_fill(pos) != sz:
            return False
    return True


def main():
    t0 = time.perf_counter()
    q0, env1 = solve_stage1()
    print(f"[*] Stage 1: q0 = {struct.pack('<Q', q0)!r} (env1 = 0x{env1:016x})")

    q1, env2 = solve_stage2(env1)
    print(f"[*] Stage 2: q1 = {struct.pack('<Q', q1)!r} (env2 = 0x{env2:016x})")

    q2, env3 = solve_stage3(env2)
    print(f"[*] Stage 3: q2 = {struct.pack('<Q', q2)!r} (env3 = 0x{env3:016x})")

    q3, unique = solve_stage4(env3)
    print(f"[*] Stage 4: q3 = {struct.pack('<Q', q3)!r}（唯一解：{unique}）")

    flag = struct.pack("<4Q", q0, q1, q2, q3).decode("ascii")
    print(f"[+] Flag：{flag}（總耗時 {time.perf_counter() - t0:.2f}s）")

    assert unique, "Stage 4 解不唯一！"
    assert verify_all_stages(flag), "正向 4 層驗證失敗！"
    assert not verify_all_stages(flag[:-2] + "X}"), "竄改反例應回傳 False！"
    print("[*] 四層正向驗證（含 Stage 4 DFS flood-fill）：通過（正例=True，反例=False）")
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
