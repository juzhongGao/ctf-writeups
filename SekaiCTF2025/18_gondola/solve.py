#!/usr/bin/env python3
"""
SekaiCTF 2025 - gondola 獨立離線求解與正向驗證腳本

核心原理：
1. chal.lua 為 C/WASI 程式經 WebAssembly-to-LuaJIT 轉譯的執行檔，核心 main 函式位於
   FUNC_LIST[78]（L10220..L10382）。
2. 程式要求輸入長度恰好 32 位元組，並切分為 8 個獨立的 little-endian uint32 區塊
   x_0..x_7，各自進入 switch(0..7) 的獨立 64-bit 混淆雜湊函式，搭配 .data 區段
   (@4352..4408) 的 8 組 64-bit 種子運算後，比對 (@4416..4472) 的 8 組目標雜湊值。
3. 本腳本使用 z3 64-bit BitVec 逐區塊精確求解，同時分析並重現 chunk[3] 因右移 51 位元
   與位元遮罩造成的 224 組數學碰撞現象，最後以純 Python 64-bit 正向驗證器交叉檢核。
"""

import struct
import time
import z3

# 從 chal.lua run_init_code() 記憶體資料段 @4352..4408 抽取的 8 組 64-bit 種子
SEEDS = [
    0x77AB3BD16E69044A,
    0x28613E1BA1B3368C,
    0x5B80A90427DFD027,
    0x7DD093E0AC1273C0,
    0xED2C47435820775F,
    0xD86CFA00C18D6218,
    0x5EA21A12280769D4,
    0xF40D246C3242308D,
]

# 從 chal.lua run_init_code() 記憶體資料段 @4416..4472 抽取的 8 組 64-bit 目標值
TARGETS = [
    0x291B5AC66A3AE85C,
    0xDF1EF268BD407C90,
    0xA9F798551B79797A,
    0x91E5B6EFCE05735A,
    0xF565B92F43A07C75,
    0x8E3DC34D4D9107BD,
    0xB43335BFC0181B24,
    0xD569CC8BADD8C4EB,
]

MASK64 = (1 << 64) - 1


# ---------------------------------------------------------------------------
# 純 Python 64-bit 運算原語（對應 LuaJIT bit.* / WebAssembly i64 語意）
# ---------------------------------------------------------------------------
def u64(v: int) -> int:
    return v & MASK64


def i64_ashr(x: int, n: int) -> int:
    x &= MASK64
    if x >= (1 << 63):
        x -= 1 << 64
    return (x >> (n & 63)) & MASK64


def shl64(x: int, n: int) -> int:
    return ((x & MASK64) << (n & 63)) & MASK64


def shr64(x: int, n: int) -> int:
    return (x & MASK64) >> (n & 63)


def rotl64(x: int, n: int) -> int:
    s = n & 63
    x &= MASK64
    return ((x << s) | (x >> (64 - s))) & MASK64 if s else x


def rotr64(x: int, n: int) -> int:
    s = n & 63
    x &= MASK64
    return ((x >> s) | (x << (64 - s))) & MASK64 if s else x


def bswap64(x: int) -> int:
    return struct.unpack("<Q", struct.pack(">Q", x & MASK64))[0]


def eval_chunk_concrete(idx: int, x: int) -> int:
    """純 Python 實作 FUNC_LIST[78] 的 8 個 switch 分支正向運算。"""
    x &= 0xFFFFFFFF
    if idx == 0:
        loc_8 = SEEDS[0]
        loc_9 = u64(rotl64(loc_8, 39) ^ loc_8)
        loc_16 = x & 62
        loc_17 = loc_16 | 1
        loc_18 = u64(
            u64(rotl64(loc_8, u64((shl64(-2841402449925361436, loc_16) & 36) + 49)) ^ loc_9)
            + u64(u64(rotr64(shr64(4759118972362874166, loc_16), loc_17) - x) ^ u64(-3306012594466711124))
        )
        loc_17 = rotl64(
            u64(shl64(loc_18, (((shr64(4356822460271002287, loc_16) & x) + 28) & 62) | 1) + loc_18),
            (rotl64(-3599654368322586570, loc_17) & 14) | 1,
        )
        loc_17 = u64(shl64(loc_17, (((shr64(u64(x * 742925643253982954), 56) + x) * 47) & 62) | 1) ^ loc_17)
        return u64(
            rotr64(loc_17, u64(shl64(-4774275202249070850, loc_16) * x) | 1)
            ^ rotl64(loc_17, 57)
            ^ loc_17
        )
    elif idx == 1:
        loc_10 = SEEDS[1]
        loc_18 = u64(loc_10 * (u64(x * 180512385711709) | 7380094324862376181))
        loc_16 = x & 62
        loc_17 = loc_16 | 1
        loc_18 = u64(
            shr64(loc_18, (rotr64(u64((shr64(1383475029465073410, loc_16) & x) - x), loc_17) & 62) | 1)
            ^ loc_18
        )
        loc_4 = u64(
            rotl64(loc_18, shr64(u64(x * u64(-8341237817759413455) + 5858299301512691920), loc_17) | 1)
            ^ rotl64(loc_18, shr64(shl64(u64(1003390 - x), loc_17), 15) | 1)
            ^ loc_18
        )
        return u64(bswap64(loc_4) + (u64(shl64(-6512376135701343602, loc_16) + 9021780107656055508) & 4886913136624203210))
    elif idx == 2:
        loc_11 = SEEDS[2]
        loc_16 = x & 62
        loc_17 = u64(
            u64(
                rotr64(loc_11, ((x * 52) ^ x) | 1)
                ^ rotr64(loc_11, shl64(1150443877981745306, loc_16) ^ 11)
                ^ loc_11
            )
            * ((u64(shl64(-1314727533138742334, loc_16) + x) ^ MASK64) | 1)
        )
        loc_17 = u64(
            rotl64(loc_17, shr64(((x & 81990) * 48316) + 15360, 11) | 1)
            ^ rotl64(loc_17, 53)
            ^ loc_17
        )
        loc_16 = u64(
            rotl64(loc_17, shr64(u64(shl64(shr64(6474080420971629382, loc_16), 11) + 1321443404618737664), 56) | 1)
            ^ rotl64(loc_17, u64(-(x & 14)) | 27)
            ^ loc_17
        )
        loc_16 = u64(loc_16 - shl64(loc_16, (u64(29 - x) & 62) | 1))
        return u64(
            rotl64(loc_16, 63)
            ^ rotr64(loc_16, u64((u64(rotr64(499867118132017422, x | 1) - x) & x) - x) | 1)
            ^ loc_16
        )
    elif idx == 3:
        loc_12 = SEEDS[3]
        loc_16 = x & 62
        loc_17 = loc_16 | 1
        loc_18 = u64(
            u64(
                rotl64(loc_12, rotr64(rotl64(-3680473152504818101, loc_17), loc_17) | 1)
                + rotl64((u64(2924367758 - x) & x) ^ MASK64, 49)
            )
            ^ rotl64(shr64(x | 323389404160168651, loc_17), loc_17)
        )
        loc_19 = shr64(4824063971456177356, loc_16)
        loc_18 = u64(
            shr64(loc_18, shr64(shl64(loc_19 & 1792, 40) | shl64(loc_19 & 12582912, 24), 45) | 1)
            ^ loc_18
        )
        loc_18 = u64(
            rotl64(loc_18, shr64(x + 565, 5) | 1)
            ^ rotr64(loc_18, shr64(shl64(-7575533352951092208, loc_16), 56) | 1)
            ^ loc_18
        )
        loc_18 = u64(shl64(loc_18, (x & 46) | 17) ^ loc_18)
        loc_18 = u64(shl64(loc_18, (u64((shl64(-5156880989505199132, loc_16) ^ MASK64) * x) & 62) | 1) + loc_18)
        return u64(loc_18 - shl64(loc_18, (shl64(u64(shr64(5172634985249747992, loc_16) - x), loc_17) & 62) | 1))
    elif idx == 4:
        loc_5 = bswap64(SEEDS[4])
        reg_0 = u64(rotl64(loc_5, u64(x * 55) | 1) ^ u64(-4619238845427684646))
        loc_4 = u64(u64(x + u64(-4616715144965187269)) ^ u64(-8569173798327520083))
        loc_4 = u64(
            reg_0
            + (
                (shr64(loc_4, 8) & 3741319168)
                | (
                    (shl64(loc_4, 56) | shl64(loc_4 & 65280, 40))
                    | (shl64(loc_4 & 16711680, 24) | shl64(loc_4 & 4278190080, 8))
                )
            )
            + 1047094
        )
        return u64(shl64(loc_4, 39) ^ loc_4)
    elif idx == 5:
        loc_13 = SEEDS[5]
        loc_17 = u64(loc_13 + (x ^ 36051668767407190))
        loc_18 = x & 62
        loc_16 = loc_18 | 1
        loc_17 = u64(
            u64(loc_17 - (rotl64(rotr64(-7384894205260299553, loc_16), loc_16) | u64(-2299178146027875472)))
            + shl64(loc_17, ((((x & 8) * x) + 26) & 58) | 1)
        )
        return u64(
            loc_17
            ^ shl64(loc_17, (u64(shl64(i64_ashr(-4331792876883399301, loc_18), loc_16) + x) & 62) | 1)
            ^ 5185608289172264064
        )
    elif idx in (6, 7):
        seed_val = u64(SEEDS[idx] * (-511))
        loc_16 = x & 62
        loc_17 = loc_16 | 1
        loc_17 = u64(
            seed_val
            + (rotr64(shr64(x | u64(-5056680446052056208), loc_17), loc_17) & u64(-7361207612496853418))
        )
        loc_17 = u64(
            rotr64(loc_17, (loc_16 & (x + 40)) ^ 13)
            ^ rotl64(loc_17, u64(((x + 22) ^ 30) - x) | 1)
            ^ loc_17
        )
        return u64(
            u64(
                u64(u64(u64(-6610288770926234540) - x) * 3123491549520060319)
                + (loc_17 ^ MASK64)
                + shl64(u64(loc_17 + 1), ((shr64(2315141858787142786, loc_16) | x) & 62) | 1)
            )
            * 8796093022209
        )
    raise ValueError(idx)


def verify_flag(candidate: str) -> bool:
    """獨立驗證 32 位元組旗標是否滿足全部 8 組 64-bit 檢查。"""
    raw = candidate.encode("ascii")
    if len(raw) != 32:
        return False
    for idx in range(8):
        x = struct.unpack_from("<I", raw, idx * 4)[0]
        if eval_chunk_concrete(idx, x) != TARGETS[idx]:
            return False
    return True


# ---------------------------------------------------------------------------
# z3 64-bit BitVec 符號求解
# ---------------------------------------------------------------------------
def c64(v: int):
    return z3.BitVecVal(v & MASK64, 64)


def z_shl(x, n):
    return x << (n & 63)


def z_lshr(x, n):
    return z3.LShR(x, n & 63)


def z_ashr(x, n):
    return x >> (n & 63)


def z_rotl(x, n):
    s = n & 63
    return (x << s) | z3.LShR(x, (64 - s) & 63)


def z_rotr(x, n):
    s = n & 63
    return z3.LShR(x, s) | (x << ((64 - s) & 63))


def z_bswap64(x):
    return (
        ((x << 56) | ((x & 0xFF00) << 40))
        | (((x & 0xFF0000) << 24) | ((x & 0xFF000000) << 8))
        | ((z3.LShR(x, 8) & 0xFF000000) | (z3.LShR(x, 24) & 0xFF0000))
        | ((z3.LShR(x, 40) & 0xFF00) | z3.LShR(x, 56))
    )


def eval_chunk_z3(idx: int, x):
    """建構第 idx 個區塊對應的 z3 64-bit BitVec 表達式。"""
    if idx == 0:
        loc_8 = c64(SEEDS[0])
        loc_9 = c64(rotl64(SEEDS[0], 39) ^ SEEDS[0])
        loc_16 = x & 62
        loc_17 = loc_16 | 1
        loc_18 = (z_rotl(loc_8, (z_shl(c64(-2841402449925361436), loc_16) & 36) + 49) ^ loc_9) + (
            (z_rotr(z_lshr(c64(4759118972362874166), loc_16), loc_17) - x) ^ c64(-3306012594466711124)
        )
        loc_17 = z_rotl(
            z_shl(loc_18, (((z_lshr(c64(4356822460271002287), loc_16) & x) + 28) & 62) | 1) + loc_18,
            (z_rotl(c64(-3599654368322586570), loc_17) & 14) | 1,
        )
        loc_17 = z_shl(loc_17, (((z_lshr(x * c64(742925643253982954), 56) + x) * 47) & 62) | 1) ^ loc_17
        return z_rotr(loc_17, (z_shl(c64(-4774275202249070850), loc_16) * x) | 1) ^ z_rotl(loc_17, c64(57)) ^ loc_17
    elif idx == 1:
        loc_10 = c64(SEEDS[1])
        loc_18 = loc_10 * ((x * c64(180512385711709)) | c64(7380094324862376181))
        loc_16 = x & 62
        loc_17 = loc_16 | 1
        loc_18 = z_lshr(loc_18, (z_rotr((z_lshr(c64(1383475029465073410), loc_16) & x) - x, loc_17) & 62) | 1) ^ loc_18
        loc_4 = (
            z_rotl(loc_18, z_lshr(x * c64(-8341237817759413455) + c64(5858299301512691920), loc_17) | 1)
            ^ z_rotl(loc_18, z_lshr(z_shl(c64(1003390) - x, loc_17), c64(15)) | 1)
            ^ loc_18
        )
        return z_bswap64(loc_4) + ((z_shl(c64(-6512376135701343602), loc_16) + c64(9021780107656055508)) & c64(4886913136624203210))
    elif idx == 2:
        loc_11 = c64(SEEDS[2])
        loc_16 = x & 62
        loc_17 = (
            z_rotr(loc_11, ((x * 52) ^ x) | 1) ^ z_rotr(loc_11, z_shl(c64(1150443877981745306), loc_16) ^ 11) ^ loc_11
        ) * (((z_shl(c64(-1314727533138742334), loc_16) + x) ^ c64(-1)) | 1)
        loc_17 = (
            z_rotl(loc_17, z_lshr(((x & 81990) * 48316) + 15360, c64(11)) | 1)
            ^ z_rotl(loc_17, c64(53))
            ^ loc_17
        )
        loc_16 = (
            z_rotl(loc_17, z_lshr(z_shl(z_lshr(c64(6474080420971629382), loc_16), c64(11)) + c64(1321443404618737664), c64(56)) | 1)
            ^ z_rotl(loc_17, (c64(0) - (x & 14)) | 27)
            ^ loc_17
        )
        loc_16 = loc_16 - z_shl(loc_16, ((c64(29) - x) & 62) | 1)
        return z_rotl(loc_16, c64(63)) ^ z_rotr(loc_16, (((z_rotr(c64(499867118132017422), x | 1) - x) & x) - x) | 1) ^ loc_16
    elif idx == 3:
        loc_12 = c64(SEEDS[3])
        loc_16 = x & 62
        loc_17 = loc_16 | 1
        loc_18 = (
            z_rotl(loc_12, z_rotr(z_rotl(c64(-3680473152504818101), loc_17), loc_17) | 1)
            + z_rotl((((c64(2924367758) - x) & x) ^ c64(-1)), c64(49))
        ) ^ z_rotl(z_lshr(x | c64(323389404160168651), loc_17), loc_17)
        loc_19 = z_lshr(c64(4824063971456177356), loc_16)
        loc_18 = z_lshr(loc_18, z_lshr(z_shl(loc_19 & 1792, c64(40)) | z_shl(loc_19 & 12582912, c64(24)), c64(45)) | 1) ^ loc_18
        loc_18 = (
            z_rotl(loc_18, z_lshr(x + 565, c64(5)) | 1)
            ^ z_rotr(loc_18, z_lshr(z_shl(c64(-7575533352951092208), loc_16), c64(56)) | 1)
            ^ loc_18
        )
        loc_18 = z_shl(loc_18, (x & 46) | 17) ^ loc_18
        loc_18 = z_shl(loc_18, (((z_shl(c64(-5156880989505199132), loc_16) ^ c64(-1)) * x) & 62) | 1) + loc_18
        return loc_18 - z_shl(loc_18, (z_shl(z_lshr(c64(5172634985249747992), loc_16) - x, loc_17) & 62) | 1)
    elif idx == 4:
        loc_5 = c64(bswap64(SEEDS[4]))
        reg_0 = z_rotl(loc_5, (x * 55) | 1) ^ c64(-4619238845427684646)
        loc_4 = (x + c64(-4616715144965187269)) ^ c64(-8569173798327520083)
        loc_4 = (
            reg_0
            + (
                (z_lshr(loc_4, c64(8)) & 3741319168)
                | (
                    (z_shl(loc_4, c64(56)) | z_shl(loc_4 & 65280, c64(40)))
                    | (z_shl(loc_4 & 16711680, c64(24)) | z_shl(loc_4 & 4278190080, c64(8)))
                )
            )
            + 1047094
        )
        return z_shl(loc_4, c64(39)) ^ loc_4
    elif idx == 5:
        loc_13 = c64(SEEDS[5])
        loc_17 = loc_13 + (x ^ c64(36051668767407190))
        loc_18 = x & 62
        loc_16 = loc_18 | 1
        loc_17 = (
            loc_17 - (z_rotl(z_rotr(c64(-7384894205260299553), loc_16), loc_16) | c64(-2299178146027875472))
        ) + z_shl(loc_17, ((((x & 8) * x) + 26) & 58) | 1)
        return loc_17 ^ z_shl(loc_17, ((z_shl(z_ashr(c64(-4331792876883399301), loc_18), loc_16) + x) & 62) | 1) ^ c64(5185608289172264064)
    elif idx in (6, 7):
        seed_val = c64(SEEDS[idx] * (-511))
        loc_16 = x & 62
        loc_17 = loc_16 | 1
        loc_17 = seed_val + (z_rotr(z_lshr(x | c64(-5056680446052056208), loc_17), loc_17) & c64(-7361207612496853418))
        loc_17 = (
            z_rotr(loc_17, (loc_16 & (x + 40)) ^ 13)
            ^ z_rotl(loc_17, (((x + 22) ^ 30) - x) | 1)
            ^ loc_17
        )
        return (
            (((c64(-6610288770926234540) - x) * c64(3123491549520060319)) + (loc_17 ^ c64(-1)))
            + z_shl(loc_17 + 1, ((z_lshr(c64(2315141858787142786), loc_16) | x) & 62) | 1)
        ) * c64(8796093022209)
    raise ValueError(idx)


def solve_chunk(idx: int, enumerate_all: bool = False) -> list[str]:
    """使用 z3 求解第 idx 個 4-byte 區塊（可印 ASCII 0x20..0x7E）。"""
    s = z3.Solver()
    b = [z3.BitVec(f"b{idx}_{j}", 8) for j in range(4)]
    for bj in b:
        s.add(z3.UGE(bj, 0x20), z3.ULE(bj, 0x7E))
    x = z3.ZeroExt(32, z3.Concat(b[3], b[2], b[1], b[0]))
    s.add(eval_chunk_z3(idx, x) == c64(TARGETS[idx]))

    sols = []
    while s.check() == z3.sat:
        m = s.model()
        sols.append(bytes(m.evaluate(bj).as_long() for bj in b).decode("ascii"))
        if not enumerate_all:
            break
        s.add(z3.Or(*[bj != m.evaluate(bj) for bj in b]))
    return sols


def main():
    t_total = time.perf_counter()
    chunks = []
    chunk3_collisions = []

    for idx in range(8):
        t0 = time.perf_counter()
        if idx == 3:
            # chunk[3] 因右移 51 位元與位元遮罩存在 224 組可印 ASCII 碰撞，完整枚舉並選出語意解
            sols = solve_chunk(idx, enumerate_all=True)
            chunk3_collisions = sols
            assert "sm_1" in sols, "預期語意解 sm_1 不在 chunk[3] 碰撞集合中！"
            chosen = "sm_1"
            print(f"[*] chunk[{idx}] = {chosen!r}（共 {len(sols)} 組數學碰撞解，耗時 {time.perf_counter() - t0:.2f}s）")
        else:
            sols = solve_chunk(idx, enumerate_all=False)
            assert len(sols) == 1, f"chunk[{idx}] 求解失敗！"
            chosen = sols[0]
            print(f"[*] chunk[{idx}] = {chosen!r}（唯一解，耗時 {time.perf_counter() - t0:.2f}s）")
        chunks.append(chosen)

    flag = "".join(chunks)
    print(f"[+] Flag：{flag}（總耗時 {time.perf_counter() - t_total:.2f}s）")

    # 正向與反例獨立驗證
    assert verify_flag(flag), "正確旗標正向驗證失敗！"
    alt_collision_flag = "".join(chunks[:3] + [chunk3_collisions[0]] + chunks[4:])
    assert verify_flag(alt_collision_flag), "chunk[3] 碰撞旗標驗證失敗！"
    bad_flag = flag[:-2] + "X}"
    assert not verify_flag(bad_flag), "竄改旗標應回傳 False！"

    print(f"[*] 純 Python 64-bit 正向驗證（語意旗標）：verify_flag({flag!r}) = True")
    print(f"[*] 純 Python 64-bit 正向驗證（碰撞範例）：verify_flag({alt_collision_flag!r}) = True")
    print(f"[*] 純 Python 64-bit 正向驗證（竄改反例）：verify_flag({bad_flag!r}) = False")
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
