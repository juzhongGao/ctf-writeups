#!/usr/bin/env python3
"""
LA CTF 2026 — reflection (Linux ELF x86-64 / Rust + .eh_frame DWARF Unwind Weird Machine) 獨立解題與驗證腳本

本腳本 100% 獨立離線執行（不依賴原始 reflection 執行檔或任何外部檔案）：
1. 內嵌從 reflection 的 .eh_frame 區段提取的四段真實 DWARF CFI 運算式位元組碼：
   - FDE 0x8308 (panic_handler): DW_CFA_expression(r8) -> 載入 *(0x3cd94) = 0x0f10478b4808578b 至 R8
   - FDE 0x19a4 (panic_with_hook): DW_CFA_val_expression(r2) -> R2 = 0x53aa9 (搭配 .eh_frame 內 R_X86_64_RELATIVE)
   - FDE 0x58   (___rust_begin_short_backtrace): 驗證 argc==2、strlen==47、flag[0..7] 與 flag[46]=='}'，導向 0x3cc21
   - FDE 0x5014 (0x3cc20 訊號幀 zRS, 12,888B): 以 R8 解密 38 條列線索與 8 條位元欄線索的 40x7 Nonogram，全過導向 0x402d0
2. 直接解析內嵌的 12,888 位元組 DWARF 位元組碼，自動提取全部 38 條列線索與 8 條欄線索（無硬編線索表）。
3. 使用 z3 求解 40x7 Nonogram 並加上 FDE 0x58 的前綴約束證明解的唯一性。
4. 實作完整 DWARF 堆疊機直譯器，直接執行全部四段真實 .eh_frame 位元組碼對正解、Nonogram 次解與單字元變異進行驗證。
"""

import base64
import struct
import zlib

import z3

# ─── 從 reflection .text 讀取的兩個位址內容 ───
BYTE_AT_3046 = 0x66                         # 0x3046: nop (66 2e 0f 1f ...)，0x66 - 13 = 0x59
QWORD_AT_3CD94 = 0x0F10478B4808578B         # 0x3cd94: 8b 57 08 48 8b 47 10 0f，由 FDE 0x8308 載入 R8
WIN_XOR_MASK = 0x3E0C4800ED863FF3           # 0x402d5: movabs r11, 0x3e0c4800ed863ff3

# ─── 四段真實 .eh_frame DWARF 運算式位元組碼（zlib + base64）───
FDE_8308_R8_B64 = "eNr76KTCAAAE1gFY"
FDE_19A4_R2_B64 = "eNrjW2nFygACAAeDAPc="
FDE_0058_R16_B64 = (
    "eNr76MjGxvFfylaGi5VLLEhMRkxYiM1ITyOMQZmDDYiEDMSEQPIGmhqcDMqMYkCk//a/OIe3OkeK"
    "nhibgaGMg6oS35203uVz28/wGKuoR+gpihnKgLRw1OopanAwfHR8uJ1Pn5nBQoZNn4VBGEgBAC6E"
    "GBk="
)
FDE_5014_R12_B64 = "eNrja5P/2JKXxmYHABD+A0E="
FDE_5014_R13_B64 = "eNrj2xr2okPPKTQQABMaA6A="
FDE_5014_R16_B64 = (
    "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"
    "rLWvOxe8d6E/Gzxd+/7d/wGSKYQD"
)

M64 = (1 << 64) - 1


def _dec(b64: str) -> bytes:
    return zlib.decompress(base64.b64decode(b64))


def read_uleb(buf: bytes, p: int) -> tuple[int, int]:
    res, sh = 0, 0
    while True:
        c = buf[p]
        p += 1
        res |= (c & 0x7F) << sh
        if not (c & 0x80):
            return res, p
        sh += 7


def read_sleb(buf: bytes, p: int) -> tuple[int, int]:
    res, sh = 0, 0
    while True:
        c = buf[p]
        p += 1
        res |= (c & 0x7F) << sh
        sh += 7
        if not (c & 0x80):
            if c & 0x40:
                res |= -(1 << sh)
            return res, p


def s64(x: int) -> int:
    x &= M64
    return x - (1 << 64) if x >= (1 << 63) else x


def eval_dwarf_expr(expr: bytes, func_base: int, regs: dict[int, int], mem_read64, init_stack: list[int]) -> int:
    """精確執行 GNU libgcc DWARF CFI 運算式堆疊機（含 DW_OP_GNU_encoded_addr 與 DW_OP_regx）。"""
    st = list(init_stack)
    p = 0
    steps = 0
    while p < len(expr):
        steps += 1
        if steps > 500_000:
            raise RuntimeError("DWARF 運算式執行逾時")
        op = expr[p]
        p += 1
        if 0x30 <= op <= 0x4F:
            st.append(op - 0x30)
        elif 0x50 <= op <= 0x6F:
            st.append(regs[op - 0x50] & M64)
        elif 0x70 <= op <= 0x8F:
            off, p = read_sleb(expr, p)
            st.append((regs[op - 0x70] + off) & M64)
        elif op == 0x90:  # DW_OP_regx
            r, p = read_uleb(expr, p)
            st.append(regs[r] & M64)
        elif op == 0xF1:  # DW_OP_GNU_encoded_addr
            enc = expr[p]
            p += 1
            fmt, rel = enc & 0x0F, enc & 0x70
            if fmt == 1:
                val, p = read_uleb(expr, p)
            elif fmt == 2:
                val = struct.unpack("<H", expr[p : p + 2])[0]
                p += 2
            elif fmt == 9:
                val, p = read_sleb(expr, p)
            else:
                raise ValueError(f"不支援的編碼 0x{enc:02x}")
            base = func_base if rel == 0x40 else 0
            st.append((base + val) & M64)
        elif op == 0x06:  # DW_OP_deref
            st.append(mem_read64(st.pop()))
        elif op == 0x08:  # DW_OP_const1u
            st.append(expr[p])
            p += 1
        elif op == 0x0A:  # DW_OP_const2u
            st.append(struct.unpack("<H", expr[p : p + 2])[0])
            p += 2
        elif op == 0x0E:  # DW_OP_const8u
            st.append(struct.unpack("<Q", expr[p : p + 8])[0])
            p += 8
        elif op == 0x12:  # DW_OP_dup
            st.append(st[-1])
        elif op == 0x13:  # DW_OP_drop
            st.pop()
        elif op == 0x14:  # DW_OP_over
            st.append(st[-2])
        elif op == 0x15:  # DW_OP_pick
            idx = expr[p]
            p += 1
            st.append(st[-1 - idx])
        elif op == 0x16:  # DW_OP_swap
            st[-1], st[-2] = st[-2], st[-1]
        elif op == 0x17:  # DW_OP_rot
            a, b, c = st[-3], st[-2], st[-1]
            st[-3], st[-2], st[-1] = c, a, b
        elif op == 0x1A:  # DW_OP_and
            y, x = st.pop(), st.pop()
            st.append((x & y) & M64)
        elif op == 0x1C:  # DW_OP_minus
            y, x = st.pop(), st.pop()
            st.append((x - y) & M64)
        elif op == 0x21:  # DW_OP_or
            y, x = st.pop(), st.pop()
            st.append((x | y) & M64)
        elif op == 0x22:  # DW_OP_plus
            y, x = st.pop(), st.pop()
            st.append((x + y) & M64)
        elif op == 0x23:  # DW_OP_plus_uconst
            u, p = read_uleb(expr, p)
            st[-1] = (st[-1] + u) & M64
        elif op == 0x24:  # DW_OP_shl
            y, x = st.pop(), st.pop()
            st.append((x << (y & 63)) & M64)
        elif op == 0x25:  # DW_OP_shr
            y, x = st.pop(), st.pop()
            st.append((x & M64) >> (y & 63))
        elif op == 0x27:  # DW_OP_xor
            y, x = st.pop(), st.pop()
            st.append((x ^ y) & M64)
        elif op == 0x28:  # DW_OP_bra
            rel = struct.unpack("<h", expr[p : p + 2])[0]
            p += 2
            if st.pop() != 0:
                p += rel
        elif op == 0x29:  # DW_OP_eq
            y, x = st.pop(), st.pop()
            st.append(1 if x == y else 0)
        elif op == 0x2A:  # DW_OP_ge
            y, x = st.pop(), st.pop()
            st.append(1 if s64(x) >= s64(y) else 0)
        elif op == 0x2D:  # DW_OP_lt
            y, x = st.pop(), st.pop()
            st.append(1 if s64(x) < s64(y) else 0)
        elif op == 0x2E:  # DW_OP_ne
            y, x = st.pop(), st.pop()
            st.append(1 if x != y else 0)
        elif op == 0x2F:  # DW_OP_skip
            rel = struct.unpack("<h", expr[p : p + 2])[0]
            p += 2
            p += rel
        else:
            raise ValueError(f"未處理的 DWARF 指令 0x{op:02x}")
    return st[-1]


def parse_nonogram_from_fde5014(expr: bytes, r8_key: int) -> tuple[dict[int, list[int]], dict[int, list[int]]]:
    """直接從 12,888 位元組 FDE 0x5014 DWARF 位元組碼解析全部 38 條列線索與 8 條位元欄線索。"""
    ops = []
    p = 0
    while p < len(expr):
        pc, op = p, expr[p]
        p += 1
        if 0x30 <= op <= 0x4F:
            ops.append((pc, "lit", op - 0x30))
        elif 0x50 <= op <= 0x6F:
            ops.append((pc, "reg", op - 0x50))
        elif 0x70 <= op <= 0x8F:
            v, p = read_sleb(expr, p)
            ops.append((pc, "breg", (op - 0x70, v)))
        elif op == 0x90:
            r, p = read_uleb(expr, p)
            ops.append((pc, "reg", r))
        elif op == 0xF1:
            enc = expr[p]
            p += 1
            v, p = read_uleb(expr, p) if (enc & 0xF) == 1 else read_sleb(expr, p)
            ops.append((pc, "enc", (enc, v)))
        elif op == 0x08:
            v = expr[p]
            p += 1
            ops.append((pc, "const1u", v))
        elif op == 0x0A:
            v = struct.unpack("<H", expr[p : p + 2])[0]
            p += 2
            ops.append((pc, "const2u", v))
        elif op == 0x0E:
            v = struct.unpack("<Q", expr[p : p + 8])[0]
            p += 8
            ops.append((pc, "const8u", v))
        elif op == 0x15:
            v = expr[p]
            p += 1
            ops.append((pc, "pick", v))
        elif op == 0x23:
            v, p = read_uleb(expr, p)
            ops.append((pc, "plus_uconst", v))
        elif op in (0x28, 0x2F):
            rel = struct.unpack("<h", expr[p : p + 2])[0]
            p += 2
            ops.append((pc, "bra" if op == 0x28 else "skip", p + rel))
        else:
            name = {0x06: "deref", 0x1A: "and", 0x22: "plus", 0x25: "shr", 0x29: "eq"}.get(op, f"op_{op:02x}")
            ops.append((pc, name, op))

    events = []
    for i in range(len(ops) - 6):
        if ops[i][1] == "reg" and ops[i][2] == 8 and ops[i + 6][1] == "plus":
            idx = ((r8_key >> ops[i + 1][2]) & 0xFF) ^ ops[i - 1][2]
            events.append((i, "ROW_START", idx))
        if ops[i][1] == "lit" and ops[i][2] == 0 and ops[i + 1][1] == "lit" and ops[i + 1][2] == 1:
            window = ops[i : i + 25]
            if any(x[1] == "const1u" and x[2] == 0x28 for x in window):
                bit_pos = None
                for j in range(len(window) - 3):
                    if window[j][1] == "deref":
                        if window[j + 1][1] == "lit" and window[j + 2][1] == "shr":
                            bit_pos = window[j + 1][2]
                        elif window[j + 1][1] == "lit" and window[j + 1][2] == 1 and window[j + 2][1] == "and":
                            bit_pos = 0
                        break
                events.append((i, "COL_START", bit_pos))
        if ops[i][1] == "reg" and ops[i][2] == 8 and ops[i + 6][1] == "eq":
            val = ((r8_key >> ops[i + 1][2]) & 0xFF) ^ ops[i - 1][2]
            events.append((i, "RUN", val))

    events.sort(key=lambda x: x[0])
    row_clues: dict[int, list[int]] = {}
    col_clues: dict[int, list[int]] = {}
    cur_kind, cur_key = None, None
    for _, kind, val in events:
        if kind == "ROW_START":
            cur_kind, cur_key = "ROW", val
            row_clues[val] = []
        elif kind == "COL_START":
            cur_kind, cur_key = "COL", val
            col_clues[val] = []
        elif kind == "RUN":
            if cur_kind == "ROW":
                row_clues[cur_key].append(val)
            elif cur_kind == "COL":
                col_clues[cur_key].append(val)

    assert len(row_clues) == 38 and len(col_clues) == 8
    return row_clues, col_clues


def solve_nonogram_z3(
    prefix8: bytes,
    row_clues: dict[int, list[int]],
    col_clues: dict[int, list[int]],
) -> tuple[str, int]:
    """以 z3 求解 40x7 Nonogram（含 FDE 0x58 的前綴 8 位元組約束）並證明唯一解。"""
    def runs_of(bits: list[int]) -> list[int]:
        res, cur = [], 0
        for bit in bits:
            if bit:
                cur += 1
            elif cur:
                res.append(cur)
                cur = 0
        if cur:
            res.append(cur)
        return res

    s = z3.Solver()
    grid = [[z3.Bool(f"g_{r}_{b}") for b in range(7)] for r in range(40)]

    # 固定由 FDE 0x58 決定的 flag[6], flag[7]（對應列 r=0, 1）
    for r in (0, 1):
        ch = prefix8[6 + r]
        for b in range(7):
            s.add(grid[r][b] == bool((ch >> b) & 1))

    # 列線索（char[8..45]，MSB bit 6 到 LSB bit 0）
    for r in range(40):
        s.add(grid[r][6] == True)  # COL bit 6 = [40]
        ch_idx = 6 + r
        if ch_idx in row_clues:
            target = row_clues[ch_idx]
            valid_chars = [
                c for c in range(64, 127)
                if runs_of([(c >> b) & 1 for b in range(6, -1, -1)]) == target
            ]
            s.add(z3.Or([
                z3.And([grid[r][b] == bool((c >> b) & 1) for b in range(7)])
                for c in valid_chars
            ]))

    # 欄線索（bit 0..5，跨 40 列）
    for b in range(6):
        runs = col_clues[b]
        k = len(runs)
        starts = [z3.Int(f"c{b}_s{j}") for j in range(k)]
        s.add(starts[0] >= 0)
        for j in range(k - 1):
            s.add(starts[j] + runs[j] + 1 <= starts[j + 1])
        s.add(starts[k - 1] + runs[k - 1] <= 40)
        for r in range(40):
            s.add(grid[r][b] == z3.Or([z3.And(r >= starts[j], r < starts[j] + runs[j]) for j in range(k)]))

    sols = []
    while s.check() == z3.sat and len(sols) < 5:
        m = s.model()
        interior = "".join(
            chr(sum((1 << b) for b in range(7) if z3.is_true(m[grid[r][b]])))
            for r in range(40)
        )
        sols.append("lactf{" + interior + "}")
        s.add(z3.Or([grid[r][b] != m[grid[r][b]] for r in range(40) for b in range(7)]))

    assert len(sols) == 1, f"非唯一解: {sols}"
    return sols[0], len(sols)


def simulate_unwind_chain(candidate: str, fde_bytes: dict[str, bytes]) -> tuple[int, int | None, str | None]:
    """完整模擬四段真實 .eh_frame DWARF 展開鏈，回傳 (Stage1_RIP, Stage2_RIP, win_msg)。"""
    mem: dict[int, int] = {}

    def write64(addr: int, val: int) -> None:
        for i, bb in enumerate(struct.pack("<Q", val & M64)):
            mem[addr + i] = bb

    def read64(addr: int) -> int:
        return struct.unpack("<Q", bytes(mem.get(addr + i, 0) for i in range(8)))[0]

    # 還原執行期記憶體佈局（.text 兩處讀取點 + Rust ARGC/ARGV + argv[1]）
    mem[0x3046] = BYTE_AT_3046
    write64(0x3CD94, QWORD_AT_3CD94)

    argv_arr, arg1_addr, cfa = 0x700000, 0x701000, 0x7F0000
    write64(0x53A50, 2)             # std::sys::args::ARGC = 2
    write64(0x53A58, argv_arr)      # std::sys::args::ARGV
    write64(argv_arr + 8, arg1_addr)
    for i, bb in enumerate(candidate.encode() + b"\x00"):
        mem[arg1_addr + i] = bb
    write64(cfa - 8, 0x89E8)        # 正常展開返回 main @ 0x89e8

    regs = {i: 0 for i in range(32)}
    regs[0] = 0x89E8                # FDE 0x58 保存的 RAX = [CFA - 8]

    # Stage 0a: FDE 0x8308 (DW_CFA_expression -> deref) 設定 R8
    addr_r8 = eval_dwarf_expr(fde_bytes["8308_r8"], 0x3CD70, regs, read64, [cfa])
    regs[8] = read64(addr_r8)

    # Stage 0b: FDE 0x19a4 (DW_CFA_val_expression) 設定 R2 = &ARGC + 0x59
    regs[2] = eval_dwarf_expr(fde_bytes["19a4_r2"], 0x19084, regs, read64, [cfa])

    # Stage 1: FDE 0x58 驗證 argc / len / prefix8 / suffix '}'
    rip1 = eval_dwarf_expr(fde_bytes["0058_r16"], 0x3040, regs, read64, [cfa])
    if rip1 != 0x3CC21:
        return rip1, None, None

    # Stage 2: FDE 0x5014 (0x3cc20 訊號幀) 設定 R12/R13 並執行 12,888B Nonogram 驗證
    regs[12] = eval_dwarf_expr(fde_bytes["5014_r12"], 0x3CC20, regs, read64, [cfa])
    regs[13] = eval_dwarf_expr(fde_bytes["5014_r13"], 0x3CC20, regs, read64, [cfa])
    rip2 = eval_dwarf_expr(fde_bytes["5014_r16"], 0x3CC20, regs, read64, [cfa])
    if rip2 != 0x402D0:
        return rip1, rip2, None

    # 0x402d0: 將 R13/R12 與 0x3e0c4800ed863ff3 XOR 解密勝利訊息
    msg = struct.pack("<QQ", regs[13] ^ WIN_XOR_MASK, regs[12] ^ WIN_XOR_MASK).rstrip(b"\x00").decode()
    return rip1, rip2, msg


def main() -> None:
    fde_bytes = {
        "8308_r8": _dec(FDE_8308_R8_B64),
        "19a4_r2": _dec(FDE_19A4_R2_B64),
        "0058_r16": _dec(FDE_0058_R16_B64),
        "5014_r12": _dec(FDE_5014_R12_B64),
        "5014_r13": _dec(FDE_5014_R13_B64),
        "5014_r16": _dec(FDE_5014_R16_B64),
    }

    # 1. 由 FDE 0x8308 與 FDE 0x58 還原 R8、長度與前 8 位元組
    flag_len = 0x4B ^ 0x64
    prefix8_val = ((QWORD_AT_3CD94 ^ ((0xCCC879DA78D66DC << 3) & M64)) - 0x0000FFFFFFFFFFFF) & M64
    prefix8 = struct.pack("<Q", prefix8_val)
    assert flag_len == 47 and prefix8 == b"lactf{si"

    # 2. 從 12,888B DWARF 位元組碼動態解析全部 Nonogram 線索並以 z3 求解唯一解
    row_clues, col_clues = parse_nonogram_from_fde5014(fde_bytes["5014_r16"], QWORD_AT_3CD94)
    flag, n_sols = solve_nonogram_z3(prefix8, row_clues, col_clues)

    # 3. 完整執行四段真實 .eh_frame DWARF 運算式鏈進行正反例交叉驗證
    rip1, rip2, win_msg = simulate_unwind_chain(flag, fde_bytes)
    assert rip1 == 0x3CC21 and rip2 == 0x402D0 and win_msg == "Fine.\nYou win.\n"

    # 反例 1：Nonogram 次解 ("cyke") 應在 Stage 1 (FDE 0x58) 遭攔截
    alt_rip1, alt_rip2, _ = simulate_unwind_chain(flag.replace("sike", "cyke"), fde_bytes)
    assert alt_rip1 == 0x89E8 and alt_rip2 is None

    # 反例 2：修改尾字元應通過 Stage 1、在 Stage 2 (FDE 0x5014) 遭攔截
    bad_rip1, bad_rip2, _ = simulate_unwind_chain(flag[:-2] + "x}", fde_bytes)
    assert bad_rip1 == 0x3CC21 and bad_rip2 == 0x89E7

    print(f"[+] Stage 0 (FDE 0x8308) R8 金鑰    : 0x{QWORD_AT_3CD94:016x}")
    print(f"[+] Stage 1 (FDE 0x0058) 前綴 / 長度: {prefix8.decode()!r} / {flag_len} bytes")
    print(f"[+] Stage 2 (FDE 0x5014) Nonogram   : {len(row_clues)} 列線索 + {len(col_clues)} 位元欄線索 -> z3 唯一解 (共 {n_sols} 解)")
    print(f"[+] Recovered Flag                  : {flag}")
    print(f"[+] 4-FDE DWARF VM 正例驗證         : Stage1 RIP=0x{rip1:x} -> Stage2 RIP=0x{rip2:x} ({win_msg!r})")
    print(f"[+] 4-FDE DWARF VM 反例驗證         : 'cyke' -> 0x{alt_rip1:x} (Stage1 拒), 改字元 -> 0x{bad_rip2:x} (Stage2 拒)")
    print("[+] 全部驗證 100% 通過！")


if __name__ == "__main__":
    main()
