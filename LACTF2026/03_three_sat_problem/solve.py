#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Symbolic Lifter, Z3 Solver & Unicorn Verifier for: [LA CTF 2026] the-three-sat-problem
Target Binary SHA-256: 8617b16a760e73b48061b5868b7a8852c3b60dbfa0771bb58d9b2f60e3f92e5a

演算法鏈（逆向自 stripped ELF main @ 0x1090 & sub_1289 @ 0x1289）：
1. 讀取 1,279 個字元至 .bss @ 0x15060，檢查每個字元均屬於 {'0', '1'} (0x30, 0x31)。
2. 呼叫長達 71,417 bytes（13,801 條無分支位元指令）的布林電路函式 sub_1289()，
   要求回傳值 al != 0 且額外滿足 (buf[754] & 1) == 1 (.bss @ 0x15352)。
3. 從 .rodata @ 0x13080 讀取 320 個索引，依序抽取 buf[idx] 最低位元組裝為 40-byte Flag。
"""

import base64
import os
import struct
import zlib
import z3

from cnf_data import CNF_ZLIB_B85, EXTRA_TRUE_VAR, INDICES_ZLIB_B85, NUM_VARS


def load_embedded_problem() -> tuple[list[tuple[int, ...]], tuple[int, ...]]:
    """解壓縮提取自 sub_1289 的 2,877 條正規化 CNF 子句與 320 個 Flag 位元索引。"""
    raw_idx = zlib.decompress(base64.b85decode(INDICES_ZLIB_B85))
    indices = struct.unpack("<320H", raw_idx)

    raw_cnf = zlib.decompress(base64.b85decode(CNF_ZLIB_B85))
    clauses: list[tuple[int, ...]] = []
    pos = 0
    while pos < len(raw_cnf):
        k = raw_cnf[pos]
        pos += 1
        lits = struct.unpack_from(f"<{k}h", raw_cnf, pos)
        pos += 2 * k
        clauses.append(lits)
    return clauses, indices


def lift_cnf_from_elf(elf_path: str) -> tuple[list[tuple[int, ...]], tuple[int, ...]]:
    """
    直接以 LIEF + Capstone 對 sub_1289 (0x1289..0x12982) 的 13,801 條 x86-64 指令執行
    位元級符號模擬，結合 De Morgan 定律與 XOR 展開，還原純 CNF 子句集。
    """
    import capstone
    import lief
    from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG

    elf = lief.parse(elf_path)
    code = bytes(elf.get_content_from_virtual_address(0x1289, 0x116F9))
    indices = struct.unpack("<320I", bytes(elf.get_content_from_virtual_address(0x13080, 320 * 4)))

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    md.detail = True

    reg_groups = [
        ("rax", ["rax", "eax", "ax", "al"]),
        ("rbx", ["rbx", "ebx", "bx", "bl"]),
        ("rcx", ["rcx", "ecx", "cx", "cl"]),
        ("rdx", ["rdx", "edx", "dx", "dl"]),
        ("rsi", ["rsi", "esi", "si", "sil"]),
        ("rdi", ["rdi", "edi", "di", "dil"]),
        ("rbp", ["rbp", "ebp", "bp", "bpl"]),
        ("rsp", ["rsp", "esp", "sp", "spl"]),
        *[
            (f"r{n}", [f"r{n}", f"r{n}d", f"r{n}w", f"r{n}b"])
            for n in range(8, 16)
        ],
    ]
    reg_map = {alias: canon for canon, aliases in reg_groups for alias in aliases}
    regs = {canon: False for canon, _ in reg_groups}
    stk: dict[int, object] = {}
    rsp = 0

    def neg(expr):
        if isinstance(expr, bool):
            return not expr
        if isinstance(expr, int):
            return -expr
        op, a, b = expr
        if op == "and":
            return ("or", neg(a), neg(b))
        if op == "or":
            return ("and", neg(a), neg(b))
        raise ValueError(f"Unexpected AST op: {op}")

    def mk_and(a, b):
        if a is False or b is False:
            return False
        if a is True:
            return b
        if b is True:
            return a
        return ("and", a, b)

    def mk_or(a, b):
        if a is True or b is True:
            return True
        if a is False:
            return b
        if b is False:
            return a
        return ("or", a, b)

    def read_op(insn, op):
        if op.type == X86_OP_REG:
            return regs[reg_map[insn.reg_name(op.reg)]]
        if op.type == X86_OP_IMM:
            return bool(op.imm & 1)
        if op.type == X86_OP_MEM:
            if op.mem.base == capstone.x86.X86_REG_RIP:
                va = insn.address + insn.size + op.mem.disp
                return (va - 0x15060) + 1  # 1-based literal index
            return stk.get(rsp + op.mem.disp, False)
        raise ValueError(insn)

    def write_op(insn, op, val):
        if op.type == X86_OP_REG:
            regs[reg_map[insn.reg_name(op.reg)]] = val
        else:
            stk[rsp + op.mem.disp] = val

    for insn in md.disasm(code, 0x1289):
        mn = insn.mnemonic
        if mn == "push":
            rsp -= 8
        elif mn == "pop":
            rsp += 8
        elif mn == "sub":
            rsp -= insn.operands[1].imm
        elif mn == "add":
            rsp += insn.operands[1].imm
        elif mn == "ret":
            break
        elif mn == "mov":
            write_op(insn, insn.operands[0], read_op(insn, insn.operands[1]))
        elif mn == "not":
            write_op(insn, insn.operands[0], neg(read_op(insn, insn.operands[0])))
        elif mn == "and":
            write_op(insn, insn.operands[0], mk_and(read_op(insn, insn.operands[0]), read_op(insn, insn.operands[1])))
        elif mn == "or":
            write_op(insn, insn.operands[0], mk_or(read_op(insn, insn.operands[0]), read_op(insn, insn.operands[1])))
        elif mn == "xor":
            op0, op1 = insn.operands[0], insn.operands[1]
            if op0.type == X86_OP_REG and op1.type == X86_OP_REG and op0.reg == op1.reg:
                write_op(insn, op0, False)
            else:
                # 全部 97 條 xor 皆為 xor reg, 1（GCC 對布林取反的最佳化）
                lhs, rhs = read_op(insn, op0), read_op(insn, op1)
                assert isinstance(rhs, bool)
                write_op(insn, op0, neg(lhs) if rhs else lhs)

    # 迭代展開頂層合取式與分配律，轉為標準 2-SAT / 3-SAT CNF
    clauses: list[tuple[int, ...]] = []
    todo = [regs["rax"]]
    while todo:
        cur = todo.pop()
        if isinstance(cur, tuple) and cur[0] == "and":
            todo.extend((cur[2], cur[1]))
        else:
            disj, lits, split = [cur], [], False
            while disj:
                d = disj.pop()
                if isinstance(d, int) and not isinstance(d, bool):
                    lits.append(d)
                elif isinstance(d, tuple) and d[0] == "or":
                    disj.extend((d[2], d[1]))
                elif isinstance(d, tuple) and d[0] == "and":
                    rest = False
                    for x in lits + disj:
                        rest = mk_or(rest, x)
                    todo.append(mk_or(d[2], rest))
                    todo.append(mk_or(d[1], rest))
                    split = True
                    break
            if not split:
                s_lits = set(lits)
                if not any(-x in s_lits for x in s_lits):
                    clauses.append(tuple(sorted(s_lits)))

    return sorted(set(clauses)), indices


def solve_sat(clauses: list[tuple[int, ...]], indices: tuple[int, ...]) -> tuple[bytes, bytes]:
    """使用 z3 求解 1,279 變數布林可滿足性問題，並驗證 320-bit Flag 解的唯一性。"""
    v = [z3.Bool(f"v_{i}") for i in range(NUM_VARS)]
    solver = z3.Solver()

    for clause in clauses:
        solver.add(z3.Or([v[lit - 1] if lit > 0 else z3.Not(v[-lit - 1]) for lit in clause]))
    solver.add(v[EXTRA_TRUE_VAR])

    assert solver.check() == z3.sat, "CNF formula is UNSAT!"
    model = solver.model()

    bits = [1 if z3.is_true(model.evaluate(v[i], model_completion=True)) else 0 for i in range(NUM_VARS)]
    input_ascii = bytes(0x30 | b for b in bits)

    flag = bytearray(40)
    for bit_pos, var_idx in enumerate(indices):
        flag[bit_pos >> 3] |= bits[var_idx] << (bit_pos & 7)

    # 證明 320 個 Flag 位元組合具有唯一解
    solver.add(z3.Or([v[idx] != bool(bits[idx]) for idx in indices]))
    assert solver.check() == z3.unsat, "Flag bits are not uniquely determined!"

    return input_ascii, bytes(flag)


def verify_with_unicorn(elf_path: str, input_ascii: bytes) -> bool:
    """在 Unicorn 中映射原始 ELF 並真實執行 13,801 條 x86-64 指令驗證 sub_1289() == 1。"""
    import lief
    from unicorn import Uc, UC_ARCH_X86, UC_MODE_64
    from unicorn.x86_const import UC_X86_REG_RAX, UC_X86_REG_RSP

    elf = lief.parse(elf_path)
    mu = Uc(UC_ARCH_X86, UC_MODE_64)

    base = 0x400000
    mu.mem_map(base, 0x20000)
    for seg in elf.segments:
        if seg.type == lief.ELF.Segment.TYPE.LOAD:
            mu.mem_write(base + seg.virtual_address, bytes(seg.content))

    stack_base, stack_size = 0x7F0000, 0x20000
    mu.mem_map(stack_base, stack_size)

    # 寫入 1,279 字元解答至 .bss @ 0x15060
    mu.mem_write(base + 0x15060, input_ascii + b"\x00")

    ret_sentinel = base + 0x1000
    rsp = stack_base + stack_size - 0x100
    mu.mem_write(rsp, struct.pack("<Q", ret_sentinel))
    mu.reg_write(UC_X86_REG_RSP, rsp)

    mu.emu_start(base + 0x1289, ret_sentinel)
    al = mu.reg_read(UC_X86_REG_RAX) & 0xFF
    extra_bit = mu.mem_read(base + 0x15352, 1)[0] & 1
    return al == 1 and extra_bit == 1


if __name__ == "__main__":
    clauses, indices = load_embedded_problem()
    witness, flag = solve_sat(clauses, indices)

    print(f"[+] Variables / Clauses : {NUM_VARS} vars, {len(clauses)} CNF clauses + 1 unit constraint")
    print(f"[+] Witness Sample      : {witness[:48].decode()}... (len={len(witness)})")
    print(f"[+] Unique Flag         : {flag.decode()}")

    default_elf = os.path.join(
        os.path.dirname(__file__), "..", "..", "binaries", "03_lactf26_three_sat", "three_sat_problem"
    )
    if os.path.exists(default_elf):
        lifted_clauses, lifted_indices = lift_cnf_from_elf(default_elf)
        assert lifted_clauses == clauses and lifted_indices == indices
        print("[+] LIEF + Capstone symbolic CNF lifting verified (2,877 clauses exact match)!")
        assert verify_with_unicorn(default_elf, witness)
        print("[+] Unicorn x86-64 native execution of sub_1289 (13,801 insns -> AL=1) passed!")
