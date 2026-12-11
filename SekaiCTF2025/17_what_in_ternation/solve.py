#!/usr/bin/env python3
"""
SekaiCTF 2025 - what-in-ternation 獨立離線求解與正向驗證腳本

核心原理：
1. 目標函式 _Z7programDv8_xS_S_S_S_S_S_S_ (0x21f0..0xc462) 為 5,017 條完全無分支的
   AVX-512-VBMI 指令流，輸入 64 位元組旗標經 _Z8evaluatePc 透過 kmovq + vpmovm2b 展開為
   zmm0..zmm7 共 512 個位元組通道（每通道 0x00 或 0xFF 對應 1 個輸入位元）。
2. 全程僅使用 8 種 AVX-512 指令：vmovdqa64、vmovdqa32、vpxor、vpbroadcastb、
   vpermb、vpermi2b、vpermt2b 與三元布林真值表閘 vpternlogd。
3. 本腳本內嵌壓縮後的目標函式機器碼與 .rodata 置換索引表，使用 Capstone 反組譯後：
   - 符號提升：將每個位元組通道追蹤為單一位元變數或常數，遇到 vpternlogd 時以
     Tseitin CNF 編碼新增閘變數並加入 z3 求解器，求得唯一解並以反例檢查證明全域唯一性。
   - 具體驗證：以純 Python AVX-512-VBMI 模擬器直接執行完整 5,017 條指令，驗證正確旗標回傳 1、
     竄改旗標回傳 0。
"""

import base64
import time
import zlib
from capstone import Cs, CS_ARCH_X86, CS_MODE_64
from capstone.x86 import X86_OP_MEM, X86_OP_REG
import z3

PROG_VA = 0x21F0
RODATA_VA = 0xD180

# _Z7programDv8_xS_S_S_S_S_S_S_ (0x21f0..0xc462, 41,586 位元組) zlib+base64
PROG_ZLIB_B64 = (
    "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"
    "4w0jLq6E39leXPS/xopPTQ=="
)

# .rodata 靜態置換表區段 (0xd180..0x267f8, 104,056 位元組) zlib+base64
RODATA_ZLIB_B64 = (
    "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"
    "7w=="
)

# 略過的函式序言／尾聲非向量指令
SKIP_MNEMONICS = {"endbr64", "push", "mov", "and", "sub", "leave", "ret"}


def load_embedded_sections():
    """解壓縮內嵌的程式碼與 .rodata 區段。"""
    prog_bytes = zlib.decompress(base64.b64decode(PROG_ZLIB_B64))
    ro_bytes = zlib.decompress(base64.b64decode(RODATA_ZLIB_B64))
    return prog_bytes, ro_bytes


def disassemble_program(prog_bytes: bytes):
    """使用 Capstone 反組譯完整函式指令流。"""
    md = Cs(CS_ARCH_X86, CS_MODE_64)
    md.detail = True
    return list(md.disasm(prog_bytes, PROG_VA))


def read_rodata(ro_bytes: bytes, addr: int, size: int) -> bytes:
    """從內嵌 .rodata 讀取指定虛擬位址的位元組序列。"""
    off = addr - RODATA_VA
    if off < 0 or off + size > len(ro_bytes):
        raise ValueError(f"存取超出 .rodata 範圍: 0x{addr:x} (+{size})")
    return ro_bytes[off : off + size]


def mem_effective_addr(insn, op, rbp_base: int = 0) -> tuple[str, int]:
    """解析記憶體運算元為 ('rip', va) 或 ('stack', disp)。"""
    base_name = insn.reg_name(op.mem.base) if op.mem.base else ""
    disp = op.mem.disp
    if base_name == "rip":
        return ("rip", insn.address + insn.size + disp)
    if base_name in ("rbp", "rsp"):
        return ("stack", rbp_base + disp)
    raise ValueError(f"未預期的記憶體基底暫存器: {base_name} @ 0x{insn.address:x}")


def solve_with_z3(insns, ro_bytes: bytes):
    """將 5,017 條 AVX-512-VBMI 指令符號提升為 Tseitin CNF 並以 z3 求解。"""
    t0 = time.perf_counter()
    solver = z3.Solver()

    # 64 位元組旗標，共 512 個輸入位元；僅約束為 7-bit ASCII (bit 7 == 0)，不給任何前綴提示
    bit_vars = [z3.Bool(f"b_{i}") for i in range(512)]
    for byte_idx in range(64):
        solver.add(z3.Not(bit_vars[byte_idx * 8 + 7]))

    # 表示法：每個位元組通道為 True/False (常數位元 1/0) 或 z3.BoolRef
    # 對應 _Z8evaluatePc：zmm_k[lane] = flag[k*8 + lane // 8] 的第 (lane % 8) 位元
    regs: dict[str, list] = {}
    for k in range(8):
        regs[f"zmm{k}"] = [bit_vars[k * 64 + lane] for lane in range(64)]

    stack: dict[int, list] = {}
    gate_count = 0

    def get_zmm_name(op) -> str:
        name = insn.reg_name(op.reg)
        if name.startswith("xmm") or name.startswith("ymm"):
            return "zmm" + name[3:]
        return name

    def load_vec64(op) -> list:
        if op.type == X86_OP_REG:
            return list(regs[get_zmm_name(op)])
        if op.type == X86_OP_MEM:
            kind, addr = mem_effective_addr(insn, op)
            if kind == "rip":
                raw = read_rodata(ro_bytes, addr, 64)
                return [b for b in raw]
            return list(stack[addr])
        raise ValueError(f"未支援的運算元類型: {op.type}")

    def as_bool(val):
        if isinstance(val, bool):
            return val
        if isinstance(val, int):
            if val == 0:
                return False
            if val == 0xFF:
                return True
            raise ValueError(f"非布林通道常數: 0x{val:02x}")
        return val

    def make_ternlog_gate(a, b, c, imm8: int):
        """為單一位元通道建立 vpternlogd(a, b, c, imm8) 的 Tseitin CNF 閘。"""
        nonlocal gate_count
        a, b, c = as_bool(a), as_bool(b), as_bool(c)

        # 全常數直接常數折疊
        if isinstance(a, bool) and isinstance(b, bool) and isinstance(c, bool):
            idx = (int(a) << 2) | (int(b) << 1) | int(c)
            return bool((imm8 >> idx) & 1)

        # 蒐集實際出現的符號變數，化簡為 0/1/2/3 變數真值表
        sym_list = []
        pos_map = {}
        inputs = (a, b, c)
        for v in inputs:
            if not isinstance(v, bool) and v.get_id() not in pos_map:
                pos_map[v.get_id()] = len(sym_list)
                sym_list.append(v)

        k = len(sym_list)
        tt = []
        for mask in range(1 << k):
            vals = []
            for v in inputs:
                if isinstance(v, bool):
                    vals.append(int(v))
                else:
                    vals.append((mask >> pos_map[v.get_id()]) & 1)
            idx = (vals[0] << 2) | (vals[1] << 1) | vals[2]
            tt.append((imm8 >> idx) & 1)

        # 檢查是否退化為常數或單變數／反相
        if all(x == 0 for x in tt):
            return False
        if all(x == 1 for x in tt):
            return True
        if k == 1:
            return sym_list[0] if tt == [0, 1] else z3.Not(sym_list[0])

        # 一般 2 變數或 3 變數閘：建立新 Tseitin 變數 g 並以真值表 CNF 子句約束 g <-> f(vars)
        g = z3.Bool(f"g_{gate_count}")
        gate_count += 1
        for mask in range(1 << k):
            lits = [
                z3.Not(sym_list[i]) if ((mask >> i) & 1) else sym_list[i]
                for i in range(k)
            ]
            lits.append(g if tt[mask] else z3.Not(g))
            solver.add(z3.Or(*lits))
        return g

    avx_count = 0
    for insn in insns:
        mnem = insn.mnemonic
        if mnem in SKIP_MNEMONICS:
            continue
        avx_count += 1
        ops = insn.operands

        if mnem in ("vmovdqa64", "vmovdqa32"):
            dst, src = ops[0], ops[1]
            vec = load_vec64(src)
            if dst.type == X86_OP_REG:
                regs[get_zmm_name(dst)] = vec
            else:
                kind, addr = mem_effective_addr(insn, dst)
                assert kind == "stack"
                stack[addr] = vec

        elif mnem == "vpxor":
            dst_name = get_zmm_name(ops[0])
            src1_name = get_zmm_name(ops[1])
            src2_name = get_zmm_name(ops[2])
            if src1_name == src2_name:
                regs[dst_name] = [False] * 64
            else:
                v1 = regs[src1_name]
                v2 = regs[src2_name]
                regs[dst_name] = [make_ternlog_gate(v1[i], v2[i], False, 0x66) for i in range(64)]

        elif mnem == "vpbroadcastb":
            dst_name = get_zmm_name(ops[0])
            src = ops[1]
            if src.type == X86_OP_REG:
                val = regs[get_zmm_name(src)][0]
            else:
                kind, addr = mem_effective_addr(insn, src)
                if kind == "rip":
                    val = read_rodata(ro_bytes, addr, 1)[0]
                else:
                    val = stack[addr][0]
            regs[dst_name] = [val] * 64

        elif mnem == "vpermb":
            dst_name = get_zmm_name(ops[0])
            idx_vec = load_vec64(ops[1])
            src_vec = load_vec64(ops[2])
            regs[dst_name] = [src_vec[idx_vec[i] & 0x3F] for i in range(64)]

        elif mnem == "vpermi2b":
            dst_name = get_zmm_name(ops[0])
            idx_vec = regs[dst_name]
            src1 = load_vec64(ops[1])
            src2 = load_vec64(ops[2])
            combined = src1 + src2
            regs[dst_name] = [combined[idx_vec[i] & 0x7F] for i in range(64)]

        elif mnem == "vpermt2b":
            dst_name = get_zmm_name(ops[0])
            src1 = regs[dst_name]
            idx_vec = load_vec64(ops[1])
            src2 = load_vec64(ops[2])
            combined = src1 + src2
            regs[dst_name] = [combined[idx_vec[i] & 0x7F] for i in range(64)]

        elif mnem == "vpternlogd":
            dst_name = get_zmm_name(ops[0])
            vec_a = regs[dst_name]
            vec_b = load_vec64(ops[1])
            vec_c = load_vec64(ops[2])
            imm8 = ops[3].imm & 0xFF
            regs[dst_name] = [
                make_ternlog_gate(vec_a[i], vec_b[i], vec_c[i], imm8)
                for i in range(64)
            ]

        else:
            raise ValueError(f"遇到未支援的指令: {mnem} @ 0x{insn.address:x}")

    # 輸出條件：_Z8evaluatePc 回傳 vpextrb eax, xmm0, 0; and eax, 1 == 1
    out_bit = as_bool(regs["zmm0"][0])
    solver.add(out_bit)
    t_lift = time.perf_counter() - t0

    t1 = time.perf_counter()
    res = solver.check()
    t_solve = time.perf_counter() - t1
    if res != z3.sat:
        raise RuntimeError(f"z3 無法求解: {res}")

    model = solver.model()
    flag_bytes = bytearray(64)
    for byte_idx in range(64):
        val = 0
        for b in range(8):
            if z3.is_true(model.evaluate(bit_vars[byte_idx * 8 + b], model_completion=True)):
                val |= 1 << b
        flag_bytes[byte_idx] = val
    flag = flag_bytes.decode("ascii")

    # 唯一性證明：排除剛求得的 512 位元解，檢查是否為 unsat
    t2 = time.perf_counter()
    block = [
        z3.Not(bit_vars[i]) if ((flag_bytes[i // 8] >> (i % 8)) & 1) else bit_vars[i]
        for i in range(512)
    ]
    solver.add(z3.Or(*block))
    unique_res = solver.check()
    t_unique = time.perf_counter() - t2

    return {
        "flag": flag,
        "avx_count": avx_count,
        "gate_count": gate_count,
        "t_lift": t_lift,
        "t_solve": t_solve,
        "unique": unique_res == z3.unsat,
        "t_unique": t_unique,
    }


def simulate_avx512_concrete(candidate: str, insns, ro_bytes: bytes) -> int:
    """純 Python AVX-512-VBMI 具體模擬器，直接執行全部指令並回傳 evaluate() 結果 (0 或 1)。"""
    raw = candidate.encode("ascii")
    if len(raw) != 64:
        return 0

    # 模擬 _Z8evaluatePc：kmovq + vpmovm2b 將 64 位元組展開為 zmm0..zmm7，其餘 zmm8..zmm31 預設歸零
    regs: dict[str, bytearray] = {f"zmm{k}": bytearray(64) for k in range(32)}
    for k in range(8):
        vec = bytearray(64)
        for lane in range(64):
            byte_val = raw[k * 8 + (lane // 8)]
            bit = (byte_val >> (lane % 8)) & 1
            vec[lane] = 0xFF if bit else 0x00
        regs[f"zmm{k}"] = vec

    stack: dict[int, bytearray] = {}

    def get_zmm_name(insn, op) -> str:
        name = insn.reg_name(op.reg)
        if name.startswith("xmm") or name.startswith("ymm"):
            return "zmm" + name[3:]
        return name

    def load_vec64(insn, op) -> bytearray:
        if op.type == X86_OP_REG:
            return bytearray(regs[get_zmm_name(insn, op)])
        kind, addr = mem_effective_addr(insn, op)
        if kind == "rip":
            return bytearray(read_rodata(ro_bytes, addr, 64))
        return bytearray(stack[addr])

    for insn in insns:
        mnem = insn.mnemonic
        if mnem in SKIP_MNEMONICS:
            continue
        ops = insn.operands

        if mnem in ("vmovdqa64", "vmovdqa32"):
            vec = load_vec64(insn, ops[1])
            if ops[0].type == X86_OP_REG:
                regs[get_zmm_name(insn, ops[0])] = vec
            else:
                _, addr = mem_effective_addr(insn, ops[0])
                stack[addr] = vec

        elif mnem == "vpxor":
            dst_name = get_zmm_name(insn, ops[0])
            v1 = regs[get_zmm_name(insn, ops[1])]
            v2 = regs[get_zmm_name(insn, ops[2])]
            regs[dst_name] = bytearray(a ^ b for a, b in zip(v1, v2))

        elif mnem == "vpbroadcastb":
            dst_name = get_zmm_name(insn, ops[0])
            src = ops[1]
            if src.type == X86_OP_REG:
                bval = regs[get_zmm_name(insn, src)][0]
            else:
                kind, addr = mem_effective_addr(insn, src)
                bval = read_rodata(ro_bytes, addr, 1)[0] if kind == "rip" else stack[addr][0]
            regs[dst_name] = bytearray([bval] * 64)

        elif mnem == "vpermb":
            dst_name = get_zmm_name(insn, ops[0])
            idx_vec = load_vec64(insn, ops[1])
            src_vec = load_vec64(insn, ops[2])
            regs[dst_name] = bytearray(src_vec[idx_vec[i] & 0x3F] for i in range(64))

        elif mnem == "vpermi2b":
            dst_name = get_zmm_name(insn, ops[0])
            idx_vec = regs[dst_name]
            combined = load_vec64(insn, ops[1]) + load_vec64(insn, ops[2])
            regs[dst_name] = bytearray(combined[idx_vec[i] & 0x7F] for i in range(64))

        elif mnem == "vpermt2b":
            dst_name = get_zmm_name(insn, ops[0])
            src1 = regs[dst_name]
            idx_vec = load_vec64(insn, ops[1])
            combined = src1 + load_vec64(insn, ops[2])
            regs[dst_name] = bytearray(combined[idx_vec[i] & 0x7F] for i in range(64))

        elif mnem == "vpternlogd":
            dst_name = get_zmm_name(insn, ops[0])
            va = regs[dst_name]
            vb = load_vec64(insn, ops[1])
            vc = load_vec64(insn, ops[2])
            imm8 = ops[3].imm & 0xFF
            out = bytearray(64)
            # 逐位元套用 imm8 真值表（vpternlogd 為按位元操作，逐位元組計算等價）
            for i in range(64):
                a, b, c = va[i], vb[i], vc[i]
                res_byte = 0
                for bit in range(8):
                    idx = (((a >> bit) & 1) << 2) | (((b >> bit) & 1) << 1) | ((c >> bit) & 1)
                    if (imm8 >> idx) & 1:
                        res_byte |= 1 << bit
                out[i] = res_byte
            regs[dst_name] = out

        else:
            raise ValueError(f"模擬器未支援的指令: {mnem} @ 0x{insn.address:x}")

    return regs["zmm0"][0] & 1


def main():
    prog_bytes, ro_bytes = load_embedded_sections()
    insns = disassemble_program(prog_bytes)
    print(f"[*] 載入內嵌程式碼 {len(prog_bytes)} B、.rodata {len(ro_bytes)} B，共反組譯 {len(insns)} 條指令")

    info = solve_with_z3(insns, ro_bytes)
    flag = info["flag"]
    print(f"[*] AVX-512 向量指令數：{info['avx_count']}，建立 Tseitin 閘數：{info['gate_count']}")
    print(f"[*] 符號提升耗時：{info['t_lift']:.2f}s，z3 求解耗時：{info['t_solve']:.2f}s")
    print(f"[+] Flag：{flag}")
    print(f"[*] 唯一性驗證：{'唯一解 (unsat)' if info['unique'] else '存在其他解'}（耗時 {info['t_unique']:.2f}s）")

    # 正向與反例具體模擬驗證
    res_ok = simulate_avx512_concrete(flag, insns, ro_bytes)
    bad_flag = flag[:-2] + "X}"
    res_bad = simulate_avx512_concrete(bad_flag, insns, ro_bytes)
    print(f"[*] 純 Python AVX-512 模擬器驗證（正確旗標）：evaluate() = {res_ok}")
    print(f"[*] 純 Python AVX-512 模擬器驗證（竄改旗標）：evaluate() = {res_bad}")
    assert info["unique"], "解不唯一！"
    assert res_ok == 1 and res_bad == 0, "正向模擬驗證失敗！"
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
