#!/usr/bin/env python3
"""
DiceCTF 2025 - debugalyzer 獨立離線求解與 DWARF v4 位元組碼驗證腳本

核心原理：
1. dwarf 執行檔的 execute_dwarf_bytecode_v4 (0x1338) 解析目標 ELF 的 .debug_line 區段
   （DWARF v4 格式），除標準 opcode 外實作了兩條自訂 Extended Opcode：
   - 0x51 (idx: uleb128, val: u8)：寫入全域緩衝區 buf[idx] = val
   - 0x52 (i1: uleb128, i2: uleb128, op: u8, expected: u8)：
       依 op ∈ {0:+, 1:-, 2:*, 3:^} 計算 (buf[i1] op buf[i2]) & 0xFF == expected，
       並將結果 AND 進驗證旗標 ok（初始 1），結束時印出 "Flag is correct!" 或
       "Flag is incorrect!"。
2. 題目附帶的 main 執行檔其 .debug_line（1,690 位元組）內含 40 條 0x51 寫入佔位旗標
   "dice{XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX}"，緊接 200 條 0x52 雙位元組約束。
3. 本腳本內嵌原始 .debug_line 區段，完整解析 DWARF v4 位元組碼，無前綴提示下以 z3 求解
   並證明唯一性，再以精確重現 execute_dwarf_bytecode_v4 的直譯器驗證原始佔位、修補旗標與
   竄改反例。
"""

import base64
import struct
import time
import zlib
import z3

# 原始 main ELF 的 .debug_line 區段（1,690 位元組，zlib + base64）
DEBUG_LINE_ZLIB_B64 = (
    "eNol1EmoI1UUBuAzpCqVoTJWqjJUKpVUJSUo/RSkUcQRFMWNCkKjDdK899CH2optrxqXgkvHFhwQ"
    "BDcuBDfiRhEnEBV1Iw4LJ1AQGwVpWmin+588wv+RvKTq3HPPrdM+UY0OExEzn++EgPHOvXZOnnho"
    "5+D47n0n9/aJ7j92cPzQrvsXnXh47+CBQ/fgO+S1qSGX98n+Is+72ePgShHSW2nPBR+4kF0Xuu+i"
    "dsqFd8SFj6gjAkQD0US0EG1EiOgguogeoo8YIIaICDFCxIgEMUZMEFPEDJEi5ogMsUDkiCVihSgQ"
    "JWKN2CCqR8i7jYZ8DiR8MUh1CGJ6BpSaOHjCZ8Fa7wBd+gTEegRk9K1DevIWaMrHYMb/gZzeBWMN"
    "HbqQq8CMPgItOQV8Og1G8oKj1pcngMcoolbQGVBqAAL5y+EF9DmYcgOM+G/QkTdBabX4JCUY00tg"
    "RftgxB+AUK911BN6HjD/CzY6Aj36EGT2LiBtgw19A2bbdwlfChp220bDjYij0AxMGAU2VtaXRs5Y"
    "dDPmG0HAfTCxTjQ7fAOY8/WOFukVIKe3wdC62yroC9ARtKAd0k+gxRGYWHfb0fZDX69zhKUq8HQM"
    "xLYx9PlqsKEfHR2fBcRudB2lXgNCfg+0+R1HN1XcoRvynyCyq3RXvANG8r6j17e19xK+EKzpSRDR"
    "Z8CzWeoXitX255ICkZtAz4ah3+RfHYPY1jCo5EEQWS2DkR4FBaMTww19Bwo+D7rcBAN6EWT2YVS3"
    "KYiYvgZ9KzeqrMlRz1o+CrgGWD2Q8GVAuQ4y27h4preDgDGYcWLfjCt6DQzomCMhuQWM6WWwUexf"
    "spLHwVpQ9djXuwAzfj4u6HugVuC4pZc4Jqnt0SSjn4FPrwC1Zk0CRbOmTfoKLARTN91OwTS07k4T"
    "esoxqxPO2CwS7NjMt5M6y+hLsLI604VdMw3pF5BZSWml6GDq6cIxr+h1kOu9oGtbNd+ub57KRY5s"
    "LNjprJTDYCaPgY68ATIb/cXAnXHHUmNQp0/BnJ4DNfrBka/sDvl2KbnYcyLPFT/PB4LDvBwy+rJs"
    "8z9gotixZU8xdcvMZndVl99AU54GQs+CTC4A2+KLwCak6NmNioVNctFgHywVo192rUtlRX+AJuGa"
    "ZaEManZ81317IK0DvRMkdDco7XSs6/KoYxPaOdps77Cp5FXQtoHepIInShXb9FRjm8hKeAoy+h2U"
    "rk7m/wE2RO1z"
)


def read_uleb128(data: bytes, pos: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        if (b & 0x80) == 0:
            return res, pos
        shift += 7


def read_sleb128(data: bytes, pos: int) -> tuple[int, int]:
    res = 0
    shift = 0
    while True:
        b = data[pos]
        pos += 1
        res |= (b & 0x7F) << shift
        shift += 7
        if (b & 0x80) == 0:
            if b & 0x40:
                res |= -(1 << shift)
            return res, pos


def parse_debug_line(dl: bytes) -> tuple[list[tuple[int, int, int]], list[tuple[int, int, int, int]]]:
    """解析 DWARF v4 .debug_line，回傳所有 0x51 寫入（含值偏移）與 0x52 約束。"""
    unit_len = struct.unpack_from("<I", dl, 0)[0]
    ver = struct.unpack_from("<H", dl, 4)[0]
    hdr_len = struct.unpack_from("<I", dl, 6)[0]
    assert ver == 4, f"非預期 DWARF 版本: {ver}"
    opcode_base = dl[15]

    pos = 10 + hdr_len
    end = 4 + unit_len
    writes: list[tuple[int, int, int]] = []  # (idx, val, val_offset_in_dl)
    checks: list[tuple[int, int, int, int]] = []  # (i1, i2, op, expected)

    while pos < end:
        op = dl[pos]
        pos += 1
        if op == 0:
            ext_len, pos = read_uleb128(dl, pos)
            ext_end = pos + ext_len
            ext_op = dl[pos]
            pos += 1
            if ext_op == 0x51:
                idx, pos = read_uleb128(dl, pos)
                val_off = pos
                val = dl[pos]
                pos += 1
                writes.append((idx, val, val_off))
            elif ext_op == 0x52:
                i1, pos = read_uleb128(dl, pos)
                i2, pos = read_uleb128(dl, pos)
                kind = dl[pos]
                expected = dl[pos + 1]
                pos += 2
                checks.append((i1, i2, kind, expected))
            else:
                pos = ext_end
        elif op >= opcode_base or op in (1, 6, 7, 8, 10, 11):
            continue
        elif op in (2, 4, 5, 12):
            _, pos = read_uleb128(dl, pos)
        elif op == 3:
            _, pos = read_sleb128(dl, pos)
        elif op == 9:
            pos += 2
        else:
            raise ValueError(f"未知標準 opcode {op} @ 0x{pos - 1:x}")

    return writes, checks


def execute_dwarf_bytecode_v4(dl: bytes) -> str:
    """精確模擬 dwarf 執行檔的 execute_dwarf_bytecode_v4 (0x1338) 並回傳輸出訊息。"""
    unit_len = struct.unpack_from("<I", dl, 0)[0]
    hdr_len = struct.unpack_from("<I", dl, 6)[0]
    opcode_base = dl[15]
    pos = 10 + hdr_len
    end = 4 + unit_len

    buf = bytearray(0x80)
    ok = 1

    while pos < end:
        op = dl[pos]
        pos += 1
        if op == 0:
            ext_len, pos = read_uleb128(dl, pos)
            if pos >= end:
                break
            ext_end = pos + ext_len
            ext_op = dl[pos]
            pos += 1
            if ext_op == 0x51:
                idx, pos = read_uleb128(dl, pos)
                buf[idx] = dl[pos]
                pos += 1
            elif ext_op == 0x52:
                i1, pos = read_uleb128(dl, pos)
                i2, pos = read_uleb128(dl, pos)
                kind = dl[pos]
                expected = dl[pos + 1]
                pos += 2
                a, b = buf[i1], buf[i2]
                if kind == 0:
                    res = (a + b) & 0xFF
                elif kind == 1:
                    res = (a - b) & 0xFF
                elif kind == 2:
                    res = (a * b) & 0xFF
                elif kind == 3:
                    res = (a ^ b) & 0xFF
                else:
                    res = 0
                if pos < end and res != expected:
                    ok &= 0
            else:
                pos = ext_end
        elif op >= opcode_base or op in (1, 6, 7, 8, 10, 11):
            continue
        elif op in (2, 4, 5, 12):
            _, pos = read_uleb128(dl, pos)
        elif op == 3:
            _, pos = read_sleb128(dl, pos)
        elif op == 9:
            pos += 2

    return "Flag is correct!" if ok else "Flag is incorrect!"


def solve_with_z3(n_chars: int, checks: list[tuple[int, int, int, int]]) -> tuple[str, bool]:
    """無前綴提示下以 z3 求解 200 條 0x52 約束並證明全域唯一性。"""
    s = z3.Solver()
    bv = [z3.BitVec(f"f_{i}", 8) for i in range(n_chars)]
    for x in bv:
        s.add(z3.UGE(x, 0x20), z3.ULE(x, 0x7E))

    for i1, i2, kind, exp in checks:
        a, b = bv[i1], bv[i2]
        if kind == 0:
            s.add(a + b == exp)
        elif kind == 1:
            s.add(a - b == exp)
        elif kind == 2:
            s.add(a * b == exp)
        elif kind == 3:
            s.add(a ^ b == exp)
        else:
            raise ValueError(f"未支援的運算碼: {kind}")

    assert s.check() == z3.sat, "z3 無法求解！"
    m = s.model()
    flag = bytes(m.evaluate(x).as_long() for x in bv).decode("ascii")

    # 唯一性證明
    s.add(z3.Or(*[x != m.evaluate(x) for x in bv]))
    unique = s.check() == z3.unsat
    return flag, unique


def patch_debug_line(dl: bytes, writes: list[tuple[int, int, int]], candidate: str) -> bytes:
    """將候選旗標寫回 .debug_line 內 40 條 0x51 指令的值欄位。"""
    patched = bytearray(dl)
    raw = candidate.encode("ascii")
    for idx, _old_val, val_off in writes:
        patched[val_off] = raw[idx]
    return bytes(patched)


def main():
    t0 = time.perf_counter()
    dl = zlib.decompress(base64.b64decode(DEBUG_LINE_ZLIB_B64))
    writes, checks = parse_debug_line(dl)
    placeholder = bytes(v for _, v, _ in sorted(writes)).decode("ascii")
    print(f"[*] 解析 .debug_line（{len(dl)} B）：{len(writes)} 條 0x51 寫入，{len(checks)} 條 0x52 約束")
    print(f"[*] 原始佔位旗標：{placeholder}")

    flag, unique = solve_with_z3(len(writes), checks)
    print(f"[+] Flag：{flag}（唯一解：{unique}，耗時 {time.perf_counter() - t0:.2f}s）")

    # 以 execute_dwarf_bytecode_v4 精確模擬驗證三種情況
    msg_orig = execute_dwarf_bytecode_v4(dl)
    msg_ok = execute_dwarf_bytecode_v4(patch_debug_line(dl, writes, flag))
    msg_bad = execute_dwarf_bytecode_v4(patch_debug_line(dl, writes, flag[:-2] + "X}"))

    print(f"[*] DWARF 模擬驗證（原始佔位）：{msg_orig!r}")
    print(f"[*] DWARF 模擬驗證（正確旗標）：{msg_ok!r}")
    print(f"[*] DWARF 模擬驗證（竄改反例）：{msg_bad!r}")

    assert unique, "解不唯一！"
    assert msg_orig == "Flag is incorrect!"
    assert msg_ok == "Flag is correct!"
    assert msg_bad == "Flag is incorrect!"
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
