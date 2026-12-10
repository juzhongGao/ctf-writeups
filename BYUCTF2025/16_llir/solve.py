#!/usr/bin/env python3
"""
BYUCTF 2025 — llir (LLVM IR / clang 19.1.7) 獨立解題與驗證腳本

本腳本 100% 獨立離線執行（不依賴原始 checker.ll 或任何外部檔案）：
1. 內嵌完整的原始 LLVM IR (checker.ll, 18,678 bytes, zlib+base64)。
2. 實作輕量 LLVM IR SSA 提升器（Lifter），自動解析 @checker_i_hardly_know_her 中的所有
   getelementptr / load / sext / add / sub / mul / icmp eq / call @strncmp 指令，
   直接將全部 33 個基本塊條件轉換為 z3 SMT 約束並證明唯一解。
3. 另以純 Python LLVM IR SSA 直譯器直接逐塊模擬執行 @checker_i_hardly_know_her，
   對正解與多個反例（改字元、錯前綴）進行端到端交叉驗證。
"""

import base64
import re
import zlib

import z3

# 原始 checker.ll (18,678 bytes) 的 zlib + base64 壓縮資料
CHECKER_LL_ZLIB_B64 = (
    "eNrdnFtv3DYWx9/9KeQJjMaIx+BFpMgUQVtgt8A+7NM+FIu2MOQZjS1Eo/FqNLHTIN99eZFGPKSy"
    "pKt92S1Se4bSkY7Ojzf9eejvs78ftqem+ttfsg/Zd8fDqdtUt5vvLuynu13dVG25r9TB1XhwddGX"
    "3UPVZ9uyL5vy8+HU68PVev++Wj+RAr2nRP3TH/H0kbznufq3rodfmIj36v/1TiDzu1VfuT5dHfyH"
    "Kjjfpe/qp8Y48CL4nTraVdvHsl83dXt6WT+0p9XFxY+3x75Tpzx19aeyr7JTq53e3pXbbZdtDu2x"
    "L9s++7XIXrJa/J5tVvefT5t+9xtCq5usbOqHNsP2Irc4fpmcn6/zS9VsDio8/SHrH+uj+q1C0nzO"
    "2kO3L5ts15QP2eax2nysuvY39NPcDUn8hhw7N/yuq7KHQ90+6JuejlVWZk3d9ypE93WfHXbq+7be"
    "7aquUqbKuSeFsFPeHb5xfxq/P5se+K+f1MUeq7Lb6lttmrJ9+CH7RfHI9uXH6pgpF6a7949lmz1s"
    "Nj+Etz7227pVd65eehUaFart8XDXHDbq00NzuFe/nvpuPF8MruZxV/EUqn8eTtlz3V5efuPB2auu"
    "9ouKZPasfgRXu/g++/nUbvr60GY/9X13fK/w162qn5X6cGqVDypYT317UAWn5768b6qLbbXTx6en"
    "rinJfhyqyl1996gi3Hy++9genu8eq+6tioa5mLLLrtB19gZlXy6y7ErXHlXj1CVgwLLs2B9UTdF2"
    "V+jG/ibu8SsNvjmUW2s4c4IOt2qBVVPtFU19Qt3eax8UZjFY0JtMtegs1+ez8YLno/kUJXWcq+NH"
    "BVwd1yer6qseWh8oYp6IBE8K6wk2rsjAFQFcwcj1RTq+YN0B1BsFu/qXgXLFb/T56ti9ui3WZ9xk"
    "TXlfNeojOX+kObq4wOR99rr/vldVsFKP8UFdzNw+SgWnYMHUjQYOyWCIBgM22IWDo3RwCh488imM"
    "SQgIQ0IEEMIuIhIgwpoRcRiRiRHxGJFFjKwDUUgkBRKhbkhICIlASARAIi4kEoVEUiCRARKhxiSE"
    "RCAkCiARFxINIBENiTqQ6ASJepDoEkjEOhCFRJM6OOqGhIaQKIREASTqQqJRSDQFEh0hMWMSQqIQ"
    "Ug4gURdSHkCiGlLuQMonSLkHKV8CaXAgPgilQMoHSNJYzIxDkFEOGOUuozzKKE9hlI+MkDEJGeWQ"
    "EQOMcpcRCxjlmhFzGLGJEfMYsSWMcutAlBFLYcTG3s6EhIWQGITE4HTBhcSikFgKJDYOSdYkhMQg"
    "JA4gMRcSDyAxDYk7kPgEiXuQ+BJIzDoQhcRTIPERkn3gEBL3pnQAEnch8SgkngKJj5BMb8dDSBxC"
    "KgAk7kIqwqmdhlQ4kIoJUuFBKpZA4taBKKQiBVJB3ZAUIaQCQioApALMvKOQiqS599jdmelmEUIq"
    "ICQBIBUuJBFAKjQk4UASEyThQRJLIBXWgSgkkQJJUDckIoQkICQBIAkXkoi/H6VAEgMkau8384oE"
    "IUkASbiQZABJaEjSgSQnSNKDJJdAEtaBKCSZAklSNyQyhCQhJAkgSReSjEKSKZDk2JLMO4EMIUn/"
    "RRa+yYJXWRRgkvZl1n2bRc7rLPLfZ9FrUTmk5OBE/I0WJb3SorHbo9Zo5qUWeW+1CL7WIvBei+Iv"
    "tijpzRaNzLg1mnm3RR41qD9oE1eBCN9vkeEGVQiHW6BD4AXcFHTrRhxcmhZxFiNsfObUCF+O8PQI"
    "KEgkKBJpksSoSRBpjWbAeaoE9mQJoEvgGWHCKBPYlSYwcfWjQEBaAg4PbsTBJekT+CxQ2PjMKBTY"
    "kygw1CgwEClwXKXASTIFPusUg9EMOE+pwFCqwECrwKFYgY1agV25Ajt6BfYFC0yXgCODG3FwNE39"
    "oyA+M6oF9mQLDHULDIQLHFcucJJ0gUftYrzuDDhPvcBQvsBAv8ChgIGNgoFdCQM7Ggb2RQycLwE3"
    "upGg2iaBG4UMarvKfE649cBBMQMDNQMbOQPGR6sH2GhH5/AUTniEHx6xIDz54IWMhscIIPHwSBse"
    "Gx2jjHjRYQhGhxEobGM3OkbZgNHR+gk2Wt8YHa1bjNHREgWIDsuXRGd4dBaPDk+JDmM2OoNNMRMd"
    "7kVHwOgUIDpxajyJGhuoWeWfz1DjHjUOqXFAzUgdx9N91h6fR/lf+TUezUOm4saYOVD5BBJz5kHl"
    "bAFUZldcjDASCZ4GtCmbYe3v2Hetchuu9GGtULglZunShnMs4tfZGzslNoKKtzCi2rbbFXLhPLj0"
    "H1wueHDO7GoRij640WHi60XI0XRxQcJao8Uat9YYeWWqNcrEXcXK436xJL9yV9rFBZ9xjHmOFdAx"
    "DhzT0Mrt1qnOWuDRVvZ4vBmKpGZYSPdlF4uZdii8dihgOxSgHRqhBDqu5RhbFUXYDAvTDIXbDIXT"
    "DIXfDMWSZshttRHxZmjUlWjwtL7hBk/MBK/wgidh8IQbPCOueMGTY/AkjnotSYrXWoTRXtuqOokm"
    "zhkEOm1kE2fZlQKnWQBVohtj5UCVE0is9QYAVfIFUIXtYuJSC07SWvAotuAhPjOzUemvSnvL0mBd"
    "GkW5EZTCjSDsjJgEhdwIIp5fgJs2cf1ifmUjWinh9iAPFmoRMsvpzhyRoAkkQYW3oo6KBVDl4IaI"
    "x04mxU44syCC0UzsJIyd0Vum2CkTN9eARP0yQknUL63RnMczgvPQL62TAL8Y9CsHfvGAKVYNz+qG"
    "BAfzfqL1Im3mJklMIAn2Jv6q4M9DVTXCuhEduwhBScEbxq4h/4KEY5e6EIweAWOXNnGil5DBkZbC"
    "QYAoSeaSOPwsDi+NA+ZxGIkETG6JViIGy2B+R7SApK0cqkQ4uS/ST35ZMMUjdqGU0OgUj1CclP+C"
    "QPBoOMcjFM7xCAVzPG3iBI/mccdYkmO5OzAQymccY55jBXSMA8dEQFUrIcNjy4Cq1m+0lUOVTiRJ"
    "jjyqOVpA1aqfJI8PXnnS4JVjELx8ZvTKvdErh6NXDkavnMUd40mOMVeHJnkx4xj3HBPQsQI4JgOq"
    "Wj6xlkbQgFS1cqOtHKpsIkmcLA5LleEFVHMbfRYfvljS8MUICB6bGb+YN34xOH4xMH4xHnesSHKM"
    "u6mOhIkZxwrPMQkdc2fmxGZ5AKpawBgy8MKsNq26aCuHqpPqQfxcD8IX6I2qSlg34sNXUroHGfM9"
    "KLNGM8MX95MQ4fAFcj5IPOmDJGV9kDHtY/BrJhPRy/sgMPGDgMwPYiQHCFXrC8NBEqYqmoTSAjtQ"
    "nXwQUlAPakEXQOWDG/HRK0mhIKNCYWM3I1AQT6AgUKAgQKAgRXxmXiTNzIthZk7sTcXM1LzwpuYC"
    "Ts0FmJpbdQJA1akhg2Wg7RKdpaKtHKhiAkmEJ+6qggVQCzu4i/jgJZIGL8Fg8GYGL+ENXgIOXgIM"
    "XiI+NZdJU3MxTM3tGhaRM1Nz6U3NJZyaSzA1l4G8S7RIMVgGshLRWSvayqEqJ5JEerKSKlhAVdhB"
    "RsYHL5k0eEkOgzczeElv8JJw8JLu4EVRdGpOUcrUnCLkriBSFE7NKcJeLjiYmmsT1zENbn9qJqpU"
    "53MMBwNdST2lSRZ3dCV11kQSebqSKlhAVdpM6nhCCE1KCKFjQgi1OeMzCSHUSwihMCGEIphKH52a"
    "U5wyNacYu8uvFIdTc4qJ5xiYmmsT17FAWKI6k2OwDIQl9ZQ3xsrdA+CQxJ6wpAr+PFVVJawbIh48"
    "mRQ8AYJH0Ezw4PBFCRi+tIkTPCNQwOCRcfiicYGCJgkUdBQoaG6NZjYweAIFhQIFBQIFDQUKqgUK"
    "W9NDgYIagYK6AgV1BArqCxR0iUBB7U4aGhcoaJJAQUeBwqSBqK8zvaAnUFAoUFAgUNC4QEGTBAo6"
    "ChTD8/IZv5jnVwH94sCvYA2Kan1isAz0CWr0CTrqE4DfEinC1AbbDdgu3g7fdmpmZ932hcq+LFsh"
    "xIpcVsC02rRddrArSnaV0y7y2vV7m+NgE0FsHo9Nw7JZdDYH0qSsmuRikwZuEvbN1gqzB8bsVrqy"
    "NuaH3Uxkdg4/1rqO/5rtyuZY2YfJfr9xCxCHBeoRvQKRewUF9Qo48QoY9gpy5BUQ6RWofhEWIM9T"
    "FUWvQHieqtj6Bf4ZzHsWFXy/wHsWhcQrIH4B9guQVyC978L7Xnjf/Xgy77vvo+9i4KH/3X7VbclY"
    "q7DZOqM7lD9Mo8S2Cp0bZVf1Q2PLycXX+U3Gw97i57pp1Omnrs321f7QfX7bVeX2+mJbbZqyCzYZ"
    "zyQagBwDkF1wnb35r+5w3pd1+3bavoyn7cs1PfeEubez+Vflj9mHfe7S+HmDs77quL8ZgwtQN73i"
    "relwb29vr7Mfn7q67Xdvg7SKW3w9bnt+nR25Hrc/v86OXo/bor/R4TsPPo4VZjnXWdUN56x2b32w"
    "f9q4Zo7v1N2OMM9Ev4Yor88pJTnMOrkqrsdd1X/eUzPFnfJdEve6y2u4K7utxpRomNgyuykb5wv3"
    "ZKPznuzXkc2v4xV0GjlVdb7A+WI3X18BGXQTJ7jJl+yeNsOvt6vctPvwtuf+T83pVPf3jb4sfLLh"
    "md+QOZv56g/qPqj49jql6vLq+1NfHXW/9SH7Eu/9stWuK/fV+kmd2Ffd6sNKcVllq33drpvqoWzW"
    "n6qNivv6ud72j+owUgfbw7rvyqenun1Y70tT3HenSh059uXm4/qpO/TW6v6k/8TG+lj/UamThDrD"
    "/rGU9ebppApeBF/zfCrdVaUaHaqjOvRusz98unm3eRE373Yvx+7m3X7/cvPuqIYp/YPcvHsRhbY8"
    "tdVwtYeqrbp6s8q+gkjgIRL/eRD6ViD+t56VmGf9v3gUmoZNNbnLpvm0v92bPw90q/+SjW7Dl18u"
    "VWd2qZrqJfk6nFJv9R97MceotkPm89ChXK6eN6qDvzMPbVtargzx+ZxCnzM0m+EEfWUCT4Chn06j"
    "9r4r85dosk9Vd9STFCxv8W2Rvf252h66cvi6pre7TY6vV18v/g3ZrJmQ"
)


def extract_checker_body(ir_text: str) -> tuple[str, list[str]]:
    """從完整 LLVM IR 中取出全域前綴字串 @.str 與 @checker_i_hardly_know_her 函式本體。"""
    m_str = re.search(r'@\.str\s*=\s*private unnamed_addr constant \[\d+ x i8\] c"([^"]+)\\00"', ir_text)
    assert m_str, "找不到 @.str"
    prefix_str = m_str.group(1)

    m_fn = re.search(r"define dso_local i32 @checker_i_hardly_know_her\(ptr noundef %0\) #0 \{(.*?)\n\}", ir_text, re.S)
    assert m_fn, "找不到 @checker_i_hardly_know_her"
    lines = [ln.strip() for ln in m_fn.group(1).splitlines() if ln.strip() and not ln.strip().startswith(";")]
    return prefix_str, lines


def lift_ir_to_z3(prefix_str: str, lines: list[str]) -> tuple[str, int, int]:
    """直接將 LLVM IR SSA 指令提升為 z3 約束並驗證解的唯一性。"""
    # 找出最大字元索引
    indices = [int(m.group(1)) for ln in lines for m in [re.search(r"getelementptr inbounds i8, ptr %\d+, i64 (\d+)", ln)] if m]
    flag_len = max(indices) + 1

    chars = [z3.Int(f"c_{i}") for i in range(flag_len)]
    s = z3.Solver()
    for ch in chars:
        s.add(ch >= 32, ch <= 126)

    env: dict[str, object] = {"%0": ("arg_ptr", 0)}
    alloca_store: dict[str, object] = {}
    constraint_count = 0

    def resolve_val(tok: str):
        if tok.startswith("%"):
            return env[tok]
        return int(tok)

    for ln in lines:
        if ln.endswith(":") or ln.startswith(("br ", "ret ")):
            continue
        m = re.match(r"^(%\d+)\s*=\s*alloca ptr", ln)
        if m:
            env[m.group(1)] = ("alloca", m.group(1))
            continue
        m = re.match(r"^store ptr (%\d+), ptr (%\d+)", ln)
        if m:
            alloca_store[m.group(2)] = env[m.group(1)]
            continue
        m = re.match(r"^(%\d+)\s*=\s*load ptr, ptr (%\d+)", ln)
        if m:
            env[m.group(1)] = alloca_store[m.group(2)]
            continue
        m = re.match(r"^(%\d+)\s*=\s*getelementptr inbounds i8, ptr (%\d+), i64 (\d+)", ln)
        if m:
            base_kind, base_off = env[m.group(2)]
            assert base_kind == "arg_ptr"
            env[m.group(1)] = ("char_ptr", base_off + int(m.group(3)))
            continue
        m = re.match(r"^(%\d+)\s*=\s*load i8, ptr (%\d+)", ln)
        if m:
            kind, idx = env[m.group(2)]
            assert kind == "char_ptr"
            env[m.group(1)] = chars[idx]
            continue
        m = re.match(r"^(%\d+)\s*=\s*sext i8 (%\d+) to i32", ln)
        if m:
            env[m.group(1)] = env[m.group(2)]
            continue
        m = re.match(r"^(%\d+)\s*=\s*(add|sub|mul) nsw i32 (%\d+|-?\d+), (%\d+|-?\d+)", ln)
        if m:
            dst, op, a, b = m.group(1), m.group(2), resolve_val(m.group(3)), resolve_val(m.group(4))
            env[dst] = (a + b) if op == "add" else ((a - b) if op == "sub" else (a * b))
            continue
        m = re.match(r"^(%\d+)\s*=\s*call i32 @strncmp\(ptr noundef (%\d+), ptr noundef @\.str, i64 noundef (\d+)\)", ln)
        if m:
            n = int(m.group(3))
            env[m.group(1)] = ("strncmp", n)
            continue
        m = re.match(r"^(%\d+)\s*=\s*icmp eq i32 (%\d+|-?\d+), (%\d+|-?\d+)", ln)
        if m:
            a, b = resolve_val(m.group(2)), resolve_val(m.group(3))
            if isinstance(a, tuple) and a[0] == "strncmp" and b == 0:
                for i in range(a[1]):
                    s.add(chars[i] == ord(prefix_str[i]))
            else:
                s.add(a == b)
            constraint_count += 1
            continue

    assert s.check() == z3.sat, "約束無解！"
    model = s.model()
    flag = "".join(chr(model[c].as_long()) for c in chars)

    # 驗證全域唯一性
    s.add(z3.Or([chars[i] != ord(flag[i]) for i in range(flag_len)]))
    assert s.check() == z3.unsat, "存在多組解！"
    return flag, flag_len, constraint_count


def interpret_ir(candidate: str, prefix_str: str, lines: list[str]) -> int:
    """純 Python LLVM IR SSA 基本塊直譯器，直接執行 @checker_i_hardly_know_her 驗證輸入。"""
    buf = candidate.encode("ascii") + b"\x00" * 64
    blocks: dict[str, list[str]] = {"1": []}
    cur = "1"
    for ln in lines:
        m_lbl = re.match(r"^(\d+):", ln)
        if m_lbl:
            cur = m_lbl.group(1)
            blocks[cur] = []
        else:
            blocks[cur].append(ln)

    env: dict[str, object] = {"%0": 0}
    mem_ptr: dict[str, int] = {}
    prev_blk, cur_blk = None, "1"

    def val(tok: str) -> int:
        return int(env[tok]) if tok.startswith("%") else int(tok)

    while True:
        for ln in blocks[cur_blk]:
            if m := re.match(r"^(%\d+)\s*=\s*alloca ptr", ln):
                env[m.group(1)] = m.group(1)
            elif m := re.match(r"^store ptr (%\d+), ptr (%\d+)", ln):
                mem_ptr[m.group(2)] = int(env[m.group(1)])
            elif m := re.match(r"^(%\d+)\s*=\s*load ptr, ptr (%\d+)", ln):
                env[m.group(1)] = mem_ptr[m.group(2)]
            elif m := re.match(r"^(%\d+)\s*=\s*getelementptr inbounds i8, ptr (%\d+), i64 (\d+)", ln):
                env[m.group(1)] = int(env[m.group(2)]) + int(m.group(3))
            elif m := re.match(r"^(%\d+)\s*=\s*load i8, ptr (%\d+)", ln):
                byte_v = buf[int(env[m.group(2)])]
                env[m.group(1)] = byte_v - 256 if byte_v >= 128 else byte_v
            elif m := re.match(r"^(%\d+)\s*=\s*sext i8 (%\d+) to i32", ln):
                env[m.group(1)] = int(env[m.group(2)])
            elif m := re.match(r"^(%\d+)\s*=\s*(add|sub|mul) nsw i32 (%\d+|-?\d+), (%\d+|-?\d+)", ln):
                a, b = val(m.group(3)), val(m.group(4))
                env[m.group(1)] = (a + b) if m.group(2) == "add" else ((a - b) if m.group(2) == "sub" else (a * b))
            elif m := re.match(r"^(%\d+)\s*=\s*call i32 @strncmp\(ptr noundef (%\d+), ptr noundef @\.str, i64 noundef (\d+)\)", ln):
                off, n = int(env[m.group(2)]), int(m.group(3))
                env[m.group(1)] = 0 if buf[off : off + n] == prefix_str.encode()[:n] else 1
            elif m := re.match(r"^(%\d+)\s*=\s*icmp eq i32 (%\d+|-?\d+), (%\d+|-?\d+)", ln):
                env[m.group(1)] = 1 if val(m.group(2)) == val(m.group(3)) else 0
            elif m := re.match(r"^br i1 (%\d+), label %(\d+), label %(\d+)", ln):
                nxt = m.group(2) if val(m.group(1)) else m.group(3)
                prev_blk, cur_blk = cur_blk, nxt
                break
            elif m := re.match(r"^br label %(\d+)", ln):
                prev_blk, cur_blk = cur_blk, m.group(1)
                break
            elif m := re.match(r"^(%\d+)\s*=\s*phi i1 (.+)", ln):
                pairs = re.findall(r"\[\s*(true|false|%\d+),\s*%(\d+)\s*\]", m.group(2))
                chosen = dict((lbl, v) for v, lbl in pairs)[prev_blk]
                env[m.group(1)] = 1 if chosen == "true" else (0 if chosen == "false" else val(chosen))
            elif m := re.match(r"^(%\d+)\s*=\s*zext i1 (%\d+) to i32", ln):
                env[m.group(1)] = val(m.group(2))
            elif m := re.match(r"^ret i32 (%\d+)", ln):
                return val(m.group(1))


def main() -> None:
    ir_text = zlib.decompress(base64.b64decode(CHECKER_LL_ZLIB_B64)).decode("utf-8")
    prefix_str, lines = extract_checker_body(ir_text)

    # 1. 自動 SSA 提升至 z3 求解並驗證全域唯一性
    flag, flag_len, n_constraints = lift_ir_to_z3(prefix_str, lines)

    # 2. 直接以 LLVM IR 直譯器執行正反例驗證
    res_ok = interpret_ir(flag, prefix_str, lines)
    res_bad_char = interpret_ir(flag[:-2] + "X}", prefix_str, lines)
    res_bad_prefix = interpret_ir("wrong{" + flag[6:], prefix_str, lines)

    assert res_ok == 1, f"正例應回傳 1，實際 {res_ok}"
    assert res_bad_char == 0, f"改字元反例應回傳 0，實際 {res_bad_char}"
    assert res_bad_prefix == 0, f"錯前綴反例應回傳 0，實際 {res_bad_prefix}"

    print(f"[+] 解析 LLVM IR @checker_i_hardly_know_her: 長度 {flag_len} bytes，共提取 {n_constraints} 條基本塊約束")
    print(f"[+] Recovered Flag (z3 唯一解): {flag}")
    print(f"[+] LLVM IR 直譯器驗證        : 正例 -> {res_ok} (You win!!), 改字元 -> {res_bad_char}, 錯前綴 -> {res_bad_prefix}")
    print("[+] 全部驗證 100% 通過！")


if __name__ == "__main__":
    main()
