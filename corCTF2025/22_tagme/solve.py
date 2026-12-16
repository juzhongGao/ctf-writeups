#!/usr/bin/env python3
"""
corCTF 2025 - tagme 獨立離線求解與 Unicorn x86-64 實機驗證腳本

核心原理：
1. tagme 為 64 位元 PIE Linux ELF，內部實作一套 10 條規則的 2-Tag System（環狀佇列容量
   0x11f8 = 4600）。其中會停機的輸入印出 "Rejected: Boring"，唯有讓佇列塞滿（tail == head）
   才會呼叫 0x123b 印出 "Accepted: Interesting" 並 exit(0)。
2. 10 條規則中，扣除會產生表外非法字元（q/g/t/o/r/l）的 7 條干擾規則，核心有效規則為：
     'a' -> 'ns',  'n' -> 'a',  's' -> 'aaa'
   這正是經典的 3-symbol Collatz (3n+1) 2-Tag System（De Mol 2008）。
3. main (0x1505) 限制輸入格式為 corctf{<inner>}\n，其中 1 <= len(inner) <= 30，且要求：
   - 偶數索引 i % 2 == 0：c <= 'l' 且 c != 'c'（須取 'a' 以避免展開出非法字元）
   - 奇數索引 i % 6 ∈ {1, 3}：c > 'k' 且 c != 's'（有效字母表取 'n' 或 'p'）
   - 奇數索引 i % 6 == 5：c > 'p'（有效字母表必取 's'）
4. 當長度 L = 27 時，首輪消耗奇數位置後正好進入經典 Collatz(27) 高峰軌道（峰值 9,232），
   於第 28,370 步撞破 4,600 環狀佇列上限，觸發 Accepted: Interesting！
   對應自然可讀旗標為 corctf{ananasananasananasananasana}。
"""

import base64
import json
import struct
import zlib
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE, UC_PROT_ALL
from unicorn.x86_const import (
    UC_X86_REG_RAX,
    UC_X86_REG_RDI,
    UC_X86_REG_RDX,
    UC_X86_REG_RSI,
    UC_X86_REG_RSP,
)

CAP = 0x11F8
RULES = {
    "a": "ns",
    "b": "jjj",
    "n": "a",
    "d": "q",
    "p": "cor",
    "f": "gg",
    "s": "aaa",
    "e": "tt",
    "j": "gg",
    "c": "flag",
}

# 內嵌壓縮後的 tagme ELF 載入區段與重定位資訊（zlib + base64）
EMBEDDED_TAGME_ZLIB_B64 = (
    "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"
)


def simulate_tag_system(inner: str) -> tuple[str, int, int]:
    """精確模擬 tagme 的環狀佇列 2-Tag System（容量 0x11f8 = 4600）。"""
    buf = bytearray(CAP)
    head = 0
    tail = 0

    def enqueue(ch: str) -> bool:
        nonlocal tail
        buf[tail] = ord(ch)
        tail = (tail + 1) % CAP
        return tail == head

    def dequeue() -> str:
        nonlocal head
        ch = chr(buf[head])
        head = (head + 1) % CAP
        return ch

    for ch in inner:
        if enqueue(ch):
            return ("ACCEPTED", 0, CAP)

    steps = 0
    peak = len(inner)
    while True:
        if head == tail:
            return ("HALT", steps, peak)
        c1 = dequeue()
        if c1 not in RULES:
            return ("BIZZARE", steps, peak)
        if head == tail:
            return ("HALT", steps, peak)
        c2 = dequeue()
        if c2 not in RULES:
            return ("BIZZARRE", steps, peak)
        for ch in RULES[c1]:
            if enqueue(ch):
                return ("ACCEPTED", steps + 1, CAP)
        steps += 1
        cur = (tail - head) % CAP
        if cur > peak:
            peak = cur


def build_ananas_candidate(length: int) -> str:
    """依 main 的奇偶與 mod 6 規則構造長度為 length 的合法輸入（偶數 'a'、奇數 'n'/'s'）。"""
    return "".join("a" if i % 2 == 0 else ("s" if i % 6 == 5 else "n") for i in range(length))


def run_tagme_unicorn(line_bytes: bytes) -> dict:
    """使用 Unicorn Engine x86-64 載入原始 tagme 機器碼並實際執行 main (0x1505)。"""
    bundle = json.loads(zlib.decompress(base64.b64decode(EMBEDDED_TAGME_ZLIB_B64)).decode("utf-8"))
    base = 0x400000
    stack = 0x7FFF0000
    heap = 0x500000
    stub = 0x600000

    mu = Uc(UC_ARCH_X86, UC_MODE_64)
    mu.mem_map(0x0, 0x1000, UC_PROT_ALL)      # 模擬 fs:0x28 stack canary 頁
    mu.mem_map(base, 0x10000, UC_PROT_ALL)
    mu.mem_map(stack, 0x10000, UC_PROT_ALL)
    mu.mem_map(heap, 0x10000, UC_PROT_ALL)
    mu.mem_map(stub, 0x1000, UC_PROT_ALL)

    for seg in bundle["segs"]:
        mu.mem_write(base + seg["va"], base64.b64decode(seg["data"]))
    for addr, addend in bundle["rel"]:
        mu.mem_write(base + addr, struct.pack("<Q", base + addend))

    stub_map = {}
    cur_stub = stub
    for addr, name in bundle["plt"]:
        mu.mem_write(base + addr, struct.pack("<Q", cur_stub))
        mu.mem_write(cur_stub, b"\xc3")  # ret
        stub_map[cur_stub] = name
        cur_stub += 16

    mu.reg_write(UC_X86_REG_RSP, stack + 0x8000)
    result = {"output": [], "exit_code": None}

    def read_cstr(uc, ptr: int) -> str:
        return bytes(uc.mem_read(ptr, 128)).split(b"\x00", 1)[0].decode("ascii", errors="replace")

    def hook_stub(uc, addr, _size, _ud):
        fn = stub_map.get(addr)
        if not fn:
            return
        rdi = uc.reg_read(UC_X86_REG_RDI)
        rsi = uc.reg_read(UC_X86_REG_RSI)
        rdx = uc.reg_read(UC_X86_REG_RDX)

        if fn == "puts":
            result["output"].append(read_cstr(uc, rdi))
            uc.reg_write(UC_X86_REG_RAX, 0)
        elif fn == "printf":
            fmt = read_cstr(uc, rdi)
            arg = read_cstr(uc, rsi)
            result["output"].append(fmt.replace("%s", arg).rstrip("\n"))
            uc.reg_write(UC_X86_REG_RAX, 0)
        elif fn == "getline":
            buf_ptr = heap + 0x100
            uc.mem_write(buf_ptr, line_bytes + b"\x00")
            uc.mem_write(rdi, struct.pack("<Q", buf_ptr))
            uc.mem_write(rsi, struct.pack("<Q", len(line_bytes) + 1))
            uc.reg_write(UC_X86_REG_RAX, len(line_bytes))
        elif fn == "strncmp":
            s1 = bytes(uc.mem_read(rdi, rdx))
            s2 = bytes(uc.mem_read(rsi, rdx))
            uc.reg_write(UC_X86_REG_RAX, 0 if s1 == s2 else 1)
        elif fn == "strlen":
            s = bytes(uc.mem_read(rdi, 32)).split(b"\x00", 1)[0]
            uc.reg_write(UC_X86_REG_RAX, len(s))
        elif fn == "memset":
            uc.mem_write(rdi, bytes([rsi & 0xFF]) * rdx)
            uc.reg_write(UC_X86_REG_RAX, rdi)
        elif fn == "exit":
            result["exit_code"] = rdi
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, hook_stub, None, stub, stub + 0x1000)
    mu.emu_start(base + 0x1505, 0)
    return result


def main():
    accepted = []
    for length in range(1, 31):
        cand = build_ananas_candidate(length)
        status, steps, peak = simulate_tag_system(cand)
        if status == "ACCEPTED":
            accepted.append((length, cand, steps, peak))
            print(f"[*] 命中發散／溢位長度 L={length}：步數={steps}，峰值={peak}，inner={cand!r}")

    assert len(accepted) == 1 and accepted[0][0] == 27, f"非預期解集: {accepted}"
    flag = f"corctf{{{accepted[0][1]}}}"
    print(f"[+] Flag：{flag}")

    # Unicorn 實機執行原始 tagme ELF 正反例驗證
    res_ok = run_tagme_unicorn((flag + "\n").encode("ascii"))
    res_bad = run_tagme_unicorn(b"corctf{ananas}\n")
    print(f"[*] Unicorn 實機驗證（正確旗標）：exit={res_ok['exit_code']}, output={res_ok['output']}")
    print(f"[*] Unicorn 實機驗證（停機反例）：exit={res_bad['exit_code']}, output={res_bad['output']}")

    assert res_ok["exit_code"] == 0 and any("Accepted" in s and "Interesting" in s for s in res_ok["output"])
    assert res_bad["exit_code"] == 1 and any("Rejected" in s and "Boring" in s for s in res_bad["output"])
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
