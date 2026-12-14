#!/usr/bin/env python3
"""
LA CTF 2026 - starless_c 獨立離線求解與 Unicorn 自修改程式碼驗證腳本

核心原理：
1. starless_c 為無 section header 的靜態連結 Linux x86-64 ELF，透過 58 個 PT_LOAD 區段
   在虛擬位址 0x67670000..0x676a7000 建立 7×8 頁記憶體推箱子（Sokoban）迷宮：
   - 未映射頁（FileSz=0）為牆壁，讀寫或跳入立即觸發 SIGSEGV。
   - RWX 映射頁（FileSz=0x1000）為空地，頁首 +0x00 為 31 c0 88 00（空）或 90 90 90 90（箱子）。
   - 玩家輸入 w/a/s/d 移動時，若前方頁首為 0x90，透過自修改程式碼將前方頁首還原為 31 c0 88 00
     並把 0x90909090 寫入前前方頁首，實作推箱子。
2. 按下 f 鍵會跳至第一個目標頁 0x6767a000 (+0x00)。若全部 5 個目標頁 (1,2)→(2,2)→(3,2)→
   (4,1)→(4,2) 均壓有箱子，執行流將滑過 5 段 4-byte NOP sled 與頁首 +0x04 的串接跳躍，
   最終進入勝利頁 0x42069000 執行 open("flag.txt", 0) + sendfile(1, fd, 0, 0x100)。
3. 本腳本內嵌壓縮後的 25 個有效記憶體頁，先以 BFS 求得全域最短 146 字元通關序列，
   再以 Unicorn Engine x86-64 真實模擬整個自修改程式碼執行檔驗證正例與反例。
"""

import base64
from collections import deque
import json
import time
import zlib
from unicorn import (
    Uc,
    UC_ARCH_X86,
    UC_MODE_64,
    UC_HOOK_INSN,
    UC_PROT_READ,
    UC_PROT_WRITE,
    UC_PROT_EXEC,
)
from unicorn.x86_const import (
    UC_X86_INS_SYSCALL,
    UC_X86_REG_RAX,
    UC_X86_REG_RDI,
    UC_X86_REG_RSI,
    UC_X86_REG_RDX,
    UC_X86_REG_RIP,
    UC_X86_REG_RSP,
)

ENTRYPOINT = 0x13370000

# 25 個有效 PT_LOAD 區段（zlib + base64）；其餘 33 個牆壁頁故意留空不映射
EMBEDDED_SEGMENTS_ZLIB_B64 = (
    "eNrtWdtuo0gQ/ZUorzMSd9OsNA80mItjO8YeG8NqH7gk4AB2FAeDWe2/b3Uzs5uNWSZ5NpEimc7p"
    "rqqTOofu9u9/3p6C299uOFkQFZGXefbrze1x1zzAmMgqI3h6zIPkCI8yfI6DV4K+nUWard7vhVAS"
    "gmbWzGaRWjPsbiK9HLAKP3rl3uGn6i6+r1AsON7CmrOzpk7jsYh8a/m8ML1FahOkWld2ou4q98sj"
    "wzCLCebGs8g4WvDQWOpO1SY4eGGYE/N83MKYeDT2AoIAZyde6hb2DeafNRx3ylSqOvInMKZNsaef"
    "GAahzFo7dbU5yzCd5m1nRjiHhy95Q8Z21SbVYd7P2OuKrP8j9pp9hIfnjQpj97n+yMjM7V9fb96w"
    "hmSZQ+KnWHuEaNfFGvOeNYVVFIn/EGvZRHMy0mtXxhpz2WsKhzhR/DhrdGV9dk2sCR2ssRKSRgNr"
    "Pazp7xTKsbLMjwTh/1mT3rC2mqa5bfpHz41KLcd2aS4b21qe4PewHu/E2EzTWMNH3zUcwB78Fa68"
    "7fJgGwSbnkJhnk93eE2wD67C0bnmnGDT2EwSv1DOLbaWbFMpyXyCjYp1EmxnSchLgE2S74UikJj+"
    "hmDjPDrj1OdRSbHwOSycJDJpDmm4zxJvn7MUq1VJaCoN5PhKsLaZQ/44jYQlwT6H7jqhNRgtNnDF"
    "xFthlmADa3YkOXn8hmBfPVeSyFyKtSa5bUEekCfBQgyB1BmYFHto6/RPYctDHmxtkh9d1+ehNtMg"
    "PNLaPB5yNus8JPxaNuQgsSHURPOFmgkPfkFrwxA/j/bzU5hroupAH00R7d6VvS/KknbnArsHFbBF"
    "aBr76X4pxgZgE/jLGLq9sXjo9En9khwI+FSNaUezmTkCAHxERklaC8aYChnv9SagEf+5N6J+Zd7+"
    "1OFSYO4y/3HWrtClTozwljWB5wWZk3o2X+9M6jVw5y/TXXanUsFtMtscJz6fU9F7vFJGfJ752wkV"
    "Z0zNBgRMsQoXmmAeRb6n2CIvve1Eak0qubM19bABAbdYWLOoU/8sPlPRn3ETm/kx1HAr5P2GtU3j"
    "GHEEy+WxaVSBqZzpum5EDQ3MhWLvjCUxy6I1iDbmNDlQMyEmFJOY5qRdl+BAzDQHMm8LuYORracJ"
    "/lfE2N49BKOUahcZK3txtMdPVqXO8Lye2zvHyerMybRqJeqtcUx/GscsnuAySVrzWO/0WtOfNQ9V"
    "G2LwGpb8rVNqCck7bcBsdTC6+5DWCOYnLNOoqHNa4zaDvBHJnWBLX8PUvGKCtcDMCwX48VvuwPCi"
    "Hc7C1lzPsbUB8+da0za9H/X7J8oHxIngfwhmTE2Qmj0PcYwOE8yjto4wQW8MboGdb9/eyxL29/Jo"
    "kGWPLJv/ypKyJrEKxw9brh7Wth2vAJ7nRXZgrbfXLlmTJRGhQaG9R8lLhcqcoAzbjf5DUcdlj8AO"
    "vfaLre3FZQ8SWeEzF4vX2GtVx85DGKGBtf7LngtfQ0gRh2NUL2vfO65jJYllB1/rZ63jOlZkxYG1"
    "PtbkjncokoThRPWLs0GHQhWOFQfWelhbdPUaxw/v0F7Wwq79mihyo+Erzd4T1aVCZUVCg0L73wZk"
    "v/bH3zrIoYc="
)

# 7×8 頁記憶體迷宮地圖（# 牆壁、. 空地、@ 玩家起點、$ 箱子、G 目標頁、* 初始已在目標的箱子）
GRID = [
    "########",
    "#@G#####",
    "#.G...##",
    "#$*.$$##",
    "#GG#$..#",
    "#......#",
    "########",
]


def solve_sokoban_bfs() -> tuple[str, int]:
    """以廣度優先搜尋（BFS）求得 5-box Sokoban 的全域最短通關序列（含結尾 'f'）。"""
    walls = set()
    goals = set()
    boxes = []
    start = None

    for r, row in enumerate(GRID):
        for c, ch in enumerate(row):
            if ch == "#":
                walls.add((r, c))
            elif ch == "@":
                start = (r, c)
            elif ch == "G":
                goals.add((r, c))
            elif ch == "$":
                boxes.append((r, c))
            elif ch == "*":
                boxes.append((r, c))
                goals.add((r, c))

    goals_fs = frozenset(goals)
    init_state = (start, frozenset(boxes))
    queue = deque([(init_state, "")])
    visited = {init_state}
    dirs = [("w", -1, 0), ("s", 1, 0), ("a", 0, -1), ("d", 0, 1)]

    while queue:
        ((pr, pc), bset), path = queue.popleft()
        if bset == goals_fs:
            return path + "f", len(visited)

        for key, dr, dc in dirs:
            nr, nc = pr + dr, pc + dc
            if (nr, nc) in walls:
                continue
            if (nr, nc) in bset:
                nnr, nnc = nr + dr, nc + dc
                # 不可把箱子推入牆壁或重疊到另一箱子（重疊會導致自修改覆寫吞掉箱子）
                if (nnr, nnc) in walls or (nnr, nnc) in bset:
                    continue
                nbset = (bset - {(nr, nc)}) | {(nnr, nnc)}
                nxt = ((nr, nc), nbset)
            else:
                nxt = ((nr, nc), bset)

            if nxt not in visited:
                visited.add(nxt)
                queue.append((nxt, path + key))

    raise RuntimeError("無法求得推箱子解法！")


def simulate_unicorn(stdin_bytes: bytes) -> dict:
    """以 Unicorn Engine x86-64 載入原始 25 個記憶體頁並執行完整自修改程式碼模擬。"""
    segs = json.loads(zlib.decompress(base64.b64decode(EMBEDDED_SEGMENTS_ZLIB_B64)).decode("utf-8"))
    mu = Uc(UC_ARCH_X86, UC_MODE_64)

    for seg in segs:
        perms = 0
        if seg["flags"] & 4:
            perms |= UC_PROT_READ
        if seg["flags"] & 2:
            perms |= UC_PROT_WRITE
        if seg["flags"] & 1:
            perms |= UC_PROT_EXEC
        mu.mem_map(seg["va"], seg["size"], perms)
        mu.mem_write(seg["va"], base64.b64decode(seg["data"]))

    stack_base = 0x7FFF0000
    mu.mem_map(stack_base, 0x10000, UC_PROT_READ | UC_PROT_WRITE)
    mu.reg_write(UC_X86_REG_RSP, stack_base + 0x8000)

    state = {
        "pos": 0,
        "stdout": bytearray(),
        "opened": [],
        "sent_flag": False,
        "exited": False,
        "fault": None,
    }

    def hook_syscall(uc, _user_data):
        nr = uc.reg_read(UC_X86_REG_RAX)
        rdi = uc.reg_read(UC_X86_REG_RDI)
        rsi = uc.reg_read(UC_X86_REG_RSI)
        rdx = uc.reg_read(UC_X86_REG_RDX)

        if nr == 0:  # read(0, buf, count)
            if state["pos"] < len(stdin_bytes):
                chunk = stdin_bytes[state["pos"] : state["pos"] + rdx]
                state["pos"] += len(chunk)
                uc.mem_write(rsi, chunk)
                uc.reg_write(UC_X86_REG_RAX, len(chunk))
            else:
                uc.reg_write(UC_X86_REG_RAX, 0)
        elif nr == 1:  # write(1, buf, count)
            data = bytes(uc.mem_read(rsi, rdx))
            state["stdout"].extend(data)
            uc.reg_write(UC_X86_REG_RAX, len(data))
        elif nr == 2:  # open(path, flags)
            path = bytes(uc.mem_read(rdi, 64)).split(b"\x00", 1)[0].decode("ascii", errors="replace")
            state["opened"].append(path)
            uc.reg_write(UC_X86_REG_RAX, 3)
        elif nr == 13:  # rt_sigaction
            uc.reg_write(UC_X86_REG_RAX, 0)
        elif nr == 40:  # sendfile(1, in_fd, offset, count)
            if rsi == 3:
                state["sent_flag"] = True
                state["stdout"].extend(b"lactf{<remote_flag_txt_content>}\n")
            uc.reg_write(UC_X86_REG_RAX, 33)
        elif nr == 60:  # exit(code)
            state["exited"] = True
            uc.emu_stop()
        else:
            raise RuntimeError(f"未預期的系統呼叫編號: {nr}")

    mu.hook_add(UC_HOOK_INSN, hook_syscall, None, 1, 0, UC_X86_INS_SYSCALL)
    try:
        mu.emu_start(ENTRYPOINT, 0, count=200000)
    except Exception as exc:
        state["fault"] = f"{exc} @ RIP=0x{mu.reg_read(UC_X86_REG_RIP):x}"
    return state


def main():
    t0 = time.perf_counter()
    payload, visited = solve_sokoban_bfs()
    dt = time.perf_counter() - t0
    print(f"[*] BFS 搜尋完成：探索 {visited:,} 個狀態（耗時 {dt:.2f}s）")
    print(f"[+] 最短通關指令序列（{len(payload)} 字元）：\n    {payload}")

    # 正向 Unicorn 實機模擬驗證
    res_ok = simulate_unicorn(payload.encode("ascii"))
    print(f"\n[*] Unicorn 正向模擬：opened={res_ok['opened']}, sent_flag={res_ok['sent_flag']}, exited={res_ok['exited']}, fault={res_ok['fault']}")
    print("[*] 程式輸出：\n" + res_ok["stdout"].decode("ascii", errors="replace").strip())

    # 反例 Unicorn 模擬驗證（直接按 f 未推箱子應於 0x6767a002 觸發 SIGSEGV）
    res_bad = simulate_unicorn(b"f")
    print(f"\n[*] Unicorn 反例模擬（直接輸入 'f'）：opened={res_bad['opened']}, fault={res_bad['fault']}")

    assert res_ok["opened"] == ["flag.txt"] and res_ok["sent_flag"] and res_ok["exited"] and res_ok["fault"] is None
    assert not res_bad["sent_flag"] and res_bad["fault"] is not None and "0x6767a002" in res_bad["fault"]
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
