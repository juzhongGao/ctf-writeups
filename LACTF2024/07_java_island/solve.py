#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Solver & FSM Verifier for: [LA CTF 2024] java-island (game.jar)
Target SHA-256 (game.jar):         6967b0055c7c3a14ae555f800b96da5bdbe8bdda92151b812fb57a1f79b51974
Target SHA-256 (JavaIsland.class): f4cb0efb476dd0edbe63806d395acb44d567bf759e74a6a983022dd1c386c08b

說明：
- 本腳本內嵌自 JavaIsland.class 位元組碼提取的目標 SHA-256 雜湊常數與完整有限狀態機（FSM），
  無需原始 game.jar 即可 100% 獨立求解與驗證。
- 原賽事伺服器 chall.lac.tf:31151 已下線；若需向自架或相容伺服器送出解題序列，可加 --send host:port。
"""

from __future__ import annotations

import argparse
from collections import deque
from dataclasses import dataclass
import hashlib
import itertools
import socket


# ── 1. 提取自 JavaIsland.class transitionState(int) 位元組碼 @ 247..436 的有號 byte[32] ──
TARGET_SHA256_SIGNED: tuple[int, ...] = (
    69, 70, -81, -117, -10, 109, 15, 29,
    19, 113, 61, -123, -39, 82, -11, -34,
    104, -98, -111, 9, 43, 35, -19, 22,
    52, -55, -124, -45, -72, -23, 96, -77,
)
TARGET_SHA256: bytes = bytes(b & 0xFF for b in TARGET_SHA256_SIGNED)
EXPLOIT_LENGTH = 8


# ── 2. 完整 JavaIsland 有限狀態機正向模擬（對齊 transitionState + updateGame） ──
@dataclass(frozen=True)
class GameSnapshot:
    state: int
    prev_state: int
    has_glove: bool
    exploit: str
    exited: bool
    history: str


def step_fsm(snap: GameSnapshot, click: int) -> GameSnapshot:
    """精確模擬 JavaIsland.transitionState(click) 與隨後呼叫的 updateGame() 副作用。"""
    if snap.exited:
        return snap
    if click not in (0, 1):
        raise ValueError(f"無效按鈕輸入: {click}")

    new_history = snap.history + str(click)
    prev_state = snap.state
    state = snap.state
    has_glove = snap.has_glove
    exploit = snap.exploit
    exited = False

    if state == 0:
        state = 1 if click == 0 else 2
    elif state == 1:
        if has_glove:
            exited = True
        else:
            state = 4 if click == 0 else 0
    elif state == 2:
        state = 3 if click == 0 else 0
    elif state == 3:
        if not has_glove:
            exited = True
        else:
            state = 5
    elif state == 4:
        exploit += "d" if click == 0 else "p"
        if len(exploit) == EXPLOIT_LENGTH:
            digest = hashlib.sha256(exploit.encode("utf-8")).digest()
            if digest == TARGET_SHA256:
                state = 6
                has_glove = True  # updateGame() case 6 設定 hasGlove = true
            else:
                state = 7
        return GameSnapshot(state, prev_state, has_glove, exploit, exited, new_history)
    elif state in (5, 7):
        exited = True
    elif state == 6:
        state = 0 if click == 0 else 1
    else:
        raise ValueError(f"未知狀態: {state}")

    return GameSnapshot(state, prev_state, has_glove, exploit, exited, new_history)


def forward_simulate(history_str: str) -> GameSnapshot:
    """從初始狀態依序重播按鈕序列，回傳最終狀態快照。"""
    snap = GameSnapshot(
        state=0,
        prev_state=0,
        has_glove=False,
        exploit="",
        exited=False,
        history="",
    )
    for ch in history_str:
        snap = step_fsm(snap, int(ch))
    return snap


# ── 3. 逆向求解：枚舉 2^8 SHA-256 原像 + BFS 搜尋所有最短通關點擊序列 ──
def solve_exploit() -> str:
    """窮舉 {'d', 'p'}^8（共 256 種組合），找出唯一符合 TARGET_SHA256 的 exploit 字串。"""
    matches = [
        "".join(bits)
        for bits in itertools.product("dp", repeat=EXPLOIT_LENGTH)
        if hashlib.sha256("".join(bits).encode("utf-8")).digest() == TARGET_SHA256
    ]
    assert len(matches) == 1, f"預期唯一解，實際找到 {len(matches)} 個: {matches}"
    return matches[0]


def find_shortest_winning_histories() -> list[str]:
    """對 (state, has_glove, exploit) 狀態空間做 BFS，找出所有抵達 state=5 的最短按鈕序列。"""
    init = GameSnapshot(0, 0, False, "", False, "")
    queue: deque[GameSnapshot] = deque([init])
    best_dist: dict[tuple[int, bool, str], int] = {(0, False, ""): 0}
    winners: list[str] = []
    min_len: int | None = None

    while queue:
        cur = queue.popleft()
        if min_len is not None and len(cur.history) > min_len:
            break
        if cur.state == 5:
            min_len = len(cur.history)
            winners.append(cur.history)
            continue

        for click in (0, 1):
            nxt = step_fsm(cur, click)
            if nxt.exited:
                continue
            key = (nxt.state, nxt.has_glove, nxt.exploit)
            nxt_len = len(nxt.history)
            if key not in best_dist or (nxt.state == 5 and (min_len is None or nxt_len <= min_len)):
                best_dist.setdefault(key, nxt_len)
                queue.append(nxt)

    assert winners, "未找到任何通關路徑"
    return sorted(winners)


def send_to_server(host: str, port: int, history_str: str) -> str:
    """依 JavaIsland.updateGame() case 5 協定將 history 送至遠端伺服器並讀取回應。"""
    with socket.create_connection((host, port), timeout=10) as sock:
        sock.sendall((history_str + "\n").encode("utf-8"))
        data = b""
        while not data.endswith(b"\n"):
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
    return data.decode("utf-8", errors="replace").strip()


def run_self_checks(exploit: str, histories: list[str]) -> None:
    """離線驗證正向與反向分支（手套保護、毒氣陷阱、防火牆封鎖）。"""
    # 1. 所有最短通關序列皆須精準抵達 state=5（觸發 Socket 回報）
    for hist in histories:
        res = forward_simulate(hist)
        assert res.state == 5 and not res.exited, f"序列 {hist} 未抵達 state=5: {res}"
        assert res.has_glove and res.exploit == exploit

    # 2. 負例測試：未戴手套直接拉拉桿 (0->2->3->exit)
    bad_spider = forward_simulate("100")
    assert bad_spider.exited and bad_spider.state == 3 and not bad_spider.has_glove

    # 3. 負例測試：戴手套後調查出風口 (6->1->exit 毒氣死亡)
    exploit_clicks = "".join("0" if c == "d" else "1" for c in exploit)
    bad_gas = forward_simulate("00" + exploit_clicks + "10")
    assert bad_gas.exited and bad_gas.state == 1 and bad_gas.has_glove

    # 4. 負例測試：錯誤的 exploit 序列 (4->7 防火牆封鎖)
    bad_fw = forward_simulate("00" + "00000000")
    assert bad_fw.state == 7 and not bad_fw.has_glove


def main() -> None:
    parser = argparse.ArgumentParser(description="LA CTF 2024 java-island 離線求解與 FSM 驗證")
    parser.add_argument(
        "--send",
        metavar="HOST:PORT",
        help="選用：連線指定伺服器（原題為 chall.lac.tf:31151）送出通關序列",
    )
    args = parser.parse_args()

    exploit = solve_exploit()
    exploit_clicks = "".join("0" if c == "d" else "1" for c in exploit)
    histories = find_shortest_winning_histories()
    run_self_checks(exploit, histories)

    print(f"[+] Target SHA-256 : {TARGET_SHA256.hex()}")
    print(f"[+] Unique exploit : {exploit} (clicks: {exploit_clicks})")
    print(f"[+] Shortest paths : len={len(histories[0])}, count={len(histories)}")
    for idx, h in enumerate(histories, 1):
        print(f"    [{idx}] {h}")
    print("[+] FSM forward & negative-branch self-checks passed!")

    if args.send:
        host, port_s = args.send.rsplit(":", 1)
        resp = send_to_server(host, int(port_s), histories[0])
        print(f"[+] Server response: {resp}")


if __name__ == "__main__":
    main()
