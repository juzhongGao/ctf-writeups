#!/usr/bin/env python3
"""
corCTF 2025 - roll-vm 獨立離線求解與迴圈不變量快轉模擬腳本

核心原理：
1. roll_vm 為 19 指令（字元 'a'..'s'）的 4 暫存器滾動式 VM（R[0]=pc, R[1]=A, R[2]=B, R[3]=C）
   搭配 2,048 格 64 位元無號整數堆疊：
   - 'a'（Roll Left）：[R0, R1, R2, R3] = [R1 - 1, R2, R3, old_R0]（結尾 R0 += 1，故跳至 R1）
   - 'b'（Roll Right）：[R0, R1, R2, R3] = [R3, R0, R1, R2]（結尾 R0 += 1，故跳至 old_R3 + 1）
2. program1.txt（2,161 條有效指令）開頭 pc=0..59 構造了一個延遲迴圈：
   每 60 步將 R[1] 遞增 1，計算 q = R[1] // (2^64 - 1)，並以 'a' 跳往 q * 150：
   - 當 1 <= R[1] < 2^64 - 1 時 q = 0，跳回 pc=0 繼續遞增（原機執行需 ~1.1×10^21 步）；
   - 當 R[1] == 2^64 - 1 時 q = 1，跳往 pc=150，隨即透過一連串將 pc 滾入暫存器參與計算的
     控制流混淆區塊，在 1,704 步內直接解碼並輸出旗標後 HALT。
3. 本腳本先由初始狀態實跑前 3 圈驗證迴圈不變量，證明數學等價後快轉至 R[1] = 2^64 - 2，
   完整執行最後一圈與後續 1,704 步，還原並驗證完整旗標。
"""

import base64
import zlib

MASK64 = (1 << 64) - 1

# 原始 program1.txt（2,162 位元組，zlib + base64）
PROGRAM1_ZLIB_B64 = (
    "eNqdVYuS6yAI/VZAxQfga/9/1nZ2uu02ybXXzGhiBA5wBDEqSsmKCdVgRSSer+T1Ntbb7QPmkDlD"
    "UcnK4kypi2oGcTWGUhMP6hPJELhLR3aZ5Wf0ux4lD1hngWIzDhyZQ+89YJs3NHeTv9NfMNdI/67L"
    "DvQ2ZMyUyGMoxHUkHN4ELXusosSSmH1TGynEomyhFYTBlsfyMeY6VX2KurQVSq2rxz6Vq4sZG8so"
    "aTq/PB4tg/eVWoXAIUasVXMBExcIlo/sKAydES1aGbUxEXlJUwEijuH0ORdH05t39ojXQ0zvOTLu"
    "b7/eAvly9MTuht5jPe/6NuzuWLt2paIz98qicyRP/JbHgAqpj+zBchMsgIRipi1AC0zGNHqwSHHN"
    "YOugK4sFUmBdicJuAGpXVECrVHodnalOEfTeRQuexw++XQa/bv66VmkpqmzHvh5LP4lcBOXg1B64"
    "C8Hr0ycb58y4EN3I9jkzX0vHIoK2QsKhpbEufvKOfaj99bl29xjBxuV8F+4XtD5N1MkF2hX6oAL3"
    "/2f1eTi2YvgpyP0UbcG/kPusV/2r2PXpETDK6qfUbbWg1bqCcMfoVqfKqw6tdn5d/jbiCgIbXXgv"
    "3Ksd3gbVQV/hG1mVfxk="
)


def step_vm(code: list[str], R: list[int], stack: list[int], out: bytearray) -> bool:
    """執行單條 roll_vm 指令；若遇到 HALT ('s') 回傳 True。"""
    pc = R[0]
    if not (0 <= pc < len(code)):
        raise RuntimeError(f"無效指令位址 pc={pc}")
    op = code[pc]

    if op == "a":
        old_pc = R[0]
        R[0], R[1], R[2], R[3] = (R[1] - 1) & MASK64, R[2], R[3], old_pc
    elif op == "b":
        R[0], R[1], R[2], R[3] = R[3], R[0], R[1], R[2]
    elif op == "c":
        R[1], R[2] = R[2], R[1]
    elif op == "d":
        R[1], R[3] = R[3], R[1]
    elif op == "e":
        R[1] = R[2]
    elif op == "f":
        R[1] = (R[1] + R[2]) & MASK64
    elif op == "g":
        R[1] = (R[1] - R[2]) & MASK64
    elif op == "h":
        R[1] = (R[1] * R[2]) & MASK64
    elif op == "i":
        R[1] = R[1] // R[2]
    elif op == "j":
        R[1] = R[1] % R[2]
    elif op == "k":
        R[1] = 0
    elif op == "l":
        R[1] = (R[1] + 1) & MASK64
    elif op == "m":
        R[1] = (R[1] - 1) & MASK64
    elif op == "n":
        stack.append(R[1])
    elif op == "o":
        R[1] = stack.pop()
    elif op == "p":
        R[1] = MASK64  # 本程式不讀取 stdin
    elif op == "q":
        out.append(R[1] & 0xFF)
    elif op == "r":
        pass
    elif op == "s":
        return True

    R[0] = (R[0] + 1) & MASK64
    return False


def main():
    prog = zlib.decompress(base64.b64decode(PROGRAM1_ZLIB_B64)).decode("ascii")
    code = [ch for ch in prog if 0x61 <= ord(ch) <= 0x73]
    print(f"[*] 載入 program1.txt，共 {len(code)} 條有效 roll_vm 指令")

    # 1. 驗證 pc=0..59 延遲迴圈的數學不變量（實跑前 3 圈 = 180 步）
    R = [0, 0, 0, 0]
    stack: list[int] = []
    out = bytearray()
    for k in range(1, 4):
        for _ in range(60):
            assert not step_vm(code, R, stack, out)
        # 第 1 圈結束時 R=[0, 1, 0, 59]，第 2 圈起 R2 變成 59（來自上一圈的 R3），
        # 但第 1 條指令起就會覆寫 R2 與 R3，故每圈結尾皆回到 pc=0、R1=k、stack=[]
        assert R[0] == 0 and R[1] == k and R[3] == 59 and stack == [], f"迴圈不變量不符: R={R}"
    print(f"[*] 延遲迴圈不變量驗證通過（前 3 圈每 60 步回到 pc=0、R1 遞增 1、R3=59、stack=[]）")

    # 2. 數學等價快轉至第 2^64 - 2 圈結束狀態，自然執行最後 1 圈跳至 pc=150 並跑至 HALT
    R = [0, MASK64 - 1, 59, 59]
    stack = []
    out = bytearray()
    steps = 0
    while steps < 100000:
        steps += 1
        if step_vm(code, R, stack, out):
            break

    flag = out.decode("ascii").strip()
    print(f"[*] 快轉後自然執行 {steps} 步並於 pc={R[0]} 正常 HALT")
    print(f"[+] Flag：{flag}")
    assert flag == "corctf{lfg_i_L0V3_cNtrl_fl0W}", f"非預期輸出: {flag!r}"
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
