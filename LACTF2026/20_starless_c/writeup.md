# [LA CTF 2026] starless_c

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | LA CTF 2026（Reverse Engineering） |
| **檔案格式** | ELF 64-bit LSB executable, x86-64, statically linked, no section header（106,496 位元組） |
| **SHA-256** | `b6a57c4b3ae25cf72081b11cdedf8036ee2a41238745472fc380539bbc6c1641` |
| **保護 / 特徵** | 無 Section Header、58 個 `PT_LOAD` 區段構成 7×8 頁記憶體迷宮、RWX 自修改程式碼（Self-Modifying Code）+ `SIGSEGV` 碰撞偵測 |
| **核心技術** | ELF `PT_LOAD` 頁佈局還原、自修改程式碼推箱子（Sokoban）語意拆解、BFS 全域最短解、Unicorn Engine x86-64 實機模擬驗證 |

---

## 2. 初步偵察與頁佈局分析

雖然執行檔完全移除 Section Header，但透過 `LIEF` 檢視 Program Headers，可立即發現極具特色的 **58 個 `PT_LOAD` 區段**：

- **入口頁** `0x13370000`（`RX`, `FileSz=0x1000`）：印出題目引言，透過 `rt_sigaction(SIGSEGV=11, handler=0x13370103)` 註冊區段錯誤處理函式，隨後跳至 `0x6767900c`。
- **勝利頁** `0x42069000`（`RX`, `FileSz=0x1000`）：印出通關訊息，接著透過 Linux x86-64 系統呼叫 `open("flag.txt", O_RDONLY)` + `sendfile(1, fd, NULL, 0x100)` + `exit(0)` 直接輸出伺服器上的 `flag.txt`。
- **56 個迷宮頁** `0x67670000 .. 0x676a7000`（每頁 `0x1000` 位元組，構成 **7 列 × 8 行**網格，座標 `(r, c)` 對應 `0x67670000 + (8r + c) * 0x1000`）：
  - **33 個牆壁頁**：`FileSz=0, MemSz=0, Flags=NONE`（未映射，任何讀寫或跳入皆立即觸發 `SIGSEGV`）。
  - **23 個空地頁**：`FileSz=0x1000, MemSz=0x1000, Flags=RWX`，具備可讀、可寫、可執行權限。

---

## 3. 自修改程式碼推箱子機制還原

反組譯起始頁 `0x67679000`（對應座標 `(1, 1)`），整個迷宮遊戲的運作原理完全暴露：

### 3.1 頁首狀態標記與自修改推箱子

每個有效迷宮頁的頁首 `+0x00..+0x03` 儲存 4 位元組機器碼，同時充當「是否有箱子」的資料旗標與可執行指令：
- **無箱子（空地）**：`31 c0 88 00`（`xor eax, eax; mov byte ptr [rax], al` — 執行即對空指標寫入觸發 `SIGSEGV`）。
- **有箱子**：`90 90 90 90`（四個 `nop`，構成可安全滑過的 4 位元組 NOP sled）。

頁內 `+0x0c` 起透過 `read(0, rsp, 1)` 讀取單一字元，支援 `w`/`s`/`a`/`d`（對應虛擬位址 `-0x8000`、`+0x8000`、`-0x1000`、`+0x1000`）與 `f` 鍵。以向上移動 `w`（`0x6767903c`）為例：

```asm
0x6767903c: mov   eax, dword ptr [rip - 0x8042]        ; 讀取上方頁 +0x00（若為牆壁頁則 SIGSEGV）
0x67679042: cmp   al, 0x90                             ; 上方頁是否有箱子？
0x67679044: jne   0x67679056                           ; 無箱子則直接跳至上方頁 +0x0c
0x67679046: mov   dword ptr [rip - 0x8050], 0x88c031   ; 有箱子：把上方頁 +0x00 改回空地指令
0x67679050: mov   dword ptr [rip - 0x10056], eax       ; 將 0x90909090 寫入上上方頁 +0x00（推箱子）
0x67679056: jmp   0x6767100c                           ; 移動至上方頁繼續讀取下一鍵
```

> [!IMPORTANT]
> 程式在推箱子時**未檢查前前方頁是否已有箱子**；若將一箱推到另一箱上，`0x90909090` 會直接覆寫原本的 `0x90909090` 而吞掉一個箱子，導致永遠湊不滿 5 個目標頁。因此合法走法必須遵守標準推箱子規則（不可雙箱重疊）。

### 3.2 `f` 鍵與 5 頁 NOP-Sled 勝利跳轉鏈

所有 23 個迷宮頁在按下 `f`（`+0xb8`）時都會執行 `jmp 0x6767a000`。檢查全部頁面的 `+0x04..+0x08` 發現，有 **5 個目標頁**在 `+0x04` 處藏有串接跳躍指令，形成一條無分支驗證鏈：

```text
f 鍵 ─▶ (1,2) 0x6767a000 [+0x04: jmp 0x67682000]
     ─▶ (2,2) 0x67682000 [+0x04: jmp 0x6768a000]
     ─▶ (3,2) 0x6768a000 [+0x04: jmp 0x67691000]
     ─▶ (4,1) 0x67691000 [+0x04: jmp 0x67692000]
     ─▶ (4,2) 0x67692000 [+0x04: jmp 0x42069000]  ──▶ 勝利頁 open("flag.txt") + sendfile()
```

唯有當這 5 個目標頁的 `+0x00` 都被推上箱子（變成 `90 90 90 90`），按下 `f` 才會連續滑過 5 個 NOP sled 抵達 `0x42069000`；只要任一目標頁缺少箱子，便會執行 `xor eax, eax; mov [rax], al` 立即墜入 `SIGSEGV`。

### 3.3 還原後的 7×8 推箱子地圖

（`#` 未映射牆壁、`.` 空地、`@` 起點 `(1,1)`、`$` 初始箱子、`G` 空目標頁、`*` 初始已在目標頁 `(3,2)` 的箱子）

```text
row 0: # # # # # # # #
row 1: # @ G # # # # #
row 2: # . G . . . # #
row 3: # $ * . $ $ # #
row 4: # G G # $ . . #
row 5: # . . . . . . #
row 6: # # # # # # # #
```

---

## 4. 求解器設計與實作

完整獨立腳本見 [solve.py](./solve.py)（不依賴原始執行檔，直接內嵌 `zlib + base64` 壓縮後的 25 個有效記憶體頁，總長僅 1.6 KB）：

1. **廣度優先搜尋（BFS）求最短路徑**：
   - 以 `(player_pos, frozenset(boxes))` 為狀態，在 0.76 秒內遍歷 411,176 個可達狀態，求得全域最短 **145 步移動 + `f`（共 146 字元）** 的通關指令序列。
2. **Unicorn Engine x86-64 自修改程式碼實機驗證**：
   - 依原始 ELF 權限僅映射 25 個有效區段，刻意保留 33 個牆壁頁為未映射狀態；攔截 `syscall`（`read`、`write`、`rt_sigaction`、`open`、`sendfile`、`exit`）。
   - 將 146 字元序列餵入標準輸入，完整驗證每一記自修改寫入與最終穿越 5 頁 NOP sled 進入 `0x42069000` 呼叫 `open("flag.txt")` + `sendfile`；同時以直接按 `f` 驗證會在 `0x6767a002` 觸發 `UC_ERR_WRITE_UNMAPPED`。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[*] BFS 搜尋完成：探索 411,176 個狀態（耗時 0.76s）
[+] 最短通關指令序列（146 字元）：
    sddddswaasdwaaasdssawwdwddsawasassdddwsddwasaaaawwdwdddsawaasassdddwwdwasssaaawwdwwassdddssddwasaaawwddwdsaaawdsassddwsddwawaawasdddssawdwaaddwaaf

[*] Unicorn 正向模擬：opened=['flag.txt'], sent_flag=True, exited=True, fault=None
[*] 程式輸出：
There is a flag in the binary.
  (The flag is a metaphor but also still a flag.)
  (The binary could rightly be considered a gimmick.)
A person this far into a challenge has their path to follow. There were many paths, once, in a time that is past, lost many bytes and pages ago. Now there is only one path for you to choose. The path that leads to the flag.
lactf{<remote_flag_txt_content>}

[*] Unicorn 反例模擬（直接輸入 'f'）：opened=[], fault=Invalid memory write (UC_ERR_WRITE_UNMAPPED) @ RIP=0x6767a002
[+] 全部驗證通過！
```

**最短通關輸入（146 字元）**：`sddddswaasdwaaasdssawwdwddsawasassdddwsddwasaaaawwdwdddsawaasassdddwwdwasssaaawwdwwassdddssddwasaaawwddwdsaaawdsassddwsddwawaawasdddssawdwaaddwaaf`（本題為互動式伺服器讀取遠端 `flag.txt`，已透過 Unicorn 完整驗證通關並抵達 `open("flag.txt")` + `sendfile`）。

### 關鍵收穫
1. **以作業系統頁表當遊戲引擎**：透過 `PT_LOAD` 區段有無映射充當牆壁、`RWX` 自修改程式碼充當箱子移動、`NOP` sled 串接跳躍充當勝利條件，是極具巧思的二進位 Weird Machine 設計。
2. **注意自修改邏輯的邊界副作用**：題目刻意省去「前方雙箱碰撞」檢查，直接覆寫記憶體會使箱子消失，求解器必須將其納入非法狀態過濾。
3. **Unicorn 頁級模擬的驗證價值**：即使在 macOS ARM64 環境下無法原生執行 Linux x86-64 ELF，Unicorn 仍能精確重現自修改程式碼與未映射頁錯誤，提供與實機完全等價的端到端驗證。
