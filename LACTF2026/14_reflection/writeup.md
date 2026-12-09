# [LA CTF 2026] reflection

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | LA CTF 2026 — Reverse Engineering (`reflection`) |
| **檔案格式** | Linux ELF 64-bit PIE x86-64（Rust 編譯、未剝離符號） |
| **SHA-256** | `48df9e4ed1de7265666f9c901b52fd8bbf566f77af755c0faaac2a533fdb3b66` |
| **保護 / 特徵** | 表面 `reflection::main` 僅直接 `panic!()`；真正驗證器完全隱藏於 `.eh_frame` 的 **DWARF CFI Weird Machine**（含 `DW_OP_GNU_encoded_addr`、`.eh_frame` 內 `R_X86_64_RELATIVE` 重定位與偽造訊號幀 `zRS`） |
| **核心技術** | ELF `.eh_frame` / DWARF CFI 運算式逆向、Rust `panic!` 堆疊展開鏈追蹤、40×7 位元 Nonogram（數織）約束提取、z3 SMT 唯一解求解與 DWARF 堆疊機完整驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

檢視 `reflection`（414,160 位元組，未剝離符號），發現整個 crate 只有兩個非標準庫符號，且 `reflection::main`（`0x3050`）長度僅 25 位元組：

```asm
0x3040 <___rust_begin_short_backtrace>:
  push rax
  call 0x3050              ; reflection::main
  nop  word ptr cs:[rax + rax]

0x3050 <reflection::main>:
  push rax
  lea  rdi, [rip + 0x3fc88] ; "Come close to me and I'll make you regret it."
  lea  rdx, [rip + 0x4e5e1] ; panic location (src/main.rs)
  mov  esi, 0x5b
  call 0x32e0               ; core::panicking::panic_fmt
```

程式一啟動便立刻 `panic!`，看似毫無任何驗證程式碼。配合題名 **reflection**（執行期透過 `libunwind` 檢視自身堆疊與展開資訊），立即檢查 `.eh_frame`（`0x48b80`，大小 `0x8aa8`）中的所有 CIE 與 FDE，掃描全部含 `DW_CFA_expression`（`0x10`）或 `DW_CFA_val_expression`（`0x16`）的項目，立刻浮現 4 處經過竄改的 FDE 以及 1 處隱藏的勝利落地點：

| 階段 | FDE 偏移 | 涵蓋 PC 範圍 | 所屬函式 / 類型 | 核心作用 |
| :-: | :--- | :--- | :--- | :--- |
| 0a | `0x8308` | `0x3cd70..0x3ce0f` | `std::panicking::panic_handler::{{closure}}` | `DW_CFA_expression(r8)`：載入 `*(0x3cd94)` 作為金鑰 `R8` |
| 0b | `0x19a4` | `0x19084..0x197c7` | `std::panicking::panic_with_hook` | `DW_CFA_val_expression(r2)`：設定 `R2 = PIE + 0x53aa9` |
| 1 | `0x0058` | `0x3040..0x3046` | `___rust_begin_short_backtrace` | `DW_CFA_val_expression(r16)`：驗證 `argc`、長度、前 8 字元與尾字元 `}`，通過則劫持 `RIP = 0x3cc21` |
| 2 | `0x5014` | `0x3cc20..0x3cc21` | 1-byte `nop` + **訊號幀 CIE (`zRS`)** | 12,888 位元組 DWARF Nonogram 驗證器 + 設定 `R12`/`R13`，通過則劫持 `RIP = 0x402d0` |
| 終點 | — | `0x402d0..0x40307` | 隱藏落地程式碼 | 以 `0x3e0c4800ed863ff3` XOR `R13`/`R12` 印出 `"Fine.\nYou win.\n"` 並 `exit(0)` |

---

## 3. 演算法與約束還原

### 3.1 Stage 0：利用 Rust Panic 展開鏈注入暫存器金鑰與指標

當 `reflection::main` 觸發 `panic_fmt` 後，`libgcc` / `libunwind` 由內而外逐幀展開呼叫堆疊，依序執行下列兩處遭植入的 FDE 規則：

1. **FDE `0x8308`（`panic_handler`）**：
   - `DW_CFA_expression(r8)`：`f1 42 24 00` = `DW_OP_GNU_encoded_addr(funcrel | udata2, 0x0024)`，位址為 `0x3cd70 + 0x24 = 0x3cd94`。
   - 因指令為 `DW_CFA_expression`（間接取值），展開器會解引用 `.text` 中 `0x3cd94` 處的 8 位元組機器碼 `8b 57 08 48 8b 47 10 0f`，將常數 **`R8 = 0x0f10478b4808578b`** 寫入虛擬暫存器 `R8`。
2. **FDE `0x19a4`（`panic_with_hook`）**：
   - `DW_CFA_val_expression(r2)`：`0e a9 3a 05 00 00 00 00 00` = `DW_OP_const8u(0x53aa9)`。
   - 同時在 `.rela.dyn` 中存在一筆直接指向 `.eh_frame` 內 `0x4a568`（`eh_off = 0x19e8`）的 **`R_X86_64_RELATIVE`** 動態重定位（`addend = 0x53aa9`），使載入器在 PIE/ASLR 下自動將 `R2` 修正為 `PIE_base + 0x53aa9`（恰好是 Rust 全域變數 `ARGC` `0x53a50` 加 `0x59`，也是 `ARGV` `0x53a58` 加 `0x51`）。

### 3.2 Stage 1：FDE `0x58`（`___rust_begin_short_backtrace`）前綴與長度檢驗

展開抵達 `0x3040` 時，FDE `0x58` 先以 `DW_CFA_offset(r0, 1)` 將原本返回位址 `[CFA - 8]`（`0x89e8`）備份至 `R0`，再執行 115 位元組的 `DW_CFA_val_expression(r16)` 計算下一幀 `RIP`：

1. 透過 `DW_OP_GNU_encoded_addr(funcrel, 0x6)` 讀取 `*(uint8_t*)0x3046 = 0x66`（`nop` 首字節），減 13 得 `0x59`，再計算 `R2 - 0x59 = &ARGC`（`PIE + 0x53a50`）。
2. 檢查 `ARGC == 2`；取得 `argv[1] = *(*(&ARGC + 8) + 8)`，以迴圈計算 `strlen(argv[1])`。
3. 同時檢驗以下三項條件（任一失敗則回傳 `[CFA - 8]` 正常 panic 結束）：
   - 長度約束：$\text{len} \oplus \texttt{0x4b} = \texttt{0x64} \implies \text{len} = \texttt{0x2f} = 47$
   - 尾字元約束：`argv[1][46] == 0x7d`（`'}'`）
   - 前 8 位元組約束（設 $q = \text{u64}_{\text{LE}}(\texttt{argv[1][0..8]})$）：
     $$(q + \texttt{0x0000ffffffffffff}) \oplus (\texttt{0xccc879da78d66dc} \ll 3) = \texttt{R8}$$
     代入 $\texttt{R8} = \texttt{0x0f10478b4808578b}$ 直接反推唯一解：
     $$q = \texttt{0x69737b667463616c} = \texttt{"lactf\{si"}$$
4. 全數通過後，回傳 `DW_OP_GNU_encoded_addr(funcrel, 0x39be1) = 0x3040 + 0x39be1 = 0x3cc21`。因為 `libunwind` 對非訊號幀查詢 `RIP - 1`，於是精準命中位於 `0x3cc20..0x3cc21` 的 Stage 2 偽造訊號幀 `FDE 0x5014`。

### 3.3 Stage 2：FDE `0x5014`（12,888 位元組 DWARF 40×7 Nonogram 驗證器）

`FDE 0x5014` 掛在 `CIE 0x4ff8`（`aug = "zRS"`，訊號幀標記）下，執行三條運算式：
- `R12 = 0x3e06666e84f11f86`、`R13 = 0x5155422e88e856b5`（將於 `0x402d0` 與 `0x3e0c4800ed863ff3` XOR 還原為 `"Fine.\nYou win.\n"`）。
- `RIP`（`r16`，12,888 位元組、9,195 條 DWARF 指令）：
  1. 以 `breg2(-81)` 取得 `&ARGV`（`0x53a58`），加上 `DW_OP_GNU_encoded_addr(datarel, 0x8)` 取得 `argv[1]` 指標。
  2. 所有索引與連續 `1` 長度常數皆以 `const1u(k) ^ ((R8 >> shift) & 0xff)`（`shift ∈ [0..15]`）動態解密（共 190 處）。
  3. 將大括號內 40 個字元 `argv[1][6..45]` 視為一張 **40 列 × 8 位元欄** 的二值矩陣，以迴圈數出每一列與每一欄所有連續 `1` 位元區塊（run-length）並逐一比對：
     - **38 條列線索**（涵蓋 `char[8..45]`，每字元從 bit 6 掃描至 bit 0；`char[6..7]` 已於 Stage 1 鎖定為 `"si"`）。
     - **8 條欄線索**（涵蓋 `bit 0..7`，每欄橫跨全部 40 字元 `char[6..45]`；其中 `bit 6 = [40]` 表示全部字元皆 $\ge 64$，`bit 7 = [0]` 表示皆為標準 7-bit ASCII）。
  4. 若全部 46 組（38 列 + 8 欄）線索完全吻合，回傳 `0x3cc20 + 0x36b0 = 0x402d0` 執行勝利落地碼；否則回傳 `breg0(-1) = 0x89e7` 回到正常 panic 路徑。

---

## 4. 求解器設計與實作

[solve.py](./solve.py) 內嵌全部四段真實 `.eh_frame` DWARF 位元組碼，實作四個完全離線自動化階段：
1. **解析前綴與金鑰**：由 `*(0x3cd94)` 與 Stage 1 算式直接反推出 `R8 = 0x0f10478b4808578b`、`len = 47` 與 `flag[0..7] = "lactf{si"`。
2. **動態反組譯線索**：直接掃描內嵌的 12,888 位元組 `FDE 0x5014` DWARF 位元組碼，以 `R8` 即時解出全部 38 條列線索與 8 條位元欄線索（不手抄或硬編任何線索表）。
3. **z3 SMT Nonogram 求解與唯一性證明**：以起始位置編碼（start-position encoding）建立 40×7 Nonogram 約束模型；值得注意的是，若僅看 Nonogram 本身會存在兩組解（`sike` 與 `cyke`），加上 Stage 1 的 `flag[6..7] == "si"` 約束後，`z3` 證明全域僅存**唯一解**。
4. **完整 DWARF 堆疊機驗證**：自寫符合 GNU `libgcc` 語意的 DWARF 運算式直譯器（支援 `DW_OP_GNU_encoded_addr`、`DW_OP_regx` 等全部指令），直接執行四段原始 `.eh_frame` 位元組碼，驗證正解一路跳轉 `0x3cc21 → 0x402d0` 並解出 `"Fine.\nYou win.\n"`，同時驗證次解 `cyke` 在 Stage 1 被拒、單字元變異在 Stage 2 被拒。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[+] Stage 0 (FDE 0x8308) R8 金鑰    : 0x0f10478b4808578b
[+] Stage 1 (FDE 0x0058) 前綴 / 長度: 'lactf{si' / 47 bytes
[+] Stage 2 (FDE 0x5014) Nonogram   : 38 列線索 + 8 位元欄線索 -> z3 唯一解 (共 1 解)
[+] Recovered Flag                  : lactf{sike_this_is_actually_a_pumber_reference}
[+] 4-FDE DWARF VM 正例驗證         : Stage1 RIP=0x3cc21 -> Stage2 RIP=0x402d0 ('Fine.\nYou win.\n')
[+] 4-FDE DWARF VM 反例驗證         : 'cyke' -> 0x89e8 (Stage1 拒), 改字元 -> 0x89e7 (Stage2 拒)
[+] 全部驗證 100% 通過！
```

最終 Flag：
```text
lactf{sike_this_is_actually_a_pumber_reference}
```

### 關鍵收穫
1. **DWARF `.eh_frame` 作為隱蔽執行引擎**：當一個二進位檔的 `main` 僅包含 `panic!` 或例外拋出、卻擁有異常龐大的 `.eh_frame` FDE 時，務必掃描所有 `DW_CFA_expression` / `DW_CFA_val_expression` 與訊號幀 CIE（`zRS`），檢查展開器是否被當作圖靈完備堆疊機使用。
2. **GNU `libgcc` 專屬擴展與 `.eh_frame` 重定位**：`llvm-dwarfdump` 對 `DW_OP_GNU_encoded_addr`（`0xf1`）會報 `<decoding error>`；理解 `DW_EH_PE_*` 基底編碼並檢查 `.rela.dyn` 是否對 `.eh_frame` 進行 `R_X86_64_RELATIVE` 重定位，是完整還原 PIE 執行期行為的關鍵。
3. **跨階段約束決定唯一性**：光解 Nonogram 會得到 `sike` 與 `cyke` 兩組語意相近的候選字串，唯有追蹤到上游 `FDE 0x8308` 讀取 `.text` 位址 `0x3cd94` 注入 `R8` 的完整展開鏈，才能 100% 數學證明 `lactf{sike_...}` 為唯一正解。
