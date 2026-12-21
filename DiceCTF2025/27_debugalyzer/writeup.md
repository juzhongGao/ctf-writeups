# [DiceCTF 2025] debugalyzer

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | DiceCTF 2025 Quals（Reverse Engineering） |
| **檔案格式** | 兩支未剝離符號的 ELF 64-bit LSB PIE x86-64：`dwarf`（16,776 B）與含 DWARF 除錯資訊的 `main`（17,976 B） |
| **SHA-256** | `dwarf`: `61e7672ebdc59bcc45db8b41fcf97032029b66c44d8b373073af6cb749fe0003`<br>`main`: `3f85a7eb299ab7545ce6cef7af9d5f2379016c995de7f15f55d9d36fa7ec8e8c` |
| **保護 / 特徵** | 自訂 DWARF v4 `.debug_line` 擴充指令集（Extended Opcodes `0x51` 與 `0x52`） |
| **核心技術** | DWARF v4 `.debug_line` 狀態機位元組碼逆向、ULEB128/SLEB128 解析、`z3` BitVec 求解與全域唯一性證明 |

---

## 2. 初步偵察與關鍵邏輯定位

解開 `debugalyzer.zip` 可取得兩支未剝離符號的 Linux x86-64 ELF：
- **`main`**：程式碼極簡（`main` 僅 26 位元組，單純印出 `"debug me!"`），但附帶了 1,690 位元組（`0x69a`）的 **`.debug_line`** 除錯區段。
- **`dwarf`**：連結 `libelf`（`elfutils`），讀入命令列參數指定的 ELF 檔並定位 `.debug_line` 區段，呼叫核心函式 **`execute_dwarf_bytecode_v4`**（`0x1338`，910 位元組）逐條解析執行。其 `.data`（`0x40a0`）存放 `"Flag is incorrect!"` 與 `"Flag is correct!"`，由無分支選擇函式 `select_str`（`0x12f5`）依驗證旗標輸出。

---

## 3. 自訂 DWARF v4 擴充指令集還原

反組譯 `execute_dwarf_bytecode_v4`（`0x1338..0x16c6`）可見，除了標準 DWARF v4 `.debug_line` 單字節／特別指令（`opcode >= opcode_base` 或 `1..12`）與標準擴充指令 `DW_LNE_end_sequence`（`0x01`）、`DW_LNE_set_address`（`0x02`）之外，程式在擴充指令分派（`op == 0` 後讀 `uleb128` 長度與 1 位元組 `ext_op`）實作了**兩條自訂 Extended Opcode**：

| 擴充碼 | 位址 | 運算元格式 | 行為語意 |
| :---: | :--- | :--- | :--- |
| **`0x51`** | `0x14b3` | `idx: uleb128`, `val: uint8` | 將位元組 `val` 寫入全域 `.bss` 緩衝區 `buf[idx]`（`0x4140 + idx`） |
| **`0x52`** | `0x1422` → `0x14fc` | `i1: uleb128`, `i2: uleb128`, `op: uint8`, `expected: uint8` | 依 `op` 計算 `res = (buf[i1] ∘ buf[i2]) & 0xFF` 並與 `expected` 比對，將結果 AND 進驗證旗標 `ok`（初始為 `1`） |

其中 `0x52` 的 4 種運算碼（`0x154d..0x159c`）如下：

```c
uint8_t a = buf[i1], b = buf[i2], res;
switch (op) {
    case 0: res = (uint8_t)(a + b); break;
    case 1: res = (uint8_t)(a - b); break;
    case 2: res = (uint8_t)(a * b); break;
    case 3: res = (uint8_t)(a ^ b); break;
}
if (remaining > 0 && res != expected)
    ok &= 0;
```

解析 `main` 執行檔的 `.debug_line`（`unit_len = 1686`, `version = 4`, `header_len = 54`, `opcode_base = 13`，指令流位於偏移 `0x40..0x69a` 共 1,626 位元組）：
- 前段包含 **40 條 `0x51` 指令**，將佔位旗標 `dice{XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX}` 寫入 `buf[0..39]`；
- 後段緊接 **200 條 `0x52` 指令**，對這 40 個位元組施加 200 條模 256 加／減／乘／異或約束（平均每個字元涉及 10 條方程，高度超定）。

---

## 4. 求解器設計與實作

完整獨立腳本見 [solve.py](./solve.py)（不依賴原始 ELF 檔，直接內嵌 `zlib + base64` 壓縮後的 `main` 原始 `.debug_line` 區段，僅 1,228 字元）：

1. **DWARF v4 `.debug_line` 完整解析器**：實作 `read_uleb128()`、`read_sleb128()` 與 `parse_debug_line()`，精確抽取出 40 條 `0x51` 寫入位置與 200 條 `0x52` 約束。
2. **`z3` 無前綴求解與全域唯一性證明**：僅約束 40 個 8 位元 `BitVec` 落在可印 ASCII 範圍 `0x20..0x7E`（不給任何 `dice{` 前綴提示），於 **0.03 秒**內求得解並以 blocking clause 確認 `unsat`（全域唯一）。
3. **DWARF 直譯器三情境閉環驗證**：實作與 `dwarf` 完全等價的 `execute_dwarf_bytecode_v4()`，將求得的旗標修補回 `.debug_line` 的 40 個 `0x51` 數值欄位，分別驗證：
   - 原始佔位 `.debug_line` → `"Flag is incorrect!"`
   - 修補正確旗標後 → `"Flag is correct!"`
   - 竄改 1 字元反例 → `"Flag is incorrect!"`

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[*] 解析 .debug_line（1690 B）：40 條 0x51 寫入，200 條 0x52 約束
[*] 原始佔位旗標：dice{XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX}
[+] Flag：dice{h1ghly_sp3c_c0mpl14nt_dw4rf_p4rs3r}（唯一解：True，耗時 0.03s）
[*] DWARF 模擬驗證（原始佔位）：'Flag is incorrect!'
[*] DWARF 模擬驗證（正確旗標）：'Flag is correct!'
[*] DWARF 模擬驗證（竄改反例）：'Flag is incorrect!'
[+] 全部驗證通過！
```

**Flag**：`dice{h1ghly_sp3c_c0mpl14nt_dw4rf_p4rs3r}`

### 關鍵收穫
1. **DWARF `.debug_line` 狀態機作為載體**：除 `.eh_frame` CFI 之外，`.debug_line` 的 Extended Opcode 機制同樣能合法夾帶自訂位元組碼，在一般反編譯器中完全不會出現在程式碼視窗，必須直接檢視除錯區段。
2. **修補式原位驗證**：在解析 `0x51` 指令時同步記錄數值位元組在 `.debug_line` 中的偏移，即可直接產出修補後的 `.debug_line` 並送入等價直譯器驗證，形成完整的端到端閉環。
