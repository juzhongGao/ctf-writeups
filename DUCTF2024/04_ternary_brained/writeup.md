# [DownUnderCTF 2024] ternary-brained

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源賽事** | DownUnderCTF 2024（Reverse / Medium） |
| **檔案格式** | ELF 64-bit LSB executable, x86-64（**Go 靜態連結**，保留符號與 DWARF 資訊）＋ 密文檔 `message.bin`（3,362 bytes） |
| **SHA-256** | `encoder`: `b30e9d1e2463557a9b1640a76b8a3ea5733a486604bc28a8fe42a18d2e683f1f`<br>`message.bin`: `36c5ef9d9179c550e83c6f2f69ff346b9f13cdfd8f97119b72df44dbdaf84450` |
| **核心技術** | Go 靜態二進位快速定位、`string` 二元組標頭解析、Floyd-Warshall 最短 Brainfuck 編譯器逆向、Base-3 大整數前導零對齊與 Brainfuck 虛擬機解譯 |

---

## 2. 初步偵察與 Go 業務函式定位

靜態連結的 Go 執行檔體積達 2.1 MB，內含數千個 `runtime.*` 與標準庫函式。在 IDA Pro 9.1 中直接以 `main*` 過濾函式與全域符號表，立即聚焦於全部三個使用者函式與指令表全域變數：

- **函式列表**：
  - `main.init.0`（`0x493de0`，大小 `0x72a`）：程式啟動初始化
  - `main.generate`（`0x494520`，大小 `0x439`）：編碼產生器
  - `main.main`（`0x494960`，大小 `0x18a`）：I/O 入口與 Base-3 序列化
- **核心全域變數（`.data` / `.bss`）**：
  - `0x5516c0`～`0x55172f`：7 個 Go `string` 結構（`main.opMoveRight`、`main.opMoveLeft`、`main.opIncrement`、`main.opDecrement`、`main.opWrite`、`main.opLoopStart`、`main.opLoopEnd`）
  - `0x5b5e20`：`main.G`（$256 \times 256$ 的 Go `string` 二維轉移表）

---

## 3. 演算法還原

### 3.1 `main.init.0` 與 `main.generate`：最短路徑 Brainfuck 編譯器

反編譯 `main.init.0`（`0x493de0`）與 `main.generate`（`0x494520`）可見，這其實是一支將任意輸入編譯成精簡 **Brainfuck** 程式碼的生成器：

1. **預計算轉移表 `main.G[x][y]`**（`main.init.0`）：
   - 初始化任意兩個 8-bit 單元值 $x \rightarrow y$ 的直接 `+`/`-` 序列，以及形如 `[+d>-n<]>` 的模 256 乘法迴圈序列；
   - 接著以三層迴圈對 $256 \times 256$ 狀態圖執行 **Floyd-Warshall 全點對最短路徑演算法**，迭代直到所有字串長度收斂。
2. **貪婪產生最小輸出程式**（`main.generate`）：
   - 追蹤當前磁帶格子的數值 `prev`（初始為 `0`），對輸入中的每個位元組 `c`，比較「直接在原地用 `G[prev][c]` 調整」與「向右移一格到全新零單元後執行 `> + G[0][c]`」兩者字串長度，擇短追加並附上輸出指令 `opWrite`（`.`）。

### 3.2 Go `string` 標頭解析與 2-trit 三進位指令表

Go 的 `string` 在 x86-64 記憶體中為 16 bytes 結構 `{ data_ptr: uint64, len: uint64 }`。透過 IDA 讀取 `0x5516c0`～`0x55172f` 的 7 個標頭並解參考其指標（位於 `.rodata` 的 `0x4b348b`～`0x4b3498`），提取出完整的雙三進位碼（2-trit）指令對照表：

| Go 符號 | 標頭位址 | 指標位址 | 字串內容（2-trit） | 對應 Brainfuck 指令 |
| :--- | :---: | :---: | :---: | :---: |
| `main.opMoveRight` | `0x5516c0` | `0x4b348b` | `"00"` | `>` |
| `main.opMoveLeft` | `0x5516d0` | `0x4b348d` | `"01"` | `<` |
| `main.opIncrement` | `0x5516e0` | `0x4b348f` | `"02"` | `+` |
| `main.opDecrement` | `0x5516f0` | `0x4b3491` | `"10"` | `-` |
| `main.opWrite` | `0x551700` | `0x4b3493` | `"11"` | `.` |
| `main.opLoopStart` | `0x551710` | `0x4b3495` | `"20"` | `[` |
| `main.opLoopEnd` | `0x551720` | `0x4b3497` | `"21"` | `]` |

### 3.3 `main.main` 的 Base-3 大整數封裝與前導零細節

反編譯 `main.main`（`0x494960`）還原出最後的序列化流程：

```go
buf := make([]byte, int(math.Pow(3, 8))) // 6561 bytes
n, err := os.Stdin.Read(buf)
ternaryStr := generate(buf[:n])

var enc big.Int
if _, ok := enc.SetString(ternaryStr, 3); !ok {
    log.Fatalf("failed to encode")
}
os.Stdout.Write(enc.Bytes())
```

**關鍵邊界細節**：`big.Int.SetString(ternaryStr, 3)` 會將字串視為無號整數解析，因此若產生的第一個 Brainfuck 指令為 `+`（`"02"`）、`<`（`"01"`）或 `>`（`"00"`），字串最前端的 `'0'` 會被數值正規化捨棄！

實際將 3,362 bytes 的 `message.bin` 以大端序轉回 Base-3 字串後，長度恰好為奇數 **16,969**（開頭為 `202020220...`），證實開頭確實被吃掉 1 個 `'0'`。在左側補回 `'0'` 對齊為 **16,970** 個三進位元後，立即還原為 **8,485 條完全合法且括號完美配對的 Brainfuck 指令**（開頭為 `++++[++++>---<]>++.`，計算第一個字元 `69 = 'E'`）。

---

## 4. 解碼器設計與雙向驗證

完整獨立腳本見 [solve.py](./solve.py)（內嵌 `message.bin` 的 Base85 編碼，無原始檔案即可獨立執行）：
1. **Base-3 逆轉換與 Brainfuck 虛擬機執行**：還原 8,485 條指令，在 8-bit 迴繞單元（`uint8`）磁帶上執行，完整輸出 824 位元組的 UTF-8 文章與文末 Flag。
2. **正向序列化等價自檢**：將還原出的 Brainfuck 程式碼重新透過 2-trit 表轉回 Base-3 大整數大端序位元組，斷言與 `message.bin` 逐位元組 100% 一致。
3. **`LIEF` Go 字串標頭驗證**：本機存在 `encoder` 與 `message.bin` 時，自動從 ELF `.data @ 0x5516c0` 解析全部 7 個 Go `string` 標頭與 `.rodata` 字串交叉核對。

---

## 5. 驗證結果與收穫

```text
$ python3 DUCTF2024/04_ternary_brained/solve.py
[+] Encoded Size : 3362 bytes -> 8485 Brainfuck ops
[+] BF Head      : ++++[++++>---<]>++.-[----->+<]>++++.--------.-----------.+++++++...
[+] Output Bytes : 824 bytes (UTF-8)
[+] Flag         : DUCTF{i_hope_you_liked_that_parallel_universe_deGhie0ca8AFaivu}
[+] Base-3 round-trip serialization self-check passed!
[+] LIEF Go string-header opcode table & message.bin verification passed!
```

### 關鍵收穫
1. **Go 靜態檔快速分析法**：直接過濾 `main.*` 並理解 Go `string`（`{ptr, len}`）與 `slice`（`{ptr, len, cap}`）在 `.data` 與暫存器中的傳遞結構，無須在龐大的 Go runtime 中迷路。
2. **大整數進制轉換的前導零陷阱**：將固定寬度符號串透過 `big.Int` 序列化成位元組時，前導零資訊會遺失；利用 2-trit 偶數長度與指令集有效域（合法碼僅 `00`～`21`，不含 `12`/`22`）即可確定性地偵測並還原對齊。
