# [corCTF 2025] bubble-vm

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | corCTF 2025（Reverse Engineering） |
| **檔案格式** | ELF 64-bit LSB PIE executable, x86-64, stripped（14,472 位元組）+ ASCII 位元組碼 `program2.txt`（9,669 指令） |
| **SHA-256** | `bubble_vm`: `2f4dbcae07d453dc1b94e5d010be9370ba326078155770de9ea310d8ca2aa7f1`<br>`program2.txt`: `0138d13066abdb4ce24e2e081ffa2de3dd299fdc8e452a233f982c470e96cb70` |
| **保護 / 特徵** | 自訂 29 指令 Tape VM（`a`..`}`）、動態大小寫翻轉狀態機、$6\times 6$ 整數矩陣方程式驗證 |
| **核心技術** | VM 跳躍表逆向、動態差分追蹤、64 位元 LCG 狀態遞推與路徑圖鄰接矩陣 $M^{-1}$ 求逆 |

---

## 2. 初步偵察與 VM 指令集還原

`bubble_vm` 僅 14.4 KB，`.text` 區段共 `0x833` 位元組，核心由三個函式構成：
- `0x1370`：配置 2,048 格 64 位元有號整數記憶體 `tape[0..2047]`，初始化 `tape[0] = 0x800`、`dp = 0`、`pc = 0`。
- `0x13d0`：讀取位元組碼檔案，過濾 ASCII 範圍 `'a'..'}'`（`0x61..0x7d`）並減去 `0x61` 轉為 `0..28` 指令碼。
- `0x14e0`：經 `.rodata` 跳躍表 `0x20b8` 分派全部 **29 條指令**：

| 指令字元 | 語意 | 指令字元 | 語意 |
| :---: | :--- | :---: | :--- |
| `a` | `swap(tape[dp], tape[dp+1])` | `p` / `q` | `tape[dp] &= / \|= tape[dp+1]` |
| `b` | `tape[dp] = tape[dp+1]` | `r` / `s` | `tape[dp] = (tape[dp] != 0)` / `~tape[dp]` |
| `c` / `d` | `dp -= 1` / `dp += 1` | `t` / `u` / `v` | `tape[dp] += 1` / `-= 1` / `= 0` |
| `e` / `f` | `if tape[dp+1] == 0 / != 0: pc += tape[dp]` | `w` / `x` | `tape[dp] = getc()` / `putc(tape[dp])` |
| `g` / `h` / `i` | `tape[dp] += / -= / *= tape[dp+1]` | `y` / `z` / `{` | `HALT` / `tape[dp] = dp` / `NOP` |
| `j` / `k` | 有號截斷除法 / 取餘數 | `\|` | `val = tape[dp+1]; dp = tape[dp]; tape[dp] = val` |
| `l` / `m` / `n` | 左移 / 邏輯右移 / 算術右移（`& 63`） | `}` | 交換 `pc + 1` 與 `tape[dp]`（子函式呼叫／返回） |
| `o` | `tape[dp] ^= tape[dp+1]` | | |

---

## 3. `program2.txt` 驗證演算法還原

以純 Python 實作上述 29 指令直譯器執行 `program2.txt`，並對輸入字元做差分追蹤，完整還原出三個階段：

### 3.1 格式與輸入編碼（36 個內部字元）

程式先驗證前綴 `corctf{` 與後綴 `}`，再於迴圈（`pc = 2371`）逐一讀取 36 個內部字元 $c_0, \dots, c_{35}$。維護 64 位元狀態 `state`（初始值 `0xDEADBEEF`）與大小寫翻轉位元 `flip`（初始 `0`）：

1. 依當前 `flip` 計算有效字元 $c_{\text{eff}} = c_i \oplus (32 \cdot \text{flip})$，並映射為 $6 \times 6$ 矩陣 $B$ 的第 $i$ 個元素（存於 `tape[73, 75, ..., 143]`）：
   $$
   B_i = \begin{cases}
   -1, & c_{\text{eff}} = \texttt{'H'}\ (72) \\
   +1, & c_{\text{eff}} = \texttt{'h'}\ (104) \\
   0, & c_{\text{eff}} = \texttt{'a'}\ (97) \\
   5, & \text{otherwise}
   \end{cases}
   $$
2. 以**原始輸入字元 $c_i$** 對 `state` 執行 5 輪 64 位元 LCG 更新（`pc = 4709, 4712`）：
   $$
   \text{state} \leftarrow (\text{state} \times 13 + c_i) \bmod 2^{64} \quad (\text{重複 5 次})
   $$
3. 取 $\text{flip} \leftarrow (\text{state} \gg 32) \mathbin{\&} 1$（`pc = 2334, 2340`）供下一個字元使用。

### 3.2 $6 \times 6$ 矩陣方程式驗證

`tape[1, 3, ..., 71]` 預先填入常數 $6 \times 6$ 矩陣 $M$（即 6 節點路徑圖 $P_6$ 的鄰接矩陣，其行列式 $\det(M) = -1$）：

$$
M = \begin{pmatrix}
0 & 1 & 0 & 0 & 0 & 0 \\
1 & 0 & 1 & 0 & 0 & 0 \\
0 & 1 & 0 & 1 & 0 & 0 \\
0 & 0 & 1 & 0 & 1 & 0 \\
0 & 0 & 0 & 1 & 0 & 1 \\
0 & 0 & 0 & 0 & 1 & 0
\end{pmatrix}
$$

接著 `program2.txt` 執行兩次 $6 \times 6$ 矩陣乘法與 `pc = 4798` 的全元素 bitwise OR 檢驗，最終於 `pc = 2219` 與 `pc = 2258` 同時驗證：

$$
M \cdot B \neq 0 \qquad \land \qquad M \cdot B^2 - B = 0
$$

由於 $M$ 可逆且 $\det(M) = -1$，排除平凡零解 $B = 0$ 後，其精確整數反矩陣 $B = M^{-1}$ 的所有元素恰好全落在 $\{-1, 0, +1\}$ 中：

$$
M^{-1} = \begin{pmatrix}
0 & 1 & 0 & -1 & 0 & 1 \\
1 & 0 & 0 & 0 & 0 & 0 \\
0 & 0 & 0 & 1 & 0 & -1 \\
-1 & 0 & 1 & 0 & 0 & 0 \\
0 & 0 & 0 & 0 & 0 & 1 \\
1 & 0 & -1 & 0 & 1 & 0
\end{pmatrix}
$$

滿足 $M \cdot (M^{-1})^2 = M^{-1}$ 且 $M \cdot M^{-1} = I \neq 0$。

---

## 4. 求解器設計與實作

完整獨立腳本見 [solve.py](./solve.py)（不依賴原始執行檔，直接內嵌 `zlib + base64` 壓縮後的 `program2.txt`，僅 1.16 KB）：

1. **單模整數矩陣求逆**：以高斯-約當消去法計算 $M^{-1}$，確認 36 個元素皆屬於 $\{-1, 0, +1\}$。
2. **前向 LCG 狀態遞推**：從 `state = 0xDEADBEEF`、`flip = 0` 出發，逐一將 $M^{-1}$ 的每個元素映回基準字元（`H`/`a`/`h`）並依 `flip` 異或 `32` 還原原始字元 $c_i$，再以 $c_i$ 更新 5 輪 LCG 狀態，線性時間 $O(36)$ 直接求得旗標。
3. **完整 29 指令 VM 正反例驗證**：將還原出的旗標、全零矩陣解與竄改 1 字元反例分別送入純 Python `bubble_vm` 直譯器執行 `program2.txt`，確認唯有正確旗標輸出 `Flag accepted`。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[*] 計算出 6×6 整數反矩陣 M^{-1}：
    [0, 1, 0, -1, 0, 1]
    [1, 0, 0, 0, 0, 0]
    [0, 0, 0, 1, 0, -1]
    [-1, 0, 1, 0, 0, 0]
    [0, 0, 0, 0, 0, 1]
    [1, 0, -1, 0, 1, 0]
[+] Flag：corctf{aHAhaHHAaAaAAAAhAhhahAaAAAaAAhhaHahA}
[*] VM 正向驗證（正確旗標）：'Flag accepted'
[*] VM 反例驗證（全零矩陣）：'Flag rejected'
[*] VM 反例驗證（竄改旗標）：'Flag rejected'
[+] 全部驗證通過！
```

**Flag**：`corctf{aHAhaHHAaAaAAAAhAhhahAaAAAaAAhhaHahA}`

### 關鍵收穫
1. **差分追蹤穿透長條 Tape VM**：面對近萬字的 Brainfuck 風格 Tape VM 位元組碼，直接針對算術與條件分支指令（`g/h/i/k/m/e/f`）做單字元差分追蹤，比靜態人工反編譯快數十倍。
2. **代數結構直擊核心**：從 36 字元與 `5`/`25`/`150`/`300` 的規律數值迅速辨識出 $6 \times 6$ 矩陣乘法 $M \cdot B^2 = B$，進而以單模矩陣求逆 $B = M^{-1}$ 零搜尋一次命中解。
