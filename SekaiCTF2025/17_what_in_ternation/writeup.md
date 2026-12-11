# [SekaiCTF 2025] what-in-ternation

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | SekaiCTF 2025（Reverse Engineering） |
| **檔案格式** | ELF 64-bit LSB PIE executable, x86-64, dynamically linked, not stripped |
| **SHA-256** | `8f2f2155fefe630cd321df4c7095ba239ce6c772a991b45a41e9da1304e651e7` |
| **保護 / 特徵** | 未剝離符號，使用 AVX-512-VBMI（`vpternlogd` / `vpermb` / `vpermi2b` / `vpermt2b`）建構 5,017 條無分支布林電路 |
| **核心技術** | AVX-512-VBMI 指令語意還原、Capstone 符號提升、Tseitin CNF 編碼 + `z3` 求解與唯一性證明、純 Python AVX-512 具體模擬驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

執行 `file` 與符號表檢視可發現執行檔未經符號剝離，核心函式一目了然：

| 符號名稱 | 虛擬位址 | 大小 | 用途 |
| :--- | :--- | ---: | :--- |
| `main` | `0x1080` | `0x7b` B | 檢查 CPU 是否支援 AVX-512-VBMI、驗證 `argc == 2` 與 `strlen(argv[1]) == 0x40`（64 位元組），呼叫 `evaluate()` 並輸出 `"Yep!"` 或 `"Nope."` |
| `_Z10int_to_vecm` | `0x21e0` | `0x10` B | 輔助函式：`kmovq k0, rdi; vpmovm2b zmm0, k0; ret`，將 64 位元整數展開為 64 個 `0x00`/`0xFF` 位元組通道 |
| `_Z7programDv8_xS_S_S_S_S_S_S_` | `0x21f0` | `0xa272` B | 主驗證電路：接收 8 個 512 位元向量暫存器 `zmm0..zmm7`，以 5,017 條完全無分支的 AVX-512 指令計算並回傳結果於 `zmm0` |
| `_Z8evaluatePc` | `0xc470` | `0xaa` B | 將 64 位元組輸入字串載入 8 個 QWORD、經 `kmovq` + `vpmovm2b` 展開為 `zmm0..zmm7`，呼叫 `_Z7program...` 後以 `vpextrb eax, xmm0, 0; and eax, 1` 取回最終布林結果 |

在 Apple Silicon（ARM64）或無 AVX-512-VBMI 的 x86-64 機器上無法直接原生執行本執行檔，但整個驗證邏輯完全靜態且無任何外部系統呼叫，非常適合直接從二進位進行符號提升與離線模擬。

---

## 3. 演算法與約束還原

### 3.1 輸入位元展開（`_Z8evaluatePc` @ `0xc470`）

反組譯 `_Z8evaluatePc` 可見它將 64 位元組的輸入字串切分為 8 個 little-endian 64 位元整數，透過 AVX-512 遮罩暫存器 `k0..k7` 與 `vpmovm2b` 展開至 `zmm0..zmm7`：

```asm
0xc493: kmovq    k0, qword ptr [rdi]        ; bytes 0..7   -> zmm0
0xc4ac: kmovq    k7, qword ptr [rdi + 8]    ; bytes 8..15  -> zmm1
0xc4b7: kmovq    k6, qword ptr [rdi + 0x10] ; bytes 16..23 -> zmm2
0xc4c7: kmovq    k5, qword ptr [rdi + 0x18] ; bytes 24..31 -> zmm3
0xc4c2: kmovq    k4, qword ptr [rdi + 0x20] ; bytes 32..39 -> zmm4
0xc4d7: kmovq    k3, qword ptr [rdi + 0x28] ; bytes 40..47 -> zmm5
0xc4d2: kmovq    k2, qword ptr [rdi + 0x30] ; bytes 48..55 -> zmm6
0xc4e2: kmovq    k1, qword ptr [rdi + 0x38] ; bytes 56..63 -> zmm7
...
0xc4ff: call     0x21f0                     ; _Z7programDv8_xS_S_S_S_S_S_S_
0xc504: vpextrb  eax, xmm0, 0
0xc50a: and      eax, 1
```

因此，對任意暫存器編號 $k \in \{0,\dots,7\}$ 與位元組通道 $\ell \in \{0,\dots,63\}$：

$$
\text{zmm}_k[\ell] = \begin{cases}
\texttt{0xFF}, & \text{if } (\text{flag}[8k + \lfloor \ell / 8 \rfloor] \gg (\ell \bmod 8)) \mathbin{\&} 1 = 1 \\
\texttt{0x00}, & \text{otherwise}
\end{cases}
$$

亦即 **512 個輸入位元被一對一映射為 512 個位元組通道（每通道要嘛全 0 `0x00`，要嘛全 1 `0xFF`）**。

### 3.2 無分支 AVX-512-VBMI 布林電路（`_Z7program...` @ `0x21f0`）

統計 `_Z7programDv8_xS_S_S_S_S_S_S_`（41,586 位元組）內的全部 5,017 條指令，扣除 7 條函式序言／尾聲（`endbr64`、`push`、`mov`、`and`、`sub`、`leave`、`ret`），其餘 **5,010 條**全數僅由以下 **8 種 AVX-512 指令**構成：

| 指令助記詞 | 次數 | 語意說明 |
| :--- | ---: | :--- |
| `vmovdqa64` / `vmovdqa32` | 2,056 / 500 | 64 位元組對齊載入／儲存（暫存器、堆疊溢出槽與 `.rodata` 靜態索引表） |
| `vpermi2b` | 1,643 | 跨兩張 64 位元組表的位元組置換，索引來自 `dst`：`dst[i] = (src1 \|\| src2)[dst[i] & 0x7F]` |
| `vpermt2b` | 406 | 跨兩張 64 位元組表的位元組置換，索引來自 `src2`：`dst[i] = (dst \|\| src3)[src2[i] & 0x7F]` |
| `vpternlogd` | 300 | **三元布林真值表閘**：對每個位元依 `imm8` 查表 `dst = TT(imm8; dst, src2, src3)` |
| `vpermb` | 81 | 單表 64 位元組置換：`dst[i] = src2[src1[i] & 0x3F]` |
| `vpbroadcastb` | 20 | 將單一位元組廣播至全部 64 個通道 |
| `vpxor` | 4 | 清零暫存器（`vpxor xmmN, xmmN, xmmN`） |

整個設計非常精巧（題名 `what-in-ternation` 正是呼應三元邏輯指令 `vpternlogd`）：
- **配線層（Routing）**：透過 `.rodata`（`0xd180..0x267f8`，104,056 位元組）中預先計算好的靜態置換索引表，搭配 `vpermb` / `vpermi2b` / `vpermt2b`，把 512 條訊號線自由重排到任意通道位置。
- **邏輯閘層（Gates）**：每次執行 `vpternlogd dst, src2, src3, imm8`，一次對 64 個位元組通道（每通道皆為 `0x00` 或 `0xFF`，故按位元操作等同對整個位元組做單一位元布林運算）同時套用任意 3 輸入布林真值表：

$$
g = (\text{imm8} \gg (4a + 2b + c)) \mathbin{\&} 1
$$

- **最終判斷**：經過 300 條 `vpternlogd`（最高 $300 \times 64 = 19{,}200$ 個邏輯閘）與 2,130 條置換配線後，程式檢查 `zmm0[0] & 1 == 1`。

---

## 4. 求解器設計與實作

完整獨立求解與驗證腳本見 [solve.py](./solve.py)（不依賴原始執行檔，直接內嵌 `zlib + base64` 壓縮後的 `_Z7program...` 機器碼與 `.rodata` 區段）。

設計重點如下：

1. **單一位元通道抽象**：
   - 因輸入經 `vpmovm2b` 展開為 `0x00`/`0xFF`，且所有 `vpermb`/`vpermi2b`/`vpermt2b` 僅搬運資料通道（置換索引皆來自 `.rodata` 常數表），每個資料通道在任意時刻都只會是 `bool` 常數或單一 `z3.Bool` 變數，無須昂貴的 512 位元 `BitVec` 運算。
2. **Tseitin CNF 轉換避免公式膨脹**：
   - 若直接把 300 層 `vpternlogd` 展開成巢狀 `z3` 表達式樹，電路重用會導致指數級膨脹。
   - 改採 **Tseitin 轉換**：先對輸入做常數折疊與重複變數合併（退化為常數或 1 變數時直接回傳，不額外建閘）；遇到 2 變數或 3 變數閘時建立新布林變數 `g_k`，並依真值表加入 $2^k$ 條 CNF 子句約束 $g_k \leftrightarrow f(v_0, \dots, v_{k-1})$。
   - 整段 5,010 條指令最終僅產生 **11,072 個 Tseitin 閘**，且全程**不給任何 `SEKAI{` 前綴提示**，僅加上 7-bit ASCII 約束（每位元組最高位 `bit 7 == 0`）。
3. **全域唯一性證明**：
   - 求得第一組解後，加入排除該 512 位元組合的 blocking clause 再次呼叫 `solver.check()`，確認回傳 `unsat`，證明在全部 7-bit ASCII 空間中僅有唯一解。
4. **純 Python AVX-512-VBMI 具體模擬雙重驗證**：
   - 獨立實作按位元組執行的 AVX-512-VBMI 具體模擬器 `simulate_avx512_concrete()`，直接執行 Capstone 反組譯出的原始機器碼，驗證正確旗標回傳 `1`、竄改 1 字元後回傳 `0`。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[*] 載入內嵌程式碼 41586 B、.rodata 104056 B，共反組譯 5017 條指令
[*] AVX-512 向量指令數：5010，建立 Tseitin 閘數：11072
[*] 符號提升耗時：1.99s，z3 求解耗時：0.10s
[+] Flag：SEKAI{a5k_y0ur_d0ctor_1f_vpternlogd_1s_r1ght_f0r_y0u_447c2f4d13}
[*] 唯一性驗證：唯一解 (unsat)（耗時 1.36s）
[*] 純 Python AVX-512 模擬器驗證（正確旗標）：evaluate() = 1
[*] 純 Python AVX-512 模擬器驗證（竄改旗標）：evaluate() = 0
[+] 全部驗證通過！
```

**Flag**：`SEKAI{a5k_y0ur_d0ctor_1f_vpternlogd_1s_r1ght_f0r_y0u_447c2f4d13}`

### 關鍵收穫
1. **SIMD 位元切片（Bitsliced）電路識別**：看到 `kmovq` + `vpmovm2b` 把輸入位元擴張為 `0x00`/`0xFF` 位元組通道，再搭配大量 `vpermi2b`/`vpermt2b` 與 `vpternlogd`，即可判斷這是向量化布林電路，能直接以單一位元抽象大幅簡化分析。
2. **Tseitin CNF 在大型無分支電路中的威力**：將每個三元閘轉為標準 $2^k$ 條真值表 CNF 子句後，上萬個閘的 512 位元電路可在 **0.10 秒**內被 `z3` 直接求得無前綴唯一解。
3. **跨平台無硬體依賴驗證**：即使本機不具備 AVX-512-VBMI CPU（如 Apple Silicon），透過精確的 Capstone 指令語意模擬器仍可對原始機器碼進行 100% 具體正向驗證。
