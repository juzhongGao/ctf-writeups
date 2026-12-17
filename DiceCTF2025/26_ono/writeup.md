# [DiceCTF 2025] ono

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | DiceCTF 2025 Quals（Reverse Engineering） |
| **檔案格式** | ELF 64-bit LSB PIE executable, x86-64, dynamically linked, stripped（57,920 位元組） |
| **SHA-256** | `f2010e597d0541e3a1322c009c99e3dba637e45c5fa05db5af1e1f8d0a56bfe7` |
| **保護 / 特徵** | 4 層 `memfd_create` + `fexecve` 巢狀自解密 ELF 洋蔥鏈（每層透過環境變數 `oooo=%llu` 傳遞金鑰） |
| **核心技術** | 已知明文（ELF 魔數）逆推、模 $2^{64}$ 乘逆與旋轉求逆、線性同餘解、`z3` 8×8 Nurikabe 連通性建模與唯一性證明 |

---

## 2. 初步偵察與洋蔥架構

題名 `ono` 源自西班牙文 *oño*（洋蔥）。外層執行檔 `.text` 僅 `0x279` 位元組，卻在 `.data` 夾帶 `0xa9c8`（43 KB）加密資料，且匯入 `memfd_create` 與 `fexecve`。

整支程式將 32 位元組輸入旗標切分為 4 個 little-endian 64 位元整數 $(q_0, q_1, q_2, q_3)$，依序把剩餘區塊以 `argv`、當層衍生的 64 位元狀態以環境變數 `oooo=%llu` 傳給下一層記憶體中解密出來的 ELF：

```text
Stage 1 (ono, 57.9 KB) ──[q0 解密 .data]──▶ Stage 2 (43.4 KB)
  ──[q1 驗證 + 滑動乘法解密]──▶ Stage 3 (29.0 KB)
  ──[q2 LCG 驗證 + memfrob]──▶ Stage 4 (14.5 KB)
  ──[q3 ^ env3 -> 8×8 Nurikabe 謎題]──▶ "You've diced the oño and found the flag!"
```

---

## 3. 四層演算法逐層還原與求解

### 3.1 Stage 1（`0x10d0`）：ELF 標頭已知明文反推 $q_0$

Stage 1 要求輸入長度為 `0x20`（32 位元組），以 $q_0$ 初始化 `rbx`，對 `.data`（`0x4080`，`0x1535` 個 QWORD）執行：

```c
for (int i = 0; i < 0x1535; i++) {
    data[i] = (data[i] * 0x4c01db400b0c9ULL) ^ rbx;
    for (int r = 0; r < 32; r++)
        rbx = rol64((rbx * 0x28757b2ULL) ^ (rbx * 0x25ULL), 7);
    if (i == 0) env_o_1 = rbx;
}
```

因解密後的 `data[0]` 必為 64 位元 ELF 魔數 `7f 45 4c 46 02 01 01 00`（`0x00010102464c457f`），直接由首個加密 QWORD `0x7f861cd6d160ebc3` 反推：

$$
q_0 = (\texttt{0x7f861cd6d160ebc3} \times \texttt{0x4c01db400b0c9} \bmod 2^{64}) \oplus \texttt{0x00010102464c457f} = \texttt{b"dice\{n0w"}
$$

同時算得下一層環境變數 `env_o_1 = 0x7c11479ca92223b1`（十進位字串 `"8940005473485202353"`），完整解密出 43,432 位元組的 Stage 2 ELF。

### 3.2 Stage 2（`0x10a0`）：十進位奇偶可逆鏈求逆 $q_1$

Stage 2 讀取 `q1` 與十進位字串 `str(env_o_1)`，逐字元 `ch` 更新狀態：
- 若 `ord(ch) & 1 == 1`：`v = rol64(v, 0x13)`
- 若 `ord(ch) & 1 == 0`：`v = (v * 0x539) & MASK64`

最後比對 `v == 0xf5b5e8549fa67db9`。因 `rol64` 與奇數乘法 `0x539` 在 $\mathbb{Z}_{2^{64}}$ 上皆雙射可逆，反向套用 `ror64(v, 0x13)` 與模逆 `pow(0x539, -1, 2^64)` 即得：
- $q_1 = \texttt{b"\_w3r3\_c0"}$
- `env_o_2 = env_o_1 ^ q1 = 0x4c7218afdb1154ee`

隨後對 Stage 2 `.data`（`0x4060`，`0x7130` B）以逐位元組滑動 64 位元乘法 `*(uint64_t *)(buf + i) *= q1` 解密出 Stage 3 ELF。

### 3.3 Stage 3（`0x10b0`）：模 $2^{64}$ 線性同餘求解 $q_2$ 與 `memfrob`

Stage 3 檢查 `q2 % 0x539 != 0x320` 並驗證線性同餘：

$$
q_2 \cdot A + B \equiv \text{env\_o\_2} \pmod{2^{64}}
$$

其中 $A = \texttt{0xd4308f96ca525d5a}$、$B = \texttt{0x7e34413175c77ce8}$。因 $\gcd(A, 2^{64}) = 2$，於兩組同餘解中篩選可印 ASCII 即唯一鎖定：
- $q_2 = \texttt{b"oK1nG\_w1"}$
- `env_o_3 = (env_o_2 * A + B) & MASK64 = 0x8bb15f9ec5f5ce94`

接著呼叫 glibc `memfrob`（逐位元組 `XOR 42`）解開 14,520 位元組的 Stage 4 ELF。

### 3.4 Stage 4（`0x1060`）：8×8 4-連通 Nurikabe 謎題求解 $q_3$

Stage 4 令 `r8 = q3 ^ env_o_3`，將 64 個位元視為 $8 \times 8$ 二元網格（第 $r$ 列第 $c$ 行對應位元 $8r + c$），透過 4-連通遞迴 DFS flood-fill（`0x1249`）檢驗兩項條件：
1. 所有 `0` 格（海）必須連通成單一連通塊；
2. `.data`（`0x4060`）給定 7 個線索格：`(2,3)=1`、`(4,1)=5`、`(4,7)=7`、`(5,2)=3`、`(5,5)=4`、`(6,4)=6`、`(7,2)=2`，每個線索格皆須為 `1` 且其所屬 4-連通 `1`-島嶼大小恰好等於線索值。

搭配 $q_3$ 為可印 ASCII 且最後一位元組為 `}`，以 `z3` 建立島嶼編號與 BFS 距離樹約束，0.26 秒即求得全域唯一解：
- $q_3 = \texttt{b"tH\_g4s!\}"}$

---

## 4. 求解器設計與實作

完整獨立腳本見 [solve.py](./solve.py)（不依賴原始二進位檔，內嵌全部四層常數與 8×8 線索表）：

1. **四層串聯自動求解**：依序由 Stage 1 魔數反推 → Stage 2 雙射求逆 → Stage 3 模 $2^{64}$ 同餘求解 → Stage 4 `z3` Nurikabe 連通性建模與唯一性證明。
2. **四層正向雙重驗證**：`verify_all_stages()` 完整重現全部 4 層正向檢查（包含真實 4-連通 DFS flood-fill），同時驗證正確旗標與竄改反例。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[*] Stage 1: q0 = b'dice{n0w' (env1 = 0x7c11479ca92223b1)
[*] Stage 2: q1 = b'_w3r3_c0' (env2 = 0x4c7218afdb1154ee)
[*] Stage 3: q2 = b'oK1nG_w1' (env3 = 0x8bb15f9ec5f5ce94)
[*] Stage 4: q3 = b'tH_g4s!}'（唯一解：True）
[+] Flag：dice{n0w_w3r3_c0oK1nG_w1tH_g4s!}（總耗時 0.85s）
[*] 四層正向驗證（含 Stage 4 DFS flood-fill）：通過（正例=True，反例=False）
[+] 全部驗證通過！
```

**Flag**：`dice{n0w_w3r3_c0oK1nG_w1tH_g4s!}`

### 關鍵收穫
1. **巢狀自解密 ELF 的已知明文突破口**：只要執行檔以使用者輸入作為金鑰解密下一層 ELF，首 8 位元組固定的 ELF 標頭 `7f 45 4c 46 02 01 01 00` 就是最直接的已知明文金鑰還原點。
2. **圖連通性在 SMT 中的標準編碼**：針對 8×8 Nurikabe 的 4-連通性約束，以「單一根節點 `dist == 0` + 每個非根節點存在距離為 `dist - 1` 的同類鄰居」構成生成樹不變量，既簡潔又能讓 `z3` 毫秒級收斂並完成唯一性證明。
