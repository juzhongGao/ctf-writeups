# [LA CTF 2026] 1986

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | LA CTF 2026 — Reverse Engineering (`1986`) |
| **檔案格式** | 1.44 MB DOS/MBR FAT12 軟碟映像（`CHALL.IMG`）→ 內含 16-bit MS-DOS MZ 執行檔（`CHALL.EXE`，Open Watcom C Small Model） |
| **SHA-256** | `CHALL.IMG`：`7a18102c889c09eb2633d7edbc97e61806d03fbef80494715d2a9d84d4dca638`<br>`CHALL.EXE`：`3609caaf05c23957370cd3db2263b9aaa195f403059c210beea6d6332a3c83fd` |
| **保護 / 特徵** | 16-bit 實模式 x86（Watcom register calling convention：`AX`/`DX`/`BX` 傳參、`DX:AX` 回傳 32-bit 整數）、無加殼 |
| **核心技術** | FAT12 檔案系統手動解析、16-bit MZ 執行檔與 `DGROUP` 段定位、20-bit 多項式滾動雜湊 + 20-bit Fibonacci LFSR 代數還原、Unicorn 16-bit 真實模式實機驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

`CHALL.IMG` 為標準 1.44 MB（2,880 磁區 × 512 位元組）FAT12 軟碟映像（BPB 參數：`rsv=1`、`nfats=2`、`spf=9`、`root_ents=224`），FAT 表位於 `0x200`、根目錄位於 `0x2600`、資料區起始於 `0x4200`。

解析根目錄項目發現：
- **`CHALL.EXE`**（叢集 2、9,990 位元組）：主程式（16-bit MS-DOS MZ 可執行檔）。
- 兩筆已刪除目錄項（`0xe5` 標記）：`\xe5HAL`（叢集 22）與 `\xe5HALL.OBJ`（叢集 26，1,278 位元組 Open Watcom OMF 目的檔），從後者殘留的符號表可直接印證原始檔名為 `C:\SRC\CHALL.C`，且核心符號為 `seed_`、`_state` 與 `lfsr_`。

解析 `CHALL.EXE` 的 MZ 標頭（標頭大小 `0x30`、程式映像 9,942 位元組、`CS:IP = 0000:02c2`）：
- CRT 入口 `0x02c2 → 0x034f` 以 `mov cx, 0x239` 載入資料段 **`DGROUP`（映像偏移 `0x2390`）**，內含提示字串（`"UCLA NetSec presents: LACTF '86 Flag Checker"`、`"Indeed, that's the flag!"` 等）以及位於 `DS:0x0146` 的 **73 位元組（`0x49`）目標密文**。
- 全部使用者程式碼集中於 `CS:0x0010`～`0x01c6`（僅 454 位元組）：
  - `0x0010`：`seed_`（20-bit 種子雜湊）
  - `0x007b`：`lfsr_`（20-bit LFSR 單步推進）
  - `0x00b0`：`main_`（讀取輸入、前綴檢查、種子計算與逐位元組 LFSR XOR 比對）

---

## 3. 演算法與約束還原

透過 Capstone 16-bit 模式（`CS_MODE_16`）完整反組譯 `0x0010`～`0x01c6`，可將 `CHALL.C` 精確還原如下：

```c
static uint32_t _state; // DS:0x0346 (low 16b) 與 DS:0x0348 (high 4b)

// CS:0x0010 — 20-bit 多項式滾動雜湊：h = (67 * h + c) & 0xFFFFF
uint32_t seed(const char *s) {
    uint32_t h = 0;
    while (*s) {
        // 0x003e..0x0067: (h << 6) + (h << 1) + h + *s == 67 * h + *s
        h = ((h << 6) + (h << 1) + h + (uint8_t)(*s++)) & 0xFFFFFUL;
    }
    return h;
}

// CS:0x007b — 20-bit Fibonacci LFSR (抽頭 bit 0 與 bit 3，特徵多項式 x^20 + x^17 + 1)
uint32_t lfsr(uint32_t state) {
    uint32_t bit = ((state >> 3) ^ state) & 1UL;
    return ((state >> 1) | (bit << 19)) & 0xFFFFFUL;
}

// CS:0x00b0 — 主驗證迴圈
int main(void) {
    uint8_t target[73];
    memcpy(target, (void *)0x0146, 73); // DS:0x0146 處 73 位元組密文

    char buf[74];
    puts("UCLA NetSec presents: LACTF '86 Flag Checker");
    puts("Check your Flag: ");
    fgets(buf, 74, stdin);
    buf[strcspn(buf, "\n")] = '\0';

    if (strncmp(buf, "lactf{", 6) != 0) {
        puts("Sorry, the flag must begin with \"lactf{...\"");
        return 0;
    }

    _state = seed(buf);
    for (int i = 0; i < 73; i++) {
        _state = lfsr(_state);
        if (buf[i] == '\0') break;
        if (((_state & 0xFF) ^ (uint8_t)buf[i]) != target[i]) {
            puts("Sorry, that's not the flag.");
            return 0;
        }
    }
    puts("Indeed, that's the flag!");
    return 0;
}
```

### 關鍵密碼結構分析

1. **僅 20 位元狀態空間**：初始種子 $s_0 = \text{seed}(\text{flag}) \in [0, 2^{20}-1]$。
2. **每步僅右移 1 位元的金鑰串重疊**：
   - 第 $i$ 步呼叫一次 `lfsr()`，輸出低 8 位元組 $k_i = s_{i+1} \bmod 256$ 與 `flag[i]` 做 XOR；
   - 因此 $k_{i+1}$ 的低 7 位元必等於 $k_i \gg 1$，而已知的 6 位元組前綴 `"lactf{"` 直接給出 $k_0, \dots, k_5 = \texttt{[0xda, 0xed, 0xf6, 0xfb, 0xfd, 0xfe]}$，不僅通過位移重疊自檢，還直接鎖定了 $s_0$ 的 **第 1～13 位元**（13 個位元）！
3. **搜尋空間從 $2^{20}$ 驟降至 $2^7 = 128$**：
   - 僅剩 $s_0$ 的 bit 0（1 位元）與 bit 14～19（6 位元）未知，共 $2 \times 64 = 128$ 種組合；
   - 對每個候選 $s_0$ 推進 73 步 LFSR 解出全部明文後，只需檢驗自洽條件 $\text{seed}(\text{cand}) = s_0$ 即可瞬間唯一鎖定正解。

---

## 4. 求解器設計與實作

[solve.py](./solve.py) 100% 獨立離線執行（內嵌 456 位元組 16-bit 機器碼與 402 位元組 `DGROUP`），分為兩階段：
1. **代數還原 + 自洽唯一性檢驗**：由前綴 `"lactf{"` 抽出 `s0[13:1]`，在 128 個候選中求得唯一自洽種子 `0xf3fb5` 與完整 73 字元 Flag。
2. **Unicorn Engine 16-bit 真實模式（`UC_MODE_16`）原生驗證**：將 `CHALL.EXE` 的 16-bit 程式碼載入 `CS=0x1000`、將 `DGROUP` 載入 `DS=SS=ES=0x2000`，依 Open Watcom 16-bit 暫存器呼叫慣例（`AX`/`DX`/`BX`）掛鉤 `printf_`、`fgets_`、`strcspn_` 與 `__STK`，直接以原執行檔機器碼驗證正解、單字元變異與錯前綴三種輸入的實際輸出。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[+] 目標密文長度 (DS:0x0146) : 73 bytes
[+] 還原 20-bit LFSR 初始種子: 0xf3fb5 (seed_(flag) == 0xf3fb5)
[+] Recovered Flag           : lactf{3asy_3nough_7o_8rute_f0rce_bu7_n0t_ea5y_en0ugh_jus7_t0_brut3_forc3}
[+] Unicorn 16-bit 正例輸出  : "Indeed, that's the flag!"
[+] Unicorn 16-bit 反例輸出  : 改字元 -> "Sorry, that's not the flag."
[+] Unicorn 16-bit 反例輸出  : 錯前綴 -> 'Sorry, the flag must begin with "lactf{..."'
[+] 全部驗證 100% 通過！
```

最終 Flag：
```text
lactf{3asy_3nough_7o_8rute_f0rce_bu7_n0t_ea5y_en0ugh_jus7_t0_brut3_forc3}
```

### 關鍵收穫
1. **16-bit MS-DOS MZ 與 Open Watcom 慣例**：Open Watcom 16-bit 預設採暫存器傳參（`AX`、`DX`、`BX`、`CX`），而可變引數函式（如 `printf_`）退回堆疊傳參；32-bit 整數以 `DX:AX` 暫存器對傳遞並以 `shl`/`rcl` 與 `shr`/`rcr` 組合完成跨 16-bit 邊界位移。
2. **已知明文對 LFSR 串流密碼的直接擊破**：每步僅移位 1 位元且直接取低 8 位元組輸出時，僅 6 位元組已知明文前綴就足以洩漏 13 位元內部狀態，將 20-bit 種子壓縮至僅 128 個候選，毫秒內即完成還原。
3. **Unicorn 16-bit 實模式零模擬器驗證**：無須安裝 DOSBox 或 QEMU，即可直接以 Unicorn `UC_MODE_16` 實機執行 1986 風格的 16-bit DOS 程式並完成正反例交叉驗證。
