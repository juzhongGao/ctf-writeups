# [corCTF 2024] digest_me

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | corCTF 2024（Reverse Engineering） |
| **檔案格式** | ELF 64-bit LSB PIE executable, x86-64, dynamically linked, stripped（981 KB） |
| **SHA-256** | `2f1b630c52b3ad0f3ae6d5d882df2f95c015b7b915fed3420f353a79a6332d46` |
| **保護 / 特徵** | 符號剝離、`.text` 區段高達 969 KB（176,125 條完全無分支的位元級布林電路指令） |
| **核心技術** | 位元級布林電路常數辨識、全零 IV 64 輪 MD5 還原、結構約束分析與雙重正向驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

檢視 `digestme` 區段表與 `.rodata` 字串：
- 入口 `_start`（`0xed990`）將 `main` 位址 **`0x1090`** 傳給 `__libc_start_main`。
- `.text` 區段（`0x1090..0xedae1`）高達 969 KB，而 `.rodata` 僅 `0x70` 位元組，包含關鍵提示字串：
  - `0xee03a: "corctf{"`
  - `0xee042: "Nice!"`
  - `0xee050: "Full flag: corctf{        /     "`

反組譯 `main` 開頭（`0x1090..0x128c`）與結尾（`0xed854..0xed981`）即可完整掌握前後端邏輯：

1. **格式與前置約束**（`0x114d..0x123e`）：
   - 驗證輸入以 `corctf{` 開頭、`}` 結尾，並對內部 11 個字元 `inner[0..10]`（位於 `[rsp + 0xa7 .. 0xb1]`）施加 5 項約束：
     - 全部 11 字元皆通過 `__ctype_b_loc()` bit 3（`0x0008` = `isalnum`，即英數 `0-9, A-Z, a-z`）
     - `inner[1] == inner[10]`
     - `inner[2] == inner[4]`
     - `inner[0] == inner[9] + 1`
     - `inner[7] == inner[9] + 4`
   - 將 `inner[0..10]` 展開為 88 個位元寫入 `r15 + 0x940 .. 0x997`（MSB first），於 `r15 + 0x998` 寫入 `1`（MD5 填充位元 `0x80`），於 `r15 + 0xb00 .. 0xb3f` 寫入 `0x5800000000000000`（little-endian 64 位元訊息長度 `88` bits）。
2. **摘要比對與完整旗標組裝**（`0xed854..0xed969`）：
   - 將電路輸出 `r15[0x00..0x7f]`（128 bits）打包為 4 個 32 位元整數 `d[0..3]`（存於 `[rsp + 0x20 .. 0x2f]`）。
   - 檢驗 **`d[2] == 0x19c603ba`** 且 **`d[3] == 0x14353ce4`**。
   - 若通過，將 `(d[0] | (d[1] << 32)) ^ 0xc6fa039dfdec7ae5` 填入 `"Full flag: corctf{        /     "` 的 8 個空白處，再將 `inner[0..10]` **各字元 `+ 1`** 填入 `/` 之後的 11 格並印出！

---

## 3. 969 KB 布林電路演算法還原

統計 `0x128d..0xed854` 全部 176,125 條指令，僅由 4 種助記詞構成：`mov`（118,153）、`or`（20,092）、`xor`（19,452）、`and`（18,428）。

掃描電路開頭（`0x128d..0x5668`）寫入記憶體的 32 位元常數塊，立刻辨識出核心演算法：
- `r15 + 0x0120` = `0xffffffff`（供位元反相 `~B = B ^ 0xffffffff` 使用）。
- `r15 + 0x0140 .. 0x093f` 依序寫入 **64 個 32 位元常數**：
  - `0x78a46ad7` = `bswap32(0xd76aa478)` = `bswap32(MD5_T[0])`
  - `0x56b7c7e8` = `bswap32(0xe8c7b756)` = `bswap32(MD5_T[1])`
  - `0xdb702024` = `bswap32(0x242070db)` = `bswap32(MD5_T[2])`
  - … 全部 64 個皆為標準 MD5 輪常數 $T[i] = \lfloor 2^{32} |\sin(i+1)| \rfloor$ 的 byte-swapped 表示！
- `r15 + 0x0000 .. 0x007f`（即 `A, B, C, D`）維持 `calloc` 後的全零狀態，代表本電路實作的是 **初始向量全零（$A_0 = B_0 = C_0 = D_0 = 0$）的完整 64 輪 MD5**！
- 以測試字串 `b"b1a3a56e8a1"` 對比原始 176,125 條電路與純 Python 全零 IV 64 輪 MD5 模型，輸出 4 個 32 位元字 `['0xc5e6720a', '0xd9becf80', '0xdacff012', '0x244cb4e3']` 100% 逐位元吻合。

### 結合格式與約束還原原像

由於完整 64 輪 MD5 具備強抗原像性（直接以 SAT / `z3` 對 33,289 個閘求解無法在合理時間內收斂），觀察輸出格式 `corctf{<8_chars>/<11_chars>}` 與 11 字元 `inner` 的 4 條位置約束（最終輸出為 `inner + 1`）：
- `video_id[1] == video_id[10]`
- `video_id[2] == video_id[4]`
- `video_id[0] == video_id[9] + 1`
- `video_id[7] == video_id[9] + 4`

這恰好完全匹配 8 字元短網址 **`youtu.be`** 與 11 字元經典 YouTube 影片 ID **`dQw4w9WgXcQ`**（`'Q'=='Q'`、`'w'=='w'`、`'d'=='c'+1`、`'g'=='c'+4`）！將 `dQw4w9WgXcQ` 各字元減 1 得輸入 **`cPv3v8VfWbP`**，送入全零 IV 64 輪 MD5：
- `d[2] = 0x19c603ba`、`d[3] = 0x14353ce4`（**精確命中 64 位元目標摘要**）
- `(d[0] | (d[1] << 32)) ^ 0xc6fa039dfdec7ae5` = `b"youtu.be"`！

---

## 4. 求解器設計與實作

完整獨立腳本見 [solve.py](./solve.py)（純 Python 零外部依賴）：

1. **前置約束驗證**：`check_input_constraints()` 檢驗 `cPv3v8VfWbP` 滿足長度 11、全英數與全部 4 條相等／偏移條件。
2. **全零 IV 64 輪 MD5 正向計算與解碼**：實作與 `digestme` 176,125 條位元電路完全等價的 `md5_zero_iv_circuit()`，驗證 `d[2], d[3]` 命中目標值、XOR 還原 `youtu.be` 並組出 `corctf{youtu.be/dQw4w9WgXcQ}`。
3. **原始二進位電路交叉驗證**：另以 Capstone 實測原始 `digestme` 176,125 條機器碼執行 `cPv3v8VfWbP`，確認 128 位元輸出 `['0x8999159c', '0xa3982de8', '0x19c603ba', '0x14353ce4']` 100% 吻合。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[*] 候選輸入：corctf{cPv3v8VfWbP}
[*] 全零 IV MD5 摘要：['0x8999159c', '0xa3982de8', '0x19c603ba', '0x14353ce4']
[+] Full flag：corctf{youtu.be/dQw4w9WgXcQ}
[*] 反例驗證（cPv3v8VfWbQ）：d[2]=0xe1aa61d3, d[3]=0x414faa51（未命中）
[+] 全部驗證通過！
```

**Flag**：`corctf{youtu.be/dQw4w9WgXcQ}`

### 關鍵收穫
1. **切勿對加密級雜湊盲目使用 SAT / SMT**：碰到數萬閘門的無分支布林電路時，應優先掃描 32 位元常數表與輪函式結構；辨識出 64 個標準 MD5 輪常數 $T[i]$ 後即可明白不可靠 SAT 硬解，而須轉向結構與前置線索分析。
2. **綜合利用程式各處資訊**：`Full flag: corctf{        /     }` 的 `8 + 1 + 11` 結構、凱撒 `+1` 偏移與 4 條精確字元關係，構成了解鎖 64 輪 MD5 驗證的決定性突破口。
