# [SekaiCTF 2024] x64-extension

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | SekaiCTF 2024（Reverse Engineering） |
| **檔案格式** | ELF 64-bit LSB executable, x86-64, statically linked, stripped（1.95 MB）+ `flag.txt.enc`（160 位元組） |
| **SHA-256** | `x64_extension`: `195a19083a64e335d9cc8184d3d9b599d6fe6ea11d5368d1c54231cbe891b1a1`<br>`flag.txt.enc`: `59c823184e6a4fa344c4d3224d024d7b3222f25ce92d56da8b311402cf08376f` |
| **保護 / 特徵** | 靜態連結 C++（`libstdc++` + `glibc`）符號剝離、手寫 x86-64 AES-NI 擴充指令集加密常式 |
| **核心技術** | 靜態 ELF 入口定位、x86-64 AES-NI（`aeskeygenassist`/`aesenc`/`aesenclast`）逆向、魔改 Rcon AES-256-CBC 解密與重加密驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

雖然執行檔為靜態連結且 stripped，但由入口 `_start`（`0x4043c0`）傳入 `__libc_start_main`（`0x4a9810`）的第一參數 `rdi` 可直接定位 `main` 位於 **`0x4048f7`**。

對照 `.rodata` 開頭字串 `0x577004: "flag.txt"` 與 `0x57700d: "flag.txt.enc"`，反組譯 `main`（`0x4048f7`）可清楚還原高階流程：

1. 在堆疊上以立即數構造 16 位元組初始向量（IV）與 32 位元組金鑰：
   - `[rbp - 0xf0]`（16 B IV）：`ff fe fd fc fb fa f9 f8 f7 f6 f5 f4 f3 f2 f1 f0`
   - `[rbp - 0xe0]`（32 B Key）：`00 01 02 03 04 05 06 07 ... 1e 1f`
   - `[rbp - 0xc0]`（160 B 輸出緩衝區）：清零
2. 以 `std::ifstream` 讀入 `flag.txt` 成 `std::string`，呼叫核心加密函式 **`0x40450d(plaintext, len, iv, key, out)`**。
3. 將 `[rbp - 0xc0]` 的 `0xa0`（160）位元組寫出至 `flag.txt.enc`。

---

## 3. 演算法與魔改點還原

反組譯核心函式 `0x40450d`（實體邏輯在 `0x404519..0x4048f6`），可見其以手寫 x86-64 **AES-NI** 組合語言實作完整 14 輪 **AES-256-CBC** 與 PKCS#7 填充：

- **PKCS#7 填充**（`0x40455a..0x4045d2`）：計算 `pad = 16 - (len % 16)`，將最後一塊剩餘位元組複製到 `[rbp + 0x110]` 並補上 `pad` 個值為 `pad` 的位元組。
- **CBC 鏈結與 14 輪加密**（`0x4045de..0x4046d0`）：
  ```asm
  pxor       xmm0, xmm1   ; block ^ prev_ciphertext (首塊為 IV)
  pxor       xmm0, xmm2   ; ^ round_key[0]
  aesenc     xmm0, rk[1]  ; 第 1..13 輪標準 AES 加密輪
  ...
  aesenc     xmm0, rk[13]
  aesenclast xmm0, rk[14] ; 第 14 輪（無 MixColumns）
  movdqa     [rbp], xmm0  ; 更新 prev_ciphertext 供下一塊使用
  ```
- **魔改金鑰排程**（`0x4046f7..0x4047be`）：
  兩支輔助函式 `0x4048a7`（奇數輪擴展）與 `0x4048cc`（偶數輪 `SubWord` 擴展）完全符合 Intel AES-NI AES-256 標準排程，**唯一魔改之處為 7 條 `aeskeygenassist` 指令的輪常數 `imm8`（Rcon）**：

| 輪常數索引 | 位址 | 指令 | 魔改 `Rcon` | 標準 AES-256 `Rcon` |
| :---: | :--- | :--- | :---: | :---: |
| 0 | `0x404704` | `aeskeygenassist xmm3, xmm2, 0x13` | `0x13` | `0x01` |
| 1 | `0x40471d` | `aeskeygenassist xmm3, xmm2, 0x33` | `0x33` | `0x02` |
| 2 | `0x404737` | `aeskeygenassist xmm3, xmm2, 0x37` | `0x37` | `0x04` |
| 3 | `0x404751` | `aeskeygenassist xmm3, xmm2, 0xba` | `0xba` | `0x08` |
| 4 | `0x40476b` | `aeskeygenassist xmm3, xmm2, 0xda` | `0xda` | `0x10` |
| 5 | `0x40478b` | `aeskeygenassist xmm3, xmm2, 0x55` | `0x55` | `0x20` |
| 6 | `0x4047ab` | `aeskeygenassist xmm3, xmm2, 0x66` | `0x66` | `0x40` |

（魔改常數拼起來正好是 `13 33 37 BA DA 55 66`。）

---

## 4. 求解器設計與實作

完整獨立腳本見 [solve.py](./solve.py)（無外部依賴，純 Python 實作）：

1. **魔改 Rcon 金鑰擴展**：實作 `expand_key_custom()`，將 7 個 `Rcon` 替換為 `[0x13, 0x33, 0x37, 0xBA, 0xDA, 0x55, 0x66]`，生成 15 組 16 位元組輪金鑰 `rk[0..14]`。
2. **AES-256-CBC 解密與 PKCS#7 去除**：依序對 10 個密文區塊執行 `InvShiftRows` / `InvSubBytes` / `InvMixColumns` 還原明文並驗證 PKCS#7 填充（11 個 `0x0b`）。
3. **正向重加密對照驗證**：將解密出的 149 位元組明文重新以相同演算法加密，確認產出的 160 位元組與原始 `flag.txt.enc` 100% 吻合。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[*] 魔改 Rcon：['0x13', '0x33', '0x37', '0xba', '0xda', '0x55', '0x66']
[*] 解密明文（149 位元組）：
    Hey Sekai CTF Player, I hope you are fine and are enjoying the CTF. Keep going, here is your reward! The flag is SEKAI{Pl34Se_It'5_jUs7_@_wAaaarmUp}
[+] Flag：SEKAI{Pl34Se_It'5_jUs7_@_wAaaarmUp}
[*] 正向重加密驗證：160/160 位元組與 flag.txt.enc 完全一致
[+] 全部驗證通過！
```

**Flag**：`SEKAI{Pl34Se_It'5_jUs7_@_wAaaarmUp}`

### 關鍵收穫
1. **AES-NI 硬體指令的快速審查要點**：遇到 `aesenc`/`aesenclast` 時，除了確認輪數與模式（ECB/CBC/CTR），務必逐一檢查 `aeskeygenassist` 的 `imm8` 輪常數，這是 CTF 魔改 AES-NI 最常見的藏點。
2. **雙向重加密閉環驗證**：解密後以純 Python 正向重加密比對全部 160 位元組密文，能確保每一輪運算與填充細節皆與目標二進位 100% 等價。
