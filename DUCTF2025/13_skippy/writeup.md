# [DownUnderCTF 2025] skippy

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | DownUnderCTF 2025 — Reverse Engineering (`skippy.exe`) |
| **檔案格式** | Windows PE32+ Console x86-64（MinGW-w64 GCC 14.2.0 編譯） |
| **SHA-256** | `9e19255308594d822e9288e082b42e350e63725617cc09da3c3a478258d3b2b9` |
| **保護 / 特徵** | 未剝離符號（保留 COFF 符號表與 DWARF 除錯區段 `/4`～`/113`）、無加殼；透過 7 處故意觸發的存取違規（`NULL` 讀取與 `.rdata` 唯讀寫入）阻斷直接執行 |
| **核心技術** | Windows PE32+ x86-64 靜態分析、位元右移反混淆、tiny-AES-c（AES-128-CBC）解密、跨平台 Unicorn x86-64 例外跳過模擬 |

---

## 2. 初步偵察與關鍵邏輯定位

檢視 `skippy.exe`（267,805 位元組，`ImageBase = 0x140000000`）的區段與字串表：

- `.rdata` 中存在兩句明顯提示：
  - `0x14000b000`：`"Uh oh... Skippy sees a null zone in the way...\n"`
  - `0x14000b038`：`"Oh no! Skippy is about to trip!"`
- 解析 COFF 符號表（透過 LIEF / `objdump -t`），可立即定位所有使用者自訂函式與資料：
  - `0x140001460`：`decryptor`
  - `0x140001507`：`stone`
  - `0x140001579`：`sandwich`
  - `0x1400015b0`：`decrypt_bytestring`
  - `0x14000168f`：`main`
  - `0x140001710`～`0x140002b6f`：標準 `tiny-AES-c`（`KeyExpansion`、`AES_init_ctx_iv`、`AES_CBC_decrypt_buffer` 等），搭配 `.rdata` 中的標準 `sbox`（`0x14000b060`）、`rsbox`（`0x14000b160`）與 `Rcon`（`0x14000b260`）
  - `0x14000a000`（`.data`）：`precomputed`，96 位元組（`0x60`）密文
- 另外核對 `.tls` 回呼清單（`0x14000c3a0`），兩項皆為 MinGW 標準執行期函式 `__dyn_tls_init`（`0x140002c90`）與 `__dyn_tls_dtor`（`0x140002c70`），確認沒有隱藏的前置解密或反除錯邏輯。

---

## 3. 演算法與約束還原

透過 Capstone 反組譯 `0x140001460`～`0x140001710`，整個程式設計緊扣題名 *Skippy*（澳洲經典影集 *Skippy the Bush Kangaroo*）——程式故意埋入 7 處必崩潰指令，考驗參賽者在除錯器中「跳過（skip）」故障指令或透過靜態逆向直接還原算法：

### 3.1 兩種故意崩潰障礙（`decryptor` 與 `stone`）

```c
// 0x140001460: decryptor(uint8_t *buf)
void decryptor(uint8_t *buf) {
    fwrite("Uh oh... Skippy sees a null zone in the way...\n", 1, 0x2f, stderr);
    fflush(stderr);

    // 障礙 A：0x1400014b9: mov eax, dword ptr [rax]（rax == 0 → 觸發 ACCESS_VIOLATION 讀取 0x0）
    int *p = NULL;
    printf("%d\n", *p);

    // 跳過上述 2-byte 讀取指令後，將 16 位元組逐一無號右移 1 位元
    for (size_t i = 0; i <= 0x0f; i++) {
        buf[i] >>= 1;   // 0x1400014ef: shr dl, 1
    }
}

// 0x140001507: stone(uint8_t *buf)
void stone(uint8_t *buf) {
    char *msg = "Oh no! Skippy is about to trip!"; // 位於唯讀區段 .rdata @ 0x14000b038
    fprintf(stderr, "%s\n", msg);
    fflush(stderr);

    // 障礙 B：0x140001570: mov byte ptr [rax], dl（寫入唯讀頁 .rdata → 觸發 ACCESS_VIOLATION）
    msg[0] = (char)buf[0];
}

// 0x140001579: sandwich(uint8_t *buf)
void sandwich(uint8_t *buf) {
    stone(buf);
    decryptor(buf);
    stone(buf);
}
```

### 3.2 主流程與 AES-128-CBC 解密（`main` 與 `decrypt_bytestring`）

```c
// 0x1400015b0: decrypt_bytestring(const uint8_t *key, const uint8_t *iv)
void decrypt_bytestring(const uint8_t *key, const uint8_t *iv) {
    uint8_t buf[0x60 + 1];
    memcpy(buf, precomputed, 0x60);          // 0x14000a000（96 bytes）

    struct AES_ctx ctx;
    AES_init_ctx_iv(&ctx, key, iv);          // tiny-AES-c AES-128-CBC
    AES_CBC_decrypt_buffer(&ctx, buf, 0x60);
    buf[0x60] = '\0';

    stone(buf);                              // 第 7 處（最後一顆）絆腳石
    puts((char *)buf);
}

// 0x14000168f: main()
int main(void) {
    // 左移 1 位元後的 Key（little-endian QWORD: 0xe8bef2e0e0d2d6e6, 0xbed0e6eac4becad0）
    uint8_t key[17] = { 0xe6,0xd6,0xd2,0xe0,0xe0,0xf2,0xbe,0xe8,
                        0xd0,0xca,0xbe,0xc4,0xea,0xe6,0xd0,0xbe, 0x40 };
    sandwich(key);                           // 跳過 3 次例外後得 "skippy_the_bush_"

    // 左移 1 位元後的 IV（little-endian QWORD: 0xdedee4c2cedcc2d6, 0xdededededededede）
    uint8_t iv[17]  = { 0xd6,0xc2,0xdc,0xce,0xc2,0xe4,0xde,0xde,
                        0xde,0xde,0xde,0xde,0xde,0xde,0xde,0xde, 0x40 };
    sandwich(iv);                            // 跳過 3 次例外後得 "kangaroooooooooo"

    decrypt_bytestring(key, iv);             // 再跳過 1 次例外後印出 Flag
    return 0;
}
```

數學還原關係：
- $\text{Key}_i = \text{key\_enc}_i \gg 1 \implies \texttt{"skippy\_the\_bush\_"}$（16 位元組）
- $\text{IV}_i = \text{iv\_enc}_i \gg 1 \implies \texttt{"kangaroooooooooo"}$（16 位元組）
- $\text{Plaintext} = \text{AES-128-CBC-Dec}_{\text{Key},\,\text{IV}}(\text{precomputed}_{96\text{B}})$，尾端為 13 位元組標準 PKCS#7 填充（`0x0d * 13`）。

---

## 4. 求解器設計與實作

[solve.py](./solve.py) 採用跨平台零依賴的**雙軌驗證**設計（無須 Windows 環境即可在 macOS ARM64 / Linux 上完整執行）：
1. **純數學解碼**：將 `main` 中的 16 位元組 Key / IV 常數逐位元組右移 1 位元，並以 `PyCryptodome` 的 `AES.MODE_CBC` 解密內嵌的 96 位元組 `precomputed` 與驗證 PKCS#7 填充。
2. **Unicorn Engine x86-64 實機執行與自動跳過故障驗證**：
   - 內嵌 `skippy.exe` 的真實 `.text`（`0x140001460`～`0x140002b70`，含全部自訂函式與完整 `tiny-AES-c` 機器碼）、`.data` 與 `.rdata`；
   - 嚴格以 **`UC_PROT_READ`** 唯讀權限映射 `.rdata` 並保持 `0x0` 未映射，從 `main`（`0x14000168f`）起跑；
   - 透過 `UC_HOOK_MEM_READ_UNMAPPED` 與 `UC_HOOK_MEM_WRITE_PROT` 完整捕捉所有 7 次故意製造的存取違規，並將 `RIP` 推進 2 位元組模擬除錯器跳躍；
   - 攔截 `puts`（`0x140009a60`）直接取出由原生 Windows 機器碼解密的明文並與數學結果比對。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[+] 還原 AES-128 Key (>> 1) : skippy_the_bush_
[+] 還原 AES-128 IV  (>> 1) : kangaroooooooooo
[+] 數學 AES-128-CBC 解密   : DUCTF{There_echoes_a_chorus_enending_and_wild_Laughter_and_gossip_unruly_and_piled}
[+] Unicorn x86-64 實機模擬 : DUCTF{There_echoes_a_chorus_enending_and_wild_Laughter_and_gossip_unruly_and_piled}
[+] 模擬共跳過 7 次故意崩潰障礙:
      #1 RO_WRITE (stone)         @ 0x140001570
      #2 NULL_READ (decryptor)    @ 0x1400014b9
      #3 RO_WRITE (stone)         @ 0x140001570
      #4 RO_WRITE (stone)         @ 0x140001570
      #5 NULL_READ (decryptor)    @ 0x1400014b9
      #6 RO_WRITE (stone)         @ 0x140001570
      #7 RO_WRITE (stone)         @ 0x140001570
[+] 雙重驗證 100% 吻合！
```

最終 Flag：
```text
DUCTF{There_echoes_a_chorus_enending_and_wild_Laughter_and_gossip_unruly_and_piled}
```

### 關鍵收穫
1. **識別「故意崩潰」干擾手法**：在分析 Windows PE 時若遇到 `NULL` 解引用或對 `.rdata` 寫入等明顯會引發 `ACCESS_VIOLATION` 的指令，應先排查是否已註冊 SEH / VEH / `SetUnhandledExceptionFilter` 或 TLS 回呼；確認無例外處理器後，即為刻意阻礙直接執行的干擾點，可直接靜態分析或跳過故障指令繼續追蹤。
2. **以 Unicorn 記憶體權限忠實重現 Windows 例外行為**：在非 Windows 主機（如 Apple Silicon macOS）分析 PE32+ 時，透過 Unicorn 精準設定區段頁權限（`UC_PROT_READ`）搭配 `UC_HOOK_MEM_*` 例外回呼，即可零依賴地實機跑通原執行檔（含內嵌密碼函式庫）並逐條驗證每一次故障與最終輸出。
