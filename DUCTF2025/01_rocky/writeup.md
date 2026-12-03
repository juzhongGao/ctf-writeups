# [DownUnderCTF 2025] rocky

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源賽事** | DownUnderCTF 2025（Reverse / Easy） |
| **檔案格式** | ELF 64-bit LSB PIE executable, x86-64（保留符號 `not stripped`） |
| **SHA-256** | `ae6ede4dbcb1d20afb12028b1030cba92be65dff474b5cb559e787a269d4dec1` |
| **核心技術** | 標準密碼原語辨識（MD5 + Tiny-AES-c CBC）、`alloca` 堆疊別名陷阱分析、字典空間約束匹配、Unicorn `x86-64` 模擬驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

透過 IDA Pro 9.1 載入二進位檔，可見符號表完整保留（共 55 個函式）：

- **自訂核心函式**：`main`（`0x12e3`）、`reverse_string`（`0x1199`）、`decrypt_bytestring`（`0x1205`）
- **內嵌開源密碼實作**：
  - `0x13ca`～`0x27d6`：標準 **Tiny-AES-c** 函式集（`AES_init_ctx_iv`、`AES_CBC_decrypt_buffer` 等），檢查 `.rodata` 段 `sbox`（`0x3040` 起為 `63 7c 77 7b ...`）確認為未魔改的標準 AES-128。
  - `0x27ee`～`0x2ce4`：標準 **MD5** 實作（`md5Init` 初始連結變數為 `0x67452301`、`0xefcdab89`、`0x98badcfe`、`0x10325476`，`.data` 段 `K @ 0x51e0` 為標準正弦常數表）。

反編譯 `main`（`0x12e3`）得到主驗證流程：

```c
int __fastcall main(int argc, const char **argv, const char **envp)
{
  uint8_t reversed_input[32]; // [rsp+0h] [rbp-60h]
  uint8_t md5_out[16];        // [rsp+20h] [rbp-40h]
  char input[32];             // [rsp+30h] [rbp-30h]
  uint64_t expected_md5[2];   // [rsp+50h] [rbp-10h]

  expected_md5[0] = 0xD2F969F60C4D9270ULL;
  expected_md5[1] = 0x1F35021256BDCA3CULL;

  printf("Enter input: ");
  fgets(input, 17, stdin);
  input[strcspn(input, "\n")] = 0;

  md5String(input, md5_out);
  if ( !memcmp(expected_md5, md5_out, 16u) )
  {
    puts("Hash matched!");
    reverse_string(input, reversed_input);
    decrypt_bytestring(input, reversed_input);
  }
  else
  {
    puts("Hash mismatch :(");
  }
  return 0;
}
```

---

## 3. 演算法還原與反編譯細節辨析

### 3.1 `decrypt_bytestring` 中的 `alloca` 反編譯偽代碼陷阱

直接觀察 IDA 對 `decrypt_bytestring`（`0x1205`）生成的偽代碼時，會看到一段看似矛盾的邏輯：

```c
// Hex-Rays 原始偽代碼（存在堆疊指標別名誤導）
v5 = a1;                        // key 指標
v4 = a2;                        // iv 指標 [rbp-100h]
n = 112;
v2 = alloca(128);               // 動態下移 rsp！
dest = &v4;                     // 偽代碼誤將新 rsp 映射回 [rbp-100h]
memcpy(&v4, &precomputed, 0x70u);
AES_init_ctx_iv(v6, v5, v4);
AES_CBC_decrypt_buffer(v6, dest, n);
```

表面上看，`memcpy` 似乎把 `v4`（即傳入的 IV 指標 `a2`）覆蓋成了密文 `precomputed`。對照 `0x125d`～`0x12a0` 的真實組語即可釐清：

```asm
1211  mov     [rbp+var_F8], rdi      ; 保存 key 指標 (input)
1218  mov     [rbp+var_100], rsi     ; 保存 iv 指標 (reversed_input)
...
125d  sub     rsp, rax               ; alloca(128)：rsp 向下開闢新緩衝區
1260  mov     rax, rsp
1267  mov     [rbp+dest], rax        ; dest 指向新 rsp 緩衝區，並非 var_100
...
1273  lea     rcx, precomputed       ; .data @ 0x5060 (112 bytes)
1280  call    _memcpy                ; memcpy(dest, precomputed, 0x70)
1285  mov     rdx, [rbp+var_100]     ; rdx = iv = reversed_input（完好未損）
128c  mov     rcx, [rbp+var_F8]      ; rcx = key = input
12a0  call    AES_init_ctx_iv        ; AES_init_ctx_iv(ctx, input, reversed_input)
```

由於 `sub rsp, rax` 在執行期動態調整了堆疊指標，反編譯器將新的 `[rsp+0]` 誤別名為固定訊框偏移 `[rbp-100h]`。實際邏輯非常清晰：

$$\text{Plaintext} = \text{AES-128-CBC\_Decrypt}\Big(\text{key}=\text{input},\ \text{iv}=\text{reverse}(\text{input}),\ \text{ct}=\text{precomputed}[0\text{:}112]\Big)$$

### 3.2 金鑰長度與目標雜湊還原

1. **小端序雜湊轉換**：`x86-64` 為小端序，兩個 64-bit 常數在記憶體中的實際位元組序列為：
   - `0xD2F969F60C4D9270` $\rightarrow$ `70 92 4d 0c f6 69 f9 d2`
   - `0x1F35021256BDCA3C` $\rightarrow$ `3c ca bd 56 12 02 35 1f`
   - 組合為目標 MD5：`70924d0cf669f9d23ccabd561202351f`。
2. **長度約束**：`fgets(input, 17, stdin)` 限制輸入最多 16 個字元；同時 `AES_init_ctx_iv` 固定自 `input` 與 `reversed_input` 各讀取 **16 bytes**（AES-128），且兩塊堆疊緩衝區在 `main` 中均未 `memset` 清零。為使解密結果確定且可重現，正確輸入必然是**剛好 16 個位元組**的字串。
3. **題意線索與字典匹配**：題目名稱 `rocky` 既呼應電影 *Rocky* 的簡介，也雙關經典密碼字典 **`rockyou.txt`**。篩選 `rockyou.txt` 中長度恰好為 16 的詞條計算 MD5，唯一命中詞條為：
   ```text
   emergencycall911
   ```

---

## 4. 求解與跨架構指令級驗證

完整獨立腳本見 [solve.py](./solve.py)，實作了雙重驗證：
1. **純 Python 解密鏈**：驗證 `MD5(b"emergencycall911")` 並以 `iv = b"119llacycnegreme"` 解密提取自 `0x5060` 的 112 位元組密文，去除 PKCS#7 填充（`0x10` $\times 16$）。
2. **Unicorn `x86-64` 機器碼模擬自檢**：在 macOS Apple Silicon 環境下，透過 `LIEF` 將 ELF `LOAD` 區段映射至 Unicorn 模擬器記憶體，直接呼叫二進位檔原生的 `md5String`（`0x2ce4`）、`reverse_string`（`0x1199`）、`AES_init_ctx_iv`（`0x1687`）與 `AES_CBC_decrypt_buffer`（`0x263c`），確認模擬器輸出的記憶體緩衝區與純 Python 解密結果完全一致。

---

## 5. 驗證結果與收穫

```text
$ python3 DUCTF2025/01_rocky/solve.py
[+] Target MD5 : 70924d0cf669f9d23ccabd561202351f
[+] Matched Key: emergencycall911
[+] Flag       : DUCTF{In_the_land_of_cubicles_lined_in_gray_Where_the_clock_ticks_loud_by_the_light_of_day}
[+] Unicorn x86-64 instruction-level verification passed!
```

### 關鍵收穫
1. **警惕 `alloca` / VLA 對反編譯器的干擾**：當函式內出現動態堆疊配置（`sub rsp, rax`）時，反編譯器可能將動態堆疊區誤映射至既有局部變數，務必切回組語視圖核對 `rbp` 相對偏移。
2. **從演算法規格反推輸入約束**：未初始化的堆疊陣列配合 `fgets(..., 17, ...)` 與 AES-128 金鑰長度，直接將字典搜尋空間鎖定在 `len == 16` 的子集，大幅提升檢索效率。
