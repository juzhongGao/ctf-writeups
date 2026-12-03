# [DownUnderCTF 2024] rusty_vault

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源賽事** | DownUnderCTF 2024（Reverse / Easy） |
| **檔案格式** | ELF 64-bit LSB PIE executable, x86-64（Rust 編譯，保留符號 `not stripped`） |
| **SHA-256** | `57603cfb0b1d38b9da1d292f14ad4aefdadcbcca24df3e665e5ed9b8a9ccd9f5` |
| **核心技術** | Rust `Vec`/`String`/`Result` 記憶體佈局逆向、內聯標準庫噪音過濾、LLVM SIMD 常數拆分還原、`AES-256-GCM` 對稱認證加密逆推 |

---

## 2. 初步偵察與關鍵邏輯定位

Rust 二進位檔通常靜態連結大量標準庫（`std` / `core` / `alloc`）與 `gimli` 堆疊回溯代碼（檔案大小約 444 KB）。使用 IDA Pro 9.1 載入後，直接以 Crate 名稱過濾函式列表（`*rusty_vault*`），可立即跳過數百個執行期輔助函式，定位唯一業務入口：

- `_ZN11rusty_vault4main17h33c04fad0008f474E`（`rusty_vault::main` @ `0x8cf0`，大小 `0x53c`）

檢查該函式的呼叫圖（Callees）與 `.rodata` 字串參考（`0x4a094`），可見程式使用了 RustCrypto 生態系的 **`aes` + `aes-gcm`（`aead::Aead`）** crate：
- `<aes::ni::Aes256Enc as crypto_common::KeyInit>::new` / `aes::soft::fixslice::aes256_key_schedule`
- `<aes_gcm::AesGcm<Aes, NonceSize, TagSize> as core::convert::From<Aes>>::from`（`0xa660`）
- `<Alg as aead::Aead>::encrypt`（`0xa180`）

---

## 3. Rust 結構與演算法還原

### 3.1 LLVM 對 `vec![...]` 常數陣列的拆分最佳化（關鍵細節）

在 `rusty_vault::main` 開頭（`0x8d17`～`0x8d57`），程式在堆積上配置了 60 bytes 的目標密文緩衝區 `expected_ct`：

```asm
8d17  call    cs:__rust_alloc_ptr          ; _rust_alloc(size=60, align=1)
8d26  mov     rbx, rax
8d29  movaps  xmm0, cs:xmmword_4A000       ; [0x00..0x10] 來自 .rodata
8d30  movups  xmmword ptr [rax], xmm0
8d33  movaps  xmm0, cs:xmmword_4A010       ; [0x10..0x20] 來自 .rodata
8d3a  movups  xmmword ptr [rax+10h], xmm0
8d3e  movaps  xmm0, cs:xmmword_4A020       ; [0x20..0x30] 來自 .rodata
8d45  movups  xmmword ptr [rax+20h], xmm0
8d49  mov     rax, 6179CBE7049F1890h       ; [0x30..0x38] 內嵌於 .text 指令立即數！
8d53  mov     [rbx+30h], rax
8d57  mov     dword ptr [rbx+38h], 385BD95Ch ; [0x38..0x3C] 內嵌於 .text 指令立即數！
```

這是一個典型的 **LLVM 常數向量化陷阱**：60 bytes 並非連續存放在 `.rodata` 的 `0x4A000`～`0x4A03C`（實際上 `0x4A030` 緊接著的是 `"Errorcalled ..."` 字串），而是前 48 bytes 打包成 3 個 XMM 常數，尾部剩餘的 12 bytes 則直接編譯為 `.text` 段的 `mov` 立即數。必須將兩處拼接，才能得到完整的 60-byte 目標資料。

### 3.2 過濾內聯的 `str::trim_end()` 迴圈

反編譯 `0x8ec6`～`0x905b` 時，會看到 `Stdin::read_line` 之後緊跟著近百行反向遍歷位元組、解碼 UTF-8 codepoint 並查詢 `core::unicode::unicode_data::white_space::WHITESPACE_MAP` 的複雜分支。

根據其「由字串尾端向前掃描 Unicode 空白字元，遇到第一個非空白字元即截斷長度 `v18 = v11 - ptr`」的特徵，可立即判定這是編譯器內聯展開的 `input.trim_end().as_bytes()`，而非自訂混淆邏輯。

### 3.3 Rust ABI 佈局與 AEAD 加密比對漏洞

還原後的 `rusty_vault::main` 等價 Rust 邏輯如下：

```rust
fn main() {
    let expected: Vec<u8> = vec![/* 60 bytes */];
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&KEY_4A074)); // 32 bytes
    let nonce = Nonce::from_slice(&NONCE_4A068);                           // 12 bytes

    print!("Enter the password to unlock the vault: \n");
    let mut input = String::new();
    std::io::stdin().read_line(&mut input).unwrap();
    let trimmed = input.trim_end().as_bytes().to_vec();

    let encrypted = cipher.encrypt(nonce, trimmed.as_ref()).unwrap();
    if encrypted == expected {
        println!("Congratulations, you have opened the vault.");
    } else {
        println!("nope");
    }
}
```

在組語層面（`0x90be`～`0x90fb`）：
- `<Alg as aead::Aead>::encrypt(&res, &cipher, &unk_4A068, ptr, len)` 透過隱藏首參數返回 `Result<Vec<u8>, aead::Error>`。
- Rust 利用 Niche Optimization 以 `cap == 0x8000000000000000` 表示 `Err`；成功時返回三元組 `(cap, ptr, len)`，接著檢查 `len == 60 && bcmp(expected, ptr, 60) == 0`。

**設計缺陷**：開發者將可逆的對稱式認證加密（`AES-256-GCM`）當作單向密碼雜湊使用，且 32-byte Key（`0x4A074`）與 12-byte Nonce（`0x4A068`）均硬編碼於執行檔中。60 bytes 輸出由 **44 bytes 密文**與 **16 bytes GHASH 驗證標籤（Tag）**組成，可直接逆向解密。

---

## 4. 求解與自動化常數校驗

完整獨立腳本見 [solve.py](./solve.py)：
1. 將 60-byte 目標拆分為 `ciphertext = target[:44]` 與 `tag = target[44:]`，以提取出的 `AES_256_KEY` 與 `AES_GCM_NONCE` 執行 `AES.MODE_GCM.decrypt_and_verify`，在還原明文的同時透過 128-bit GHASH 標籤證明所有提取位元組零誤差。
2. 當本機存在原始 ELF 時，自動利用 `LIEF` 讀取 `.rodata` 並搭配 `Capstone` 反組譯 `0x8d49`～`0x8d5e` 指令流提取立即數，驗證腳本內嵌常數與原始二進位檔完全一致。

---

## 5. 驗證結果與收穫

```text
$ python3 DUCTF2024/02_rusty_vault/solve.py
[+] AES-256 Key  : 9587e8e7dec03c28a28ca1f7352723816c216e10714a620b9e367893389690cf
[+] GCM Nonce    : ff067245c6ae7b9fc136d48e
[+] Recovered Pw : DUCTF{enCrypTi0n_I5_NoT_Th3_S@me_as_H@sh1ng}
[+] GHASH tag & forward encryption self-check passed!
[+] LIEF + Capstone ELF constant & immediate extraction verified!
```

### 關鍵收穫
1. **Rust 逆向降噪技巧**：優先以 Crate 名稱過濾函式表，並留意 `WHITESPACE_MAP`、`unwrap_failed` 及 Niche Optimization（如 `0x8000000000000000` 錯誤標記）等標準庫編譯特徵，避免陷入無關的 UTF-8 邊界檢查程式碼。
2. **注意向量化常數的尾部拼接**：非 16 倍數長度的位元組陣列常被編譯器拆成「`.rodata` XMM 向量 ＋ `.text` 立即數賦值」兩部分，提取密文時務必核對實際寫入長度（60 bytes）。
