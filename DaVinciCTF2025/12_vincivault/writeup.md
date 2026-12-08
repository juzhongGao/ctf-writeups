# [DaVinciCTF 2025] VinciVault

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | DaVinciCTF 2025 — Reverse Engineering (`VinciVault`) |
| **檔案格式** | iOS `.ipa`（內含 `Payload/VinciVault.app/VinciVault`：Fat Mach-O 通用執行檔，含 `armv7` / `arm64` / `arm64e` 三架構；Objective-C UIKit） |
| **SHA-256** | `VinciVault.ipa`：`ca26c55ad4601f0f633c0b0c2ae4fdb77ef4fe9966e00694724dc7675a6ef6f3`<br>`Payload/VinciVault.app/VinciVault`：`b0919ba2061a817d5314a00f28958aabb63f41d75c3f89eaf59170bc341f37b8` |
| **保護 / 特徵** | 未剝離符號（保留完整 Objective-C 類別與方法名稱）、無最佳化（`-O0` 編譯特徵明顯）、三架構切片邏輯完全一致 |
| **核心技術** | iOS Fat Mach-O 多架構分析、Objective-C `CFString` / `__objc_selrefs` 交叉解析、循環金鑰 XOR 還原、Unicorn ARM64 模擬 `_objc_msgSend` 執行驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

將 `VinciVault.ipa` 解壓縮後，`Payload/VinciVault.app/` 內僅有一個可執行檔 `VinciVault`、`Info.plist`（`CFBundleIdentifier` 為 `com.oppida.vincivault`）、一張 1222×754 PNG 圖片 `image.png` 以及空白圖示佔位檔。檢驗 `image.png` 的 PNG chunk 序列確認其僅包含標準影像區塊且無尾端附加資料，純粹作為畫面背景（`viewDidLoad` 由 `/Library/Application Support/VinciVault/image.png` 載入）。

使用 `lipo -info` 與 `nm -arch arm64 -m` 檢視 `VinciVault`，發現其包含 `armv7`、`arm64`、`arm64e` 三個 Mach-O 切片，核心業務集中於 `DVCTFRootViewController`：

- `-[DVCTFRootViewController viewDidLoad]`（`0x100005034`）：建立背景圖片、密碼輸入框（`Entrez le mot de passe`）、驗證按鈕（`Valider`）與結果標籤。
- `-[DVCTFRootViewController checkPassword]`（`0x10000571c`）：驗證輸入密碼並觸發解密。
- `-[DVCTFRootViewController decryptFlagWithKey:]`（`0x10000588c`）：使用密碼金鑰對內嵌整數陣列執行解密並回傳 Flag。

透過 `otool -arch arm64 -v -s __TEXT __cstring` 並結合 LIEF 解析 `(__DATA,__cfstring)`（`0x100008078`～`0x100008158`），可列出全部字串字面常數：

| `CFString` 位址 | 字串編碼 | 內容 | 用途 |
| :--- | :---: | :--- | :--- |
| `0x100008078` | ASCII | `/Library/Application Support/VinciVault/image.png` | 背景圖片路徑 |
| `0x100008098` | ASCII | `Entrez le mot de passe` | 輸入框提示文字 |
| `0x1000080b8` | ASCII | `Valider` | 送出按鈕文字 |
| `0x1000080d8` | ASCII | `SherbetLemon` | 正確通關密碼 |
| `0x1000080f8` | UTF-16LE | `Flag déchiffré: %@` | `NSLog` 輸出格式字串 |
| `0x100008118` | ASCII | `Mauvais mot de passe!` | 密碼錯誤提示 |
| `0x100008138` | ASCII | `%C` | 逐字元格式化串接 |

---

## 3. 演算法與約束還原

以 `otool -arch arm64 -tV` 反組譯 `checkPassword` 與 `decryptFlagWithKey:`，同時以 LIEF 還原 `(__DATA,__objc_selrefs)`（`0x100009100`～`0x100009158`）的真實 selector 名稱（修正 `otool` 將 `numberWithInt:` 誤標為 `setText:` 的註解誤差）。

### 3.1 密碼比對（`checkPassword` @ `0x10000571c`）

```objc
// 0x10000571c: -[DVCTFRootViewController checkPassword]
- (void)checkPassword {
    NSString *secret = @"SherbetLemon";
    NSString *input = self.passwordField.text;
    if ([input isEqualToString:secret]) {
        NSString *flag = [self decryptFlagWithKey:secret];
        [self.resultLabel setText:flag];
        NSLog(@"Flag déchiffré: %@", flag);
    } else {
        [self.resultLabel setText:@"Mauvais mot de passe!"];
    }
}
```

### 3.2 密文陣列與循環 XOR 解密（`decryptFlagWithKey:` @ `0x10000588c`）

在 `decryptFlagWithKey:` 中，程式依序呼叫 18 次 `+[NSNumber numberWithInt:]` 並組裝成 `NSArray`（`+[NSArray arrayWithObjects:count:]`，`count = 0x12 = 18`）。在 `arm64` 切片中，編譯器將重複出現的立即數 `0x26`（索引 2、3）與 `0x5d`（索引 9、11）暫存於 `[sp, #0x58]` 與 `[sp, #0x5c]` 重用；與 `armv7`、`arm64e` 切片交互比對後，確認三個架構的 18 個密文整數完全相同：

```objc
// 0x10000588c: -[DVCTFRootViewController decryptFlagWithKey:]
- (NSString *)decryptFlagWithKey:(NSString *)key {
    NSArray<NSNumber *> *encrypted = @[
        @0x17, @0x3e, @0x26, @0x26, @0x24, @0x1e, @0x3d, @0x13, @0x09,
        @0x5d, @0x19, @0x5d, @0x0c, @0x2a, @0x56, @0x41, @0x10, @0x18
    ];
    NSMutableString *result = [NSMutableString string];
    for (NSUInteger i = 0; i < encrypted.count; i++) {
        // 對應 ARM64: udiv + mul + subs 取模，characterAtIndex: 取 16-bit unichar，eor 做 XOR
        unichar ch = (unichar)(encrypted[i].intValue ^ [key characterAtIndex:(i % key.length)]);
        [result appendFormat:@"%C", ch];
    }
    return result;
}
```

數學表達式（$K = \text{"SherbetLemon"}$，$|K| = 12$）：

$$P_i = C_i \oplus K_{i \bmod 12}, \qquad i \in \{0, 1, \dots, 17\}$$

---

## 4. 求解器設計與實作

由於解密為純粹的循環金鑰 XOR 且密文長度固定為 18 位元組，可直接於離線環境瞬間還原。

為達到二進位等級的零誤差驗證，[solve.py](./solve.py) 同時實作兩套獨立路徑並比對結果：
1. **純數學還原**：將提取出的 18 個常數與 `"SherbetLemon"` 逐位元組循環 XOR。
2. **Unicorn Engine ARM64 實機執行驗證**：完整內嵌 `VinciVault`（`arm64` slice `0x10000588c`～`0x100005e2c`）共 1,440 位元組原始 ARM64 機器碼，掛載輕量 `_objc_msgSend` 與 `_objc_storeStrong` 分派器（依 `x1` selector 模擬 `NSNumber`、`NSArray`、`NSString`、`NSMutableString` 與 Apple ARM64 ABI 堆疊傳遞可變引數 `appendFormat:`），直接以原始指令回傳解密字串。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[+] 通關密碼 (checkPassword)      : SherbetLemon
[+] 數學循環 XOR 解密 (18 bytes)  : DVCTF{I_l0v3_B33r}
[+] Unicorn ARM64 原始機器碼實機驗證: DVCTF{I_l0v3_B33r}
[+] 雙重驗證 100% 吻合！
```

最終 Flag：
```text
DVCTF{I_l0v3_B33r}
```

### 關鍵收穫
1. **Fat Mach-O 多架構核對習慣**：遇到包含 `armv7`、`arm64`、`arm64e` 的通用 Mach-O 時，務必快速核對各切片字串與核心常數是否一致，避免遺漏特定架構獨有的彩蛋或條件編譯分支。
2. **勿盲信反組譯器自動註解**：`otool -tV` 在連續呼叫 `_objc_msgSend` 並透過暫存器快取 selector 指標（`ldr x1, [x8, #0x118]`）時，可能延用上一個 selector 的註解文字（本題誤標為 `setText:`），必須直接從 `(__DATA,__objc_selrefs)` 解析真實指標，或直接透過模擬執行驗證。
3. **ARM64 Objective-C `appendFormat:` 可變引數慣例**：Apple ARM64 ABI 將所有 variadic 參數一律置於堆疊頂端（`[sp]`），與一般參數暫存器 `x2..x7` 分離；在 Unicorn 模擬 `_objc_msgSend` 時正確讀取 `[sp]` 即可無縫執行原生 `NSMutableString` 格式化迴圈。
