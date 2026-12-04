# [DownUnderCTF 2025] SwiftPasswordManager 三部曲（ClickMe / LoadMe / CrackMe）

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源賽事** | DownUnderCTF 2025（Reverse：Easy / Medium / Hard 三連關卡） |
| **檔案格式** | ELF 64-bit LSB PIE executable, x86-64（**Swift / SwiftCrossUI**，8.9 MB，保留符號）＋ 加密密碼庫 `passwords.spm`（210 bytes） |
| **SHA-256** | `swiftpasswordmanager`: `72d3d1e6eee075bf2066d99b4d9b833702e907ea1a54f3e684534db3d5adf65d`<br>`passwords.spm`: `d70dda38b7bae1083a903def7c881163059a5a10483caab7361cb89a0a778ac1` |
| **核心技術** | Swift 符號反修飾與 `SwiftCrossUI` 閉包定位、Swift 小字串（Small String）標記編碼解析、自訂二進位序列化與 43,690 輪 SHA-256 KDF + AES-256-GCM 解密、高階序列閉包與雙重 64-bit 雜湊逆向 |

---

## 2. Swift 二進位架構偵察

該執行檔為使用 **SwiftCrossUI** 與 **swift-crypto（BoringSSL）** 建置的桌面密碼管理器，體積達 8.9 MB。在 IDA Pro 9.1（內建 `libSwiftDemangle`）中直接以模組前綴 `SwiftPasswordManager` 過濾函式表，濾除 UI 佈局泛型包裝（`TupleView` / `VStack` / `HStack` / Value Witness）後，所有三道關卡皆清晰對應至獨立區塊：

- **Part 1 — `ClickMe`（Easy）**：`ContentView.body` 工具列停用按鈕（`View.disabled(true)` @ `0x35b6b0`）綁定的點擊閉包 `0x35c580`。
- **Part 2 — `LoadMe`（Medium）**：`SPMFileManager.save(entries:to:password:)`（`0x3571d0`）與 `BinaryEncoder.encode([LoginEntry])`（`0x3560e0`）。
- **Part 3 — `CrackMe`（Hard）**：自訂雜湊擴充 `String.h() -> UInt64`（`0x355d90`）與主驗證閉包 `0x35e630` 及其四個編譯器特化序列閉包（`0x358ea0`、`0x359010`、`0x359280`、`0x363090`）。

---

## 3. Part 1 — ClickMe（停用按鈕中的仿射 XOR 解密）

在工具列閉包 `0x35b6b0` 中可見第三顆按鈕被加上 `View.disabled(1)` 呈現反灰狀態，其底層綁定的非同步彈窗閉包位於 `0x35c580`：

```c
// 0x35c580 關鍵解密迴圈
uint8_t key = 17; // 0x11
for (int i = 40; i != 112; ++i) {
    out[i - 40] = key ^ outlined_var_562CC8[i];
    key += 38;    // 0x26 (mod 256)
}
```

自 `.rodata @ 0x562cc8 + 40` 提取 72 bytes 並套用 $k_i = (17 + 38i) \bmod 256$ 解密，直接得到第一關 Flag：

```text
DUCTF{just_because_the_button_is_greyed_out_doesnt_mean_you_cant_use_it}
```

---

## 4. Part 2 — LoadMe（SPM1 密碼庫格式與 43,690 輪 SHA-256 KDF）

題目提供一份由該程式儲存的 `passwords.spm`（210 bytes）及主密碼 `DUCTF2025!`，但程式內未實作載入按鈕。反編譯 `SPMFileManager.save`（`0x3571d0`）與 `BinaryEncoder.encode`（`0x3560e0`）完整還原加密儲存規範：

### 4.1 `SPM1` 檔案容器格式

| 偏移 | 長度 | 欄位說明（小端序） | `passwords.spm` 實測值 |
| :--- | :---: | :--- | :--- |
| `0x00` | 4B | 魔數 Magic | `"SPM1"` |
| `0x04` | 4B | 版本號 `uint32` | `1` |
| `0x08` | 2B + 32B | `salt_len (u16)` ＋ `salt` | `32` bytes 隨機鹽 |
| `0x2A` | 2B + 12B | `nonce_len (u16)` ＋ `nonce` | `12` bytes AES-GCM Nonce |
| `0x38` | 2B + 16B | `tag_len (u16)` ＋ `tag` | `16` bytes GHASH 驗證標籤 |
| `0x4A` | 4B + 132B | `ct_len (u32)` ＋ `ciphertext` | `132` bytes 密文（總長 $78 + 132 = 210$ bytes） |

### 4.2 金鑰衍生與二進位條目解析

- **KDF（`0x3571d0` 行 250～490）**：初始設 $K_0 = \text{UTF8}(\text{"DUCTF2025!"})$，執行 **`43,690`（`0xAAAA`）次**迭代：
  $$K_{t} = \text{SHA-256}(K_{t-1} \parallel \text{salt}), \quad t = 1, \dots, 43690$$
- **加密與序列化**：以 $K_{43690}$ 作為 `AES-256-GCM` 金鑰對 `BinaryEncoder` 編碼的條目流加密。明文格式為 `count (u32)` 接續各筆 `LoginEntry`：`UUID (16B)` ＋ 4 個長度前綴（`u32` + UTF-8）字串（`title`、`username`、`password`、`notes`）＋ 兩個 `int64` Unix 時間戳（`createdAt`、`modifiedAt`）。

解密並通過 128-bit GHASH 驗證後，唯一一筆紀錄的 `notes` 欄位即為第二關 Flag：

```text
title="computer", username="user", password="cool password"
notes="DUCTF{the_password_is_cool_but_the_flag_is_even_cooler}"
```

---

## 5. Part 3 — CrackMe（Swift 高階閉包約束與雙重 64-bit 雜湊）

在詳情頁密碼輸入回呼 `0x35e630` 中內聯了 `checkCrackMePassword(s:)`。理解 **Swift Small String（小字串）編碼**是讀懂反編譯常數的關鍵：在 64-bit 平台下，長度 $\le 15$ 的 ASCII 字串直接內聯於 `(low64, high64)` 兩個暫存器中，其中 `high64` 最高位元組為 `0xE0 | len`，`low64` 以小端序直接儲存字元（例如 `(0x5544, 0xE200000000000000)` 即 `"DU"`）。

### 5.1 自訂 64-bit 雜湊 `String.h()`（`0x355d90`）

```python
def swift_string_h(s: str) -> int:
    v0, v1 = 2166136261, 16777619
    for idx, b in enumerate(s.encode("utf-8")):
        v0 = (rol64(v0, 7) ^ b) & 0xFFFFFFFFFFFFFFFF
        v1 = (33 * v1 + b * (idx + 1)) & 0xFFFFFFFFFFFFFFFF
    return (v0 ^ rol64(v1, 32)) & 0xFFFFFFFFFFFFFFFF
```

### 5.2 全部 8 組約束拆解

設輸入格式為 `DUCTF{` ＋ 29 字元核心串 `s[0..28]` ＋ `.}`（由 `hasPrefix("DU")`、`hasSuffix(".}")`、`full[2..5] == "CTF{"` 與 `s.count == 29` 鎖定）：

1. **固定字元**：`s[0] = 'c'`、`s[26] = 'd'`、`s[27] = '.'`、`s[28] = '.'`。
2. **特化 `compactMap`（`0x359010`）**：篩選 $2 \le i < 8$ 且 $(i + 2) \equiv 0 \pmod 3$ 的索引（即 `i = 4, 7`），比對小字串 `0x6735`（`"5g"`）$\implies$ `s[4] = '5'`, `s[7] = 'g'`。
3. **特化 `compactMap`（`0x358ea0`）**：取 `reversed(s[0:8])` 的偶數位置 `t = [s[7], s[5], s[3], s[1]]`，逐項滿足 `t[0]='g'`、`t[1]=105('i')`、`(t[2]+111) & 0xFF == 159('0')`、`t[3]` 為偶數且 `(t[3]+103)//2 == 103('h')` $\implies$ `s[1]='h', s[3]='0', s[5]='i'`。
4. **平方索引單字元雜湊（`0x363090` + `0x562d40`）**：計算 `String(s[k*k]).h()`（$k = 1 \dots 5$，索引 `1, 4, 9, 16, 25`）並比對靜態陣列 `0x562d40 + 32` 中的 5 個 `UInt64`，直接反查單字元雜湊表得 `s[1]='h', s[4]='5', s[9]='A', s[16]='0', s[25]='R'`。
5. **兩組 $3 \times 3$ 整數線性方程組（`z3` 求解）**：
   - 針對 `(s[2], s[6], s[8])`：$a+2b+3c=552,\ 4a+5b+6c=1404,\ 6a+8b+9c=2145 \implies \text{'o', 'N', '\_'}$。
   - 針對 `(s[14], s[15], s[24])`：$x+2y+3z=383,\ 4x+5y+6z=959,\ 9(x+z)+8y=1641 \implies \text{'5', 'W', '4'}$。
6. **交錯拉鍊反轉（`0x359280`）**：`zip(s[10:14], s[20:24]).flatMap { [$0, $1] }.reversed()` 等於小字串 `0x5F317035345F7368`（`"hs_45p1_"`），反轉拆奇偶得 `s[10:14] = "_p4s"`、`s[20:24] = "15_h"`。
7. **成對互換與 $\pm 1$ 偏移（`0x35e630` 行 1549～1726）**：對 `s[16:20]` 每兩字元執行 `chr(s[16+i+1] - 1) + chr(s[16+i] + 1)`，比對小字串 `0x655E3171`（`"q1^e"`），逆推得 `s[16:20] = "0rd_"`（且與步驟 4 所得 `s[16]='0'` 互驗吻合）。
8. **全局雙向 64-bit 雜湊終檢**：完整拼出 `s = "cho05iNg_A_p4s5W0rd_15_h4Rd.."`，驗證 `s.h() & 0xFFFFFFFF == 0xd890bab5` 與 `(reversed(s).h() >> 32) == 0x80dd5386` 雙雙命中！

---

## 6. 統一求解腳本與驗證結果

完整獨立腳本見 [solve.py](./solve.py)（同時解出三關並附 `LIEF` 靜態常數區段一致性校驗）：

```text
$ python3 DUCTF2025/06_swift_password_manager/solve.py
[1/3 ClickMe] Flag : DUCTF{just_because_the_button_is_greyed_out_doesnt_mean_you_cant_use_it}
[2/3 LoadMe ] Entry: title='computer', user='user', pw='cool password'
[2/3 LoadMe ] Flag : DUCTF{the_password_is_cool_but_the_flag_is_even_cooler}
[3/3 CrackMe] Flag : DUCTF{cho05iNg_A_p4s5W0rd_15_h4Rd...}
[+] All 3 challenges verified (Affine-XOR + AES-256-GCM GHASH + dual 64-bit String.h)!
[+] LIEF Swift ELF static constants & passwords.spm binary integrity verified!
```

### 關鍵收穫
1. **掌握 Swift 二進位常數與 ABI 慣例**：辨識 Swift Small String 標記（`0xE1`～`0xEF`）與 `_ContiguousArrayStorage` 32-byte 物件頭偏移，可大幅加速 Swift 程式的靜態反編譯解讀。
2. **交叉約束能即時糾正逆向偏差**：在 `CrackMe` 步驟 7 中，正是步驟 4 的單字元雜湊 `s[16]='0'` 立刻提示出成對字元存在「先互換再偏移」的附加操作，隨後獲得正反 64-bit 雜湊雙重驗證。
