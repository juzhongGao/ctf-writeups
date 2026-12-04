# [DownUnderCTF 2025] bilingual

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源賽事** | DownUnderCTF 2025（Reverse / Medium） |
| **檔案格式** | Python 腳本 `bilingual.py` ＋ 內嵌 zlib/Base64 壓縮之 **Windows PE32+ x86-64 DLL**（`helper.dll` / `hello.bin`，40,960 bytes） |
| **SHA-256** | `bilingual.py`: `a43bae13701a7b37b354956fa59efd7d3675ef18a20fecbc7a38502d0feb5088`<br>`hello.bin`: `43cb1302dbd2fc90b91963fd76b3c26b3b9a4f0078fd5a2e003e4da9ed096f84` |
| **核心技術** | Python `ctypes` 與原生 DLL 雙向回呼（Callback）分析、跨函式有狀態全域金鑰拼接、RC4 + djb2-XOR 自校驗表達式還原、UTF-16LE 字串原地變異分析、macOS 上跨平台 Unicorn 模擬 Windows x64 DLL |

---

## 2. 初步偵察與雙語言架構分析

閱讀 `bilingual.py` 可見其將 `DATA` 欄位經 `base64.b64decode` 與 `zlib.decompress` 解出一個名為 `hello.bin` 的 Windows x64 DLL（內部匯出模組名 `helper.dll`），並透過 `ctypes` 依序呼叫五個匯出函式：

| 匯出函式 | 實際實作位址 | Python 傳參與互動機制 |
| :--- | :---: | :--- |
| `Check1` | `0x1800016f0` | 直接傳入 12 字元 Python `str`（Windows `ctypes` 預設轉為 UTF-16LE `wchar_t*`） |
| `Check2` | `0x180001720` | 傳入 Python 回呼 `callback(i) -> ord(password[i - 3]) + 3` |
| `Check3` | `0x1800017b0` | 傳入函式指標表 `CallbackTable{ E = lambda expr: int(eval(expr)) }` |
| `Check4` | `0x180001ae0` | 同上，由 DLL 動態解密出 Python 表達式寬字串並回呼 `eval()` 求值 |
| `Decrypt` | `0x180001fb0` | 傳入 UTF-8 密碼與 Base64 解碼後的 54-byte `FLAG` 密文，原地 RC4 解密 |

此外，`.data` 段開頭 `0x180009000` 預先填滿了 8 個 `0xCC` 位元組，作為貫穿 `Check1` $\rightarrow$ `Check2` $\rightarrow$ `Check4` 的**有狀態 RC4 金鑰槽 `key[0..7]`**。

---

## 3. 逐層驗證邏輯與演算法還原

### 3.1 `Check1`（`0x1800016f0`）與 `Check2`（`0x180001720`）

1. **`Check1_0`**：
   - 驗證 `(*a1 ^ 0x43) == 11` $\implies$ `pw[0] = 0x43 ^ 11 = 0x48 = 'H'`。
   - **副作用**：寫入 `key[0] = pw[0] | 0x72 = 0x7A`。
2. **`Check2_0`**：
   - 呼叫 `v3 = key[0] ^ cb(8)` 並要求 `v3 == 9` $\implies$ `ord(pw[5]) + 3 = 0x7A ^ 9 = 115` $\implies$ `pw[5] = 'p'`。
   - 呼叫 `v5 = cb(9) + v3` 並要求 `v5 == 116` $\implies$ `ord(pw[6]) + 3 = 107` $\implies$ `pw[6] = 'h'`。
   - **副作用**：寫入 `key[1] = ~(116 + 30) & 0xFF = 0x6D`。

### 3.2 `Check3`（`0x1800017b0`）：動態組裝 Python 約束式

`Check3_0` 先以迴圈對寬字元常數 XOR 還原 `"PASSWORD"`，逐字呼叫 `eval("ord(PASSWORD[0..11])")` 存入棧上 `uint16_t v15[12]`。核對 `0x180001907`～`0x1800019a7` 的 Windows x64 可變參數傳遞偏移後，其交給 Python `eval()` 的表達式為：

```python
f"{p[8]} + 2 == {p[11]} and {p[7]} == {p[8]} and ({p[11]} - {chr(p[4])}) == {p[11]} "
f"and {p[7]} > 48 and {p[7]} < 57 and {p[8]} > 48 and {p[8]} < 57 and {p[11]} > 48 and {p[11]} < 57"
```

由此立得：
- `({p[11]} - {chr(p[4])}) == {p[11]}` 在 Python 語法下要求 `chr(p[4])` 為數字字面值 `0`，即 **`pw[4] = '0'`**；
- `pw[7] == pw[8]` 且 `pw[11] == pw[8] + 2`，三者均為 `'1'..'8'`（ASCII `49..56`），僅剩 6 組候選數字（`d = '1'..'6'`）。

### 3.3 `Check4`（`0x180001ae0`）：有狀態 RC4 解密鏈與寬字串原地變異

`Check4_0` 內部使用兩個核心輔助函式：
- `sub_1800013F0`：標準 RC4（S-box 初始化採 SSE2 向量化生成 `0..255`，隨後標準 KSA 與 PRGA）；
- `sub_180001630`：針對 UTF-16LE 寬字串計算 **djb2-XOR**（初值 `5381`，逐位元組 `h = (h * 33) ^ byte`）；
- `sub_180002060`：複製密文 $\rightarrow$ 以 `&byte_180009000` 為金鑰 RC4 解密 $\rightarrow$ 校驗 djb2-XOR 雜湊是否吻合。

執行鏈分為三個階段：
1. **第一層（2-byte 金鑰 `key[0:2] = [0x7A, 0x6D]`）**：
   - 解密 26-byte `blob1` 並命中雜湊 `1653858040`，還原寬字串 **`"int(KEY[0:4])"`**；
   - 對照 `bilingual.py` 全域變數 `KEY = '68592cb91784620be98eca41f825260c'`，求得 `v7 = 6859`（`0x1ACB`）。
   - 接著補齊金鑰槽其餘位元組：`key[3] = (v7 >> 3) ^ 0x36 = 0x6F`、`key[4] = ord(pw[1])`、`key[5] = ord(pw[2])`、`key[6] = ord(pw[1]) ^ ord(pw[2]) ^ ord(pw[3]) ^ 0x10`（`key[2]` 與 `key[7]` 維持 `.data` 初始值 `0xCC`）。
2. **第二層（8-byte 金鑰搜尋 `pw[1..3]`）**：
   - `blob2`（32 bytes）與 `blob3`（34 bytes）共用完整 8-byte `key` 解密，且明文必為合法 UTF-16LE ASCII（奇數索引位元組必為 `0x00`）並分別命中 `0x069FA99D` 與 `0xA7D53695`。
   - 枚舉三個字母僅 $26^3 = 17,576$ 種組合，毫秒級鎖定唯一解 **`pw[1..3] = "ydr"`**（`key[6] = 0x7F`），同時解開兩段隱藏表達式：
     - `blob2` $\rightarrow$ **`"ord(PASSWORD[9])"`**
     - `blob3` $\rightarrow$ **`"int(KEY[0:2], 16)"`**
3. **寬字串原地竄改（In-Place Mutation）鎖定 `pw[9..10]`**：
   - `0x180001d57`～`0x180001d6c` 直接將緩衝區內的 `"int(KEY[0:4])"` 覆寫成 **`"int(KEY[11:13])"`**（求值為 `46`），並檢查 `(ord(pw[9]) ^ (v7 & 0x64)) == 46` $\implies$ `ord(pw[9]) = 46 ^ 64 = 110 = 'n'`。
   - `0x180001d99`～`0x180001dae` 直接將 `"ord(PASSWORD[9])"` 的字元 `'9'` 減 8 得 `'1'`、補 `'0'` 與 `"])"` 變成 **`"ord(PASSWORD[10])"`**，並檢查其等於 `int(KEY[0:2], 16) - 7 = 0x68 - 7 = 97 = 'a'`。

最後以 `Check3` 剩餘的 6 組數字候選對 `FLAG_CT` 執行 RC4 解密，唯一產出可列印明文的密碼為 **`Hydr0ph11na3`**（澳洲海蛇亞科 *Hydrophiinae* 的 Leet 拼法）。

---

## 4. 求解與跨平台 Unicorn Windows-DLL 驗證

完整獨立腳本見 [solve.py](./solve.py)：
1. **純 Python 離線求解**：完整重現狀態金鑰推進、毫秒級搜尋 `pw[1..3]`、解密三層表達式並還原唯一明文 Flag，無須任何外部執行檔。
2. **macOS 上模擬執行 Windows PE64 DLL**：當本機存在 `hello.bin` 時，利用 `pefile` + `Unicorn` 將 Windows DLL 映射至原基底位址 `0x180000000`，以 Windows x64 呼叫約定（`RCX/RDX/R8/R9`）橋接 Python 回呼函式與 IAT（`memcpy`/`memset`），直接跑通原生 DLL 內的 `Check1`、`Check2`、`Check4` 與 `Decrypt` 機器碼！

---

## 5. 驗證結果與收穫

```text
$ python3 DUCTF2025/05_bilingual/solve.py
[+] Decrypted Check4 Exprs : ['int(KEY[0:4])', 'ord(PASSWORD[9])', 'int(KEY[0:2], 16)']
[+] Recovered Password     : Hydr0ph11na3
[+] Flag                   : DUCTF{the_problem_with_dynamic_languages_is_you_cant_c_types}
[+] Unicorn Windows-PE64 DLL emulation (Check1/Check2/Check4/Decrypt + callbacks) passed!
```

### 關鍵收穫
1. **跨語言邊界的資料狀態追蹤**：透過檢查 `.data @ 0x180009000` 的全程式交叉參照（Xref），迅速看清未寫入的 `key[2]`/`key[7]` 沿用靜態初始值 `0xCC`，避免遺漏隱式狀態。
2. **無 Windows 環境也能動態驗證 PE DLL**：只要原生函式不依賴作業系統核心物件，透過 `pefile` 映射映像並掛鉤 IAT 與回呼 stub，在 macOS Apple Silicon 上一樣能用 `Unicorn` 完成 Windows x64 DLL 的真實指令級驗證。
