# [HeroCTF 2025] Freeda Native Hook (`freeda3`)

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源賽事** | HeroCTF 2025（Android Reverse / Native Hook） |
| **檔案格式** | Android APK (`app-ctf.apk`，6.65 MB；內含 `classes.dex`、`libv3.so` 與 `libtoolChecker.so`，本分析以 `arm64-v8a/libv3.so` 9.9 KB 為準，ELF64 ARM64 Stripped） |
| **SHA-256** | `app-ctf.apk`: `cce14ee43b8626a198ad1ae1490408757104da1083f384bc46d2996c8c6a3bf0`<br>`lib/arm64-v8a/libv3.so`: `878d68cb5e221a46dbeedf14345cdc6e42697d16b6a7c8554cebd8a21345638a` |
| **保護 / 特徵** | 原生層實作多維度 Root／Frida／反除錯檢查（`check_root`），Flag 解密函式經控制流平坦化（CFF）與不透明謂詞干擾 |
| **核心技術** | `jadx` DEX 分析、ARM64 ELF 符號與 PLT/GOT 還原、原生環境檢查盤點、控制流平坦化（CFF）與仿射置換＋循環右移解密還原、Unicorn ARM64 端對端 JNI 模擬 |

---

## 2. 初步偵察與關鍵邏輯定位

以 `jadx -d jadx_out --no-res app-ctf.apk` 反編譯 DEX 後，應用套件 `com.heroctf.freeda3` 相當精簡：

- **`MainActivity.java`**：按下 `submitButton` 後將輸入字串交給 `CheckFlag.checkFlag(inputFlag)`，通過即提示 `"Good ! You can use this password as the flag."`。
- **`CheckFlag.java` → `NativeGate.java`**：載入原生函式庫 `libv3.so` 並呼叫靜態原生方法 `NativeGate.nCheck(String)`。
- 備註：APK 內另打包了 `libtoolChecker.so`（標準 `com.scottyab.rootbeer.RootBeerNative`），屬於系列題殘留依賴，`freeda3` 並未透過它執行驗證，真正的保護與解密全位於 `libv3.so`。

解析 `lib/arm64-v8a/libv3.so` 動態符號表後，直接看到三個匯出函式：

| 位址 | 大小 | 匯出名稱 | 職責 |
| :--- | :---: | :--- | :--- |
| `0x1d44` | 2,764 B | `check_root` | 原生環境自檢（Root / Frida / Xposed / 反除錯）；回傳 `1` 表示乾淨、`0` 表示命中偵測 |
| `0x2810` | 76 B | `get_flag` | 先呼叫 `check_root()`，乾淨則呼叫內部解密器 `0x285c` 並快取於 `.bss @ 0x5008`；否則回傳 `"Root detected - flag unavailable"` |
| `0x2b2c` | 220 B | `Java_com_heroctf_freeda3_utils_NativeGate_nCheck` | 呼叫 `get_flag()` 後，透過 `JNIEnv` 檢查輸入長度為 `0x30`（48）並以 6 組 64-bit `LDP/CMP/CCMP` 逐位元組比對 |

---

## 3. 原生自檢機制與 CFF 解密演算法還原

### 3.1 `check_root` (`0x1d44`) 環境偵測盤點

`check_root` 內部以旗標暫存器 `w19` 累積命中結果，結束時執行 `cmp w19, #0; cset w0, eq`，涵蓋下列 5 類原生檢查：

1. **Root / Magisk / KernelSU 檔案存在性**（`access` / `stat`，路徑指標表位於 `.data.rel.ro @ 0x3d48..0x3da8`，共 13 筆）：
   `/system/xbin/su`、`/system/bin/su`、`/sbin/su`、`/su/bin/su`、`/vendor/bin/su`、`/system/bin/.ext/.su`、`/system/xbin/daemonsu`、`/system/bin/busybox`、`/system/xbin/busybox`、`/data/adb/magisk`、`/sbin/.magisk`、`/data/adb/modules`、`/data/adb/ksu`。
2. **`/proc/self/maps` 記憶體映射掃描**（`__open_2` + `read` + `memcmp`）：檢查 `frida`、`zygisk`、`re.frida`、`substrat`、`libfrida`、`xposed`、`edxposed`、`gum-js`、`-gadget`、`magisk`。
3. **反除錯檢測**：呼叫 `ptrace(PTRACE_TRACEME)` 並讀取 `/proc/self/status` 解析 `TracerPid` 數值是否非零。
4. **系統屬性與 SELinux**（`__system_property_get`）：讀取 `ro.debuggable`、`ro.secure`、`ro.build.tags`（比對 `test-keys`）、`ro.build.type`（比對 `userdebug` / `eng`）及 `/sys/fs/selinux/enforce`。
5. **異常掛載點**：讀取 `/proc/self/mounts` 檢查 `/system` 與 `/vendor` 是否含可寫掛載標記 `" rw,"`。

### 3.2 `get_flag` (`0x2810`) 與平坦化解密器 `decode_flag` (`0x285c`)

`0x285c` 採用狀態變數 `w3 ∈ {0, 1, 2, 3}` 的控制流平坦化迴圈，搭配對堆疊暫存槽的 `volatile` 無效 XOR 寫入及一段 `.bss` 不透明分支干擾：

```asm
; 0x2990..0x29a0（及 0x2a84..0x2a94 雙份展開分支）
ldrb w6, [x17, #0x44]           ; 讀取 .bss @ 0x5044（全庫無任何寫入點，恆為 0）
mov  w5, #0x7bc3
movk w5, #0x5f9d, lsl #16       ; 實際 32-bit 金鑰 KEY = 0x5F9D7BC3
cbz  w6, #0x28d0                ; 恆跳轉，取用 0x5F9D7BC3
ldr  w5, [x9, #0x40]            ; 永不觸發的假分支
```

去除無效 `volatile` 寫入與平坦化分派後，對每個輸出位置 $i \in \{0, 1, \dots, 47\}$ 的核心解密變換極為精簡：

1. **雙密文表**：`.rodata @ 0xbb1`（48 bytes，記為 $A$）與 `.rodata @ 0xbe1`（48 bytes，記為 $B$）。
2. **仿射索引置換**（`madd w4, i, 29, 7` 搭配魔數 `0x2AAAAAB` 計算 `% 48`；因 $\gcd(29, 48) = 1$，此映射為雙射）：
   $$\text{idx} = (29i + 7) \bmod 48$$
3. **動態右旋位數**（魔數 `0x92492493` 計算 `% 7` 後加 1）：
   $$r = (i \bmod 7) + 1 \in \{1, \dots, 7\}$$
4. **金鑰混合、按位取反與 8-bit 循環右移**：以小端序展開金鑰 $K = [\text{0xC3}, \text{0x7B}, \text{0x9D}, \text{0x5F}]$（`bfxil x6, i, #0, #2` 取 `K[i & 3]`），組合後寫入 `.bss @ 0x5008 + i`：
   $$\text{flag}[i] = \text{ROR}_8\Big(\big(A[\text{idx}] \oplus B[\text{idx}] \oplus K[i \bmod 4]\big) \oplus \text{0xFF},\; r\Big)$$

### 3.3 `Java_com_heroctf_freeda3_utils_NativeGate_nCheck` (`0x2b2c`)

- 經 `.got @ 0x3f60` 呼叫 `get_flag()` 取得 48-byte 預期指標 `x21`。
- 透過 `JNIEnv` 函式指標表呼叫 `GetStringUTFLength`（`+0x540`），要求長度嚴格等於 `0x30`（48）。
- 呼叫 `GetStringUTFChars`（`+0x548`）取得 UTF-8 字串指標，使用 6 組 `LDP`＋`CMP`/`CCMP` 一次比對全部 48 bytes，最後呼叫 `ReleaseStringUTFChars`（`+0x550`）並回傳比對布林結果。

---

## 4. 求解器設計與 ARM64 端對端模擬驗證

[solve.py](./solve.py) 同時提供兩層獨立驗證（完全不依賴外部 APK／`.so` 檔案）：

1. **純 Python 代數解密 (`solve()`)**：直接套用上述仿射置換＋XOR＋取反＋`ROR8` 公式還原 48-byte Flag。
2. **Unicorn ARM64 端對端原生模擬 (`emulate_ncheck_arm64()`)**：內嵌原版 1,016-byte ARM64 機器碼（`0x2810..0x2c08`，涵蓋 `get_flag`、`decode_flag` 與 `nCheck`）及 `.rodata` 表，建立偽造 `JNIEnv` vtable（`+0x540` / `+0x548` / `+0x550`）與 `check_root` PLT Stub，同時驗證：
   - 環境乾淨（`check_root() == 1`）＋正確 Flag → 解密結果一致且 `nCheck` 回傳 `1`；
   - 環境乾淨＋錯誤尾字元／錯誤長度 → `nCheck` 回傳 `0`；
   - 偵測到 Root（`check_root() == 0`）＋正確 Flag → `get_flag` 回傳 `"Root detected - flag unavailable"` 且 `nCheck` 回傳 `0`。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[+] Recovered flag (Python): Hero{F1NAL_57EP_Y0U_KN0W_H0W_TO_R3V3R53_4NDR01D} (len=48)
[+] Unicorn ARM64 native emulation passed!
    clean+valid=1, clean+bad_char=0, clean+bad_len=0, rooted+valid=0
```

- **Flag**：`Hero{F1NAL_57EP_Y0U_KN0W_H0W_TO_R3V3R53_4NDR01D}`

### 關鍵收穫

1. **識別不透明 `.bss` 分支與無效 `volatile` 雜訊**：面對 `.bss` 全域變數控制金鑰選取的指令，先掃描整個 `.text` 對該頁面的所有 `ADRP`/`ADR` 寫入引用，即可立刻區分「跨函式衍生金鑰」與「恆為零的不透明謂詞」，避免被假分支誤導。
2. **純靜態＋Unicorn 替代真機 Hook**：本題原意為在真機以 Frida Hook `check_root` 使之回傳 `1` 並讀出 `get_flag()`；透過靜態分析還原演算法並以 Unicorn ARM64 模擬原生 `nCheck`，在無 Android 實機／模擬器的 macOS 環境下同樣可達成 100% 原版機器碼驗證。
