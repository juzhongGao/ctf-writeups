# [Mobile Hacking Community CTF 2025] Native Echoes Of Moria

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源賽事** | Mobile Hacking Community CTF 2025（Android Native Reverse） |
| **檔案格式** | Android APK (`NativeEchoesOfMoria_release_1.0.0.apk`，14.96 MB；內含 `classes*.dex` 與 `libnative-lib.so`，本分析以 `arm64-v8a/libnative-lib.so` 325 KB 為準，ELF64 ARM64 Stripped） |
| **SHA-256** | `NativeEchoesOfMoria_release_1.0.0.apk`: `811c1d7bdf65d71783d5435844ba36a656f165c50d3c2758cb0b89b99c4b2aba`<br>`lib/arm64-v8a/libnative-lib.so`: `32d70ce1c55468f19c8f298150e6972631b0d0802f16d78a43068456aaa9dd29` |
| **保護 / 特徵** | Java 層將 Flag 靜默載入靜態欄位不顯示於 UI；原生層以 `libc++` SSO 內聯立即數＋多段 `.rodata` 拼接避開簡易 `strings` 搜尋 |
| **核心技術** | `jadx` DEX 與資源分析、Android NDK `libc++` Short String Optimization (SSO) 記憶體佈局解析、ARM64 原生符號追蹤與 Unicorn ARM64 JNI 模擬 |

---

## 2. 初步偵察與關鍵邏輯定位

以 `jadx` 反編譯 APK 後，應用套件 `com.just.mobile.sec.challenge4` 僅有三個核心類別：

- **`SplashActivity.java`**：延遲 2 秒跳轉至 `MainActivity`。
- **`MainActivity.java`**：`onCreate()` 一進場就執行：
  ```java
  public static String Flag = "";
  ...
  Flag = new NativeAccess().getFlag();
  ```
  但畫面完全不會把 `Flag` 印出，只提供兩顆按鈕提示解題方向：
  - **Remember** → 顯示 `hint_frida.png`（*"RUNTIME REVEALS WHAT STATIC HIDES"*，提示動態 Hook `getFlag()`）；
  - **Dig** → 顯示 `hint_balrog.png`（炎魔手握 Ghidra 標誌：*"THERE ARE OLDER AND FOULER THINGS THAN FLAGS IN THE DEEP PLACES OF THE APP."*，提示深入逆向 `.so` 原生庫）。
- **`NativeAccess.java`**：透過 `System.loadLibrary("native-lib")` 載入 `libnative-lib.so` 並宣告 `public native String getFlag()`（同包中的 `libdatastore_shared_counter.so` 為 AndroidX DataStore 依賴庫，與 Flag 無關）。

以 `LIEF` 檢視 `lib/arm64-v8a/libnative-lib.so`（325 KB，主要體積來自靜態連結的 `libc++` / `libunwind`），排除標準庫符號後僅剩兩個關鍵自訂匯出函式：

- **`0x21ca4`**（196 B）：`Java_com_just_mobile_sec_challenge4_NativeAccess_getFlag`
- **`0x21b90`**（276 B）：`_Z15getFlagInternalv`（即 `std::string getFlagInternal()`）

---

## 3. 原生演算法與 `libc++` SSO 結構還原

若直接對 `libnative-lib.so` 執行 `strings | grep MHC` 會完全撲空，原因在於 Clang 對短字串常值啟用了 **Android NDK `libc++` Short String Optimization（SSO）**，將前綴 `"MHC={"` 直接內聯為指令立即數寫入堆疊，並拆分拼接兩段 `.rodata` 字串：

```asm
; _Z15getFlagInternalv (0x21b90) — sret 隱式回傳指標於 X8
0x21ba8: mov    w9, #0xa                  ; SSO header: bit0=0 (短字串), size = 0xa >> 1 = 5
0x21bb4: mov    w8, #0x484d               ; 'M','H'
0x21bb8: movk   w8, #0x3d43, lsl #16      ; 'C','=' -> 0x3D43484D ("MHC=")
0x21bbc: strb   w9, [sp, #8]              ; s.__s.__size_ = 10
0x21bc0: mov    w9, #0x7b                 ; "{\0"
0x21bc4: stur   w8, [sp, #9]              ; s.__s.__data_[0..3] = "MHC="
0x21bc8: sturh  w9, [sp, #0xd]            ; s.__s.__data_[4..5] = "{\0"

; 第一次 append: .rodata @ 0x15429 ("zx0ac9sczhu3")
0x21bcc: adrp   x1, #0x15000
0x21bd0: add    x1, x1, #0x429
0x21bd4: add    x0, sp, #8
0x21bd8: bl     #0x4c100                  ; std::__ndk1::basic_string::append(const char*)

; 移動構造至暫存物件 [sp, #0x20]，第二次 append: .rodata @ 0x15a9f ("v4ulh3f2qi3o}")
0x21bf4: adrp   x1, #0x15000
0x21bf8: add    x1, x1, #0xa9f
0x21bfc: add    x0, sp, #0x20
0x21c00: bl     #0x4c100                  ; std::__ndk1::basic_string::append(const char*)
```

### `libc++` 64-bit `std::string` 24-byte 記憶體佈局解析

- **短字串模式**（長度 $\le 22$，`byte[0] & 1 == 0`）：`byte[0] = len << 1`，字串本體緊接於偏移 `+1 .. +len`（本題 `"MHC={"` 長度 5，故 `byte[0] = 0x0a`）。
- **長字串模式**（長度 $\ge 23$，`byte[0] & 1 == 1`）：三組 64-bit 欄位分別為 `{cap | 1, size, data_ptr}`。本題第二次 `append` 後總長度達 `30` bytes，自動切換為長字串配置。
- 隨後 `Java_com_just_mobile_sec_challenge4_NativeAccess_getFlag`（`0x21ca4`）以 `tst w8, #1; csel x1, x11, x10, eq` 依 SSO 位元取出 `c_str()` 指標，呼叫 `(*env)->NewStringUTF`（`JNIEnv + 0x538`）回傳給 Java 層並釋放堆積緩衝。

### 等價 C++ 還原碼

```cpp
std::string getFlagInternal() {
    std::string s = "MHC={";       // 內聯 SSO 立即數（不進 .rodata）
    s.append("zx0ac9sczhu3");      // .rodata @ 0x15429
    s.append("v4ulh3f2qi3o}");     // .rodata @ 0x15a9f
    return s;
}

extern "C" JNIEXPORT jstring JNICALL
Java_com_just_mobile_sec_challenge4_NativeAccess_getFlag(JNIEnv* env, jobject) {
    std::string flag = getFlagInternal();
    return env->NewStringUTF(flag.c_str());
}
```

---

## 4. 求解器設計與 ARM64 模擬驗證

[solve.py](./solve.py) 內嵌原版 472-byte ARM64 機器碼（`0x21b90..0x21d68`）與兩段 `.rodata` 字串，並在 Unicorn ARM64 環境中精確實作 `libc++` 24-byte SSO／長字串切換邏輯與 `JNIEnv->NewStringUTF`（`+0x538`）Hook，直接執行原生 JNI 入口函式捕獲最終回傳的 UTF-8 字串，確保與靜態還原結果完全一致。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[+] Recovered flag (Static) : MHC={zx0ac9sczhu3v4ulh3f2qi3o} (len=30)
[+] Unicorn ARM64 NewStringUTF : MHC={zx0ac9sczhu3v4ulh3f2qi3o}
[+] ARM64 native JNI emulation & libc++ SSO verification passed!
```

- **Flag**：`MHC={zx0ac9sczhu3v4ulh3f2qi3o}`

### 關鍵收穫

1. **辨識 `libc++` SSO 內聯字串**：當旗標前綴（如 `MHC={`）以短字串常值形式存在於 C++ 程式中時，編譯器會直接透過 `MOV`/`MOVK` 寫入堆疊，單純跑 `strings` 只能看到後半段零碎字元，必須追蹤函式反組譯才能拼出完整字串。
2. **靜態與動態思路互補**：本題兩個提示分別指向 Frida 動態讀取與 Ghidra 靜態反編譯；靜態定位搭配 Unicorn ARM64 模擬能直接還原並驗證原生程式碼輸出，無須部署實機環境。
