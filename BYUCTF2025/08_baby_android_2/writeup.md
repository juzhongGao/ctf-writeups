# [BYUCTF 2025] Baby Android 2

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源賽事** | BYUCTF 2025（Android Reverse） |
| **檔案格式** | Android APK (`baby_android-2.apk`，13.09 MB；內含 `classes*.dex` 與 4 種 ABI 之 `libbabyandroid.so`，本分析以 `arm64-v8a/libbabyandroid.so` 283 KB 為準，ELF64 ARM64 Stripped） |
| **SHA-256** | `baby_android-2.apk`: `f788c02d8b859b2766c1cffced384acd023324db7098beb9f0cf33234f64b029`<br>`lib/arm64-v8a/libbabyandroid.so`: `a3767eb7f0bfa8e893129e14cd0658f26a36ea9c0b4a38ab22e9649b2f623ff4` |
| **保護 / 特徵** | Java 層無混淆；C++ JNI 原生層符號已剝離（僅保留動態匯出與 C++ NDK 標準庫符號） |
| **核心技術** | `jadx` DEX 反編譯、JNI 靜態註冊函式定位、ARM64 魔數乘法取模還原（`% 47`）、二次剩餘查表還原與 Unicorn ARM64 機器碼模擬驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

以 `jadx -d jadx_out --no-res baby_android-2.apk` 反編譯 DEX 並濾除 AndroidX／Kotlin 框架套件後，應用邏輯集中在 `byuctf.babyandroid` 下的兩個類別：

1. **`MainActivity.java`**：點擊按鈕後讀取 `EditText` 文字，交給 `FlagChecker.check(flagAttempt)` 判斷並顯示 `"That's the right flag!!!"` 或 `"Nope! Try again if you'd like"`。
2. **`FlagChecker.java`**：透過 `System.loadLibrary("babyandroid")` 載入原生函式庫並宣告靜態原生方法：
   ```java
   public class FlagChecker {
       public static native boolean check(String str);
       static { System.loadLibrary("babyandroid"); }
   }
   ```

以 `LIEF` 解析 `lib/arm64-v8a/libbabyandroid.so` 的動態符號表，直接定位到唯一非標準庫 JNI 匯出函式：

- **`Java_byuctf_babyandroid_FlagChecker_check`** @ **`0x1dbd0`**（大小 `352` bytes）

其呼叫的 PLT/GOT 符號依重定位表解析如下：
- `0x42590`（`GOT 0x470d0`）：`_JNIEnv::GetStringUTFChars(_jstring*, unsigned char*)`
- `0x425a0`（`GOT 0x470d8`）：`std::__ndk1::basic_string<char>::basic_string(const char*)`
- `0x1dde8`：`std::__ndk1::basic_string<char>::size() const`
- `0x1de0c`：`std::__ndk1::basic_string<char>::operator[](size_t)`
- `0x425b0`（`GOT 0x470e0`）：`std::__ndk1::basic_string<char>::~basic_string()`
- `0x425c0`（`GOT 0x470e8`）：`__stack_chk_fail`

---

## 3. ARM64 原生演算法與約束還原

反組譯 `0x1dbd0`（共 88 條 AArch64 指令）可見函式結構相當清晰，核心迴圈位於 `0x1dc18`～`0x1dcdc`：

```asm
; 載入 .rodata @ 0x13094 查表字串指標
0x1dc18: adrp  x8, #0x13000
0x1dc1c: add   x8, x8, #0x94          ; table = 0x13094
; 長度檢查：input.size() == 0x17 (23)
0x1dc24: bl    #0x1dde8               ; std::string::size()
0x1dc28: subs  x8, x0, #0x17
0x1dc2c: b.eq  #0x1dc48               ; 不等於 23 則回傳 false (0)

; 迴圈 for (int i = 0; i <= 22; ++i)
0x1dc78: ldr   w10, [sp, #0x10]       ; w10 = i
0x1dc7c: mul   w10, w10, w10          ; w10 = i * i
0x1dc80: mov   w11, #0x415d
0x1dc84: movk  w11, #0xae4c, lsl #16  ; w11 = (int32_t)0xAE4C415D (-1370734243)
0x1dc88: smull x11, w10, w11          ; 64-bit 有號乘法
0x1dc8c: lsr   x11, x11, #0x20        ; 取高 32 位
0x1dc90: add   w12, w11, w10          ; 補加被除數（因無號魔數 2924233053 > 2^31）
0x1dc94: asr   w11, w12, #5           ; 算術右移 5 位
0x1dc98: add   w11, w11, w12, lsr #31 ; 負數向零取整修正 -> q = (i * i) / 47
0x1dc9c: mov   w12, #0x2f             ; 47
0x1dca0: mul   w11, w11, w12          ; q * 47
0x1dca4: subs  w10, w10, w11          ; rem = (i * i) % 47
0x1dca8: ldrb  w9, [x9, w10, sxtw]    ; table[rem]
0x1dcac: subs  w8, w8, w9             ; input[i] == table[(i * i) % 47]
0x1dcb0: b.eq  #0x1dccc
```

### 3.1 編譯器無除法取模魔數推導

Clang/LLVM 將常數除法 `x / 47` 優化為乘法＋移位：
$$\left\lceil \frac{2^{32 + 5}}{47} \right\rceil = \left\lceil \frac{2^{37}}{47} \right\rceil = 2924233053 = \text{0xAE4C415D}$$
由於該值大於 $2^{31} - 1$，有號 32 位元表示為 $M = 2924233053 - 2^{32} = -1370734243$，因此乘法高位須再加上被除數 `x` 補償（`add w12, w11, w10`），再右移 5 位即精準得到 $\lfloor (i^2) / 47 \rfloor$，進而求出餘數 $(i^2) \bmod 47$。

### 3.2 還原後的等價 C++ 偽代碼

```cpp
extern "C" JNIEXPORT jboolean JNICALL
Java_byuctf_babyandroid_FlagChecker_check(JNIEnv* env, jclass, jstring jflag) {
    std::string input(env->GetStringUTFChars(jflag, nullptr));
    const char* table = "bycnu)_aacGly~}tt+?=<_ML?f^i_vETkG+b{nDJrVp6=)="; // .rodata @ 0x13094, len = 47
    if (input.size() != 23) return JNI_FALSE;
    for (int i = 0; i < 23; ++i) {
        if (input[i] != table[(i * i) % 47]) {
            return JNI_FALSE;
        }
    }
    return JNI_TRUE;
}
```

> **數論觀察**：查表長度 $p = 47$ 為質數，且 $23 = (p - 1)/2$。對於 $0 \le i < j \le 22$，若 $i^2 \equiv j^2 \pmod{47}$ 則 $47 \mid (j - i)(j + i)$，但 $0 < j - i \le 22$ 且 $0 < j + i \le 43 < 47$，故 23 個索引 $(i^2 \bmod 47)$ 兩兩互異、完全無碰撞，其餘 24 個字元均為干擾雜訊。

---

## 4. 求解器設計與 ARM64 原生模擬驗證

1. **直接求解**：從 `.rodata @ 0x13094` 提取 47-byte 常數表，依序取 `table[(i * i) % 47]`（$i = 0 \dots 22$）即得唯一 Flag。
2. **無 Android 裝置之端對端 ARM64 機器碼驗證**：將 `arm64-v8a/libbabyandroid.so` 中 `0x1dbd0` 的完整 352-byte 原版 ARM64 機器碼與 `.rodata` 表內嵌於 [solve.py](./solve.py)，透過 **Unicorn Engine (`UC_ARCH_ARM64`)** 映射記憶體並於 `TPIDR_EL0 + 0x28` 配置 Stack Canary，僅以極簡 Hook 模擬 `GetStringUTFChars` 與 `std::string` 方法，即可在任何平台上直接執行原版 Android ARM64 原生驗證邏輯。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[+] Recovered flag : byuctf{c++_in_an_apk??}
[+] Python model check passed!
[+] Unicorn ARM64 native JNI emulation passed! (valid=1, wrong_char=0, wrong_len=0)
```

- **Flag**：`byuctf{c++_in_an_apk??}`

### 關鍵收穫

1. **APK + JNI 雙層定位流程**：先用 `jadx` 找出 `System.loadLibrary` 與 `native` 方法簽名，再依 JNI 靜態命名規範（`Java_<pkg>_<cls>_<method>`）直接鎖定 `.so` 匯出符號，可大幅略過 NDK `libc++` 靜態連結產生的大量標準庫雜訊。
2. **跨平台 ARM64 JNI 模擬驗證**：在沒有 Android 實機或模擬器時，使用 Unicorn ARM64 搭配 5 個輕量 Stub Hook（`GetStringUTFChars` 與 `std::string` 成員）即可對原版 `.so` 機器碼進行毫秒級正／負例回歸驗證。
