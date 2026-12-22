# Reverse Engineering & CTF Writeups

個人逆向工程與演算法分析題解合集，聚焦於二進位靜態分析、密碼演算法還原、虛擬機（VM）結構拆解與自動化約束求解。

所有收錄題目均來自公開教育練習平台與歷屆官方賽事，每道題附帶**可獨立複現的求解腳本 / 註冊機（Keygen）**（不依賴原始執行檔或本機絕對路徑，可直接執行驗證）。

---

## 題解索引

| # | 平台 / 賽事 | 題目 | 架構 / 格式 | 核心技術 | 題解與腳本 |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 01 | DownUnderCTF 2025 | `rocky` | ELF x86-64 (C) | MD5 + AES-128-CBC、`alloca` 堆疊別名辨析、Unicorn 模擬驗證 | [Writeup](DUCTF2025/01_rocky/writeup.md) · [solve.py](DUCTF2025/01_rocky/solve.py) |
| 02 | DownUnderCTF 2024 | `rusty_vault` | ELF x86-64 (Rust) | Rust ABI 與內聯庫降噪、SIMD 常數拆分還原、AES-256-GCM 逆推 | [Writeup](DUCTF2024/02_rusty_vault/writeup.md) · [solve.py](DUCTF2024/02_rusty_vault/solve.py) |
| 03 | LA CTF 2026 | `the-three-sat-problem` | ELF x86-64 (C, Stripped) | 無符號定位、Capstone 1.3 萬指令符號提升、z3 SAT 求解與唯一性證明 | [Writeup](LACTF2026/03_three_sat_problem/writeup.md) · [solve.py](LACTF2026/03_three_sat_problem/solve.py) |
| 04 | DownUnderCTF 2024 | `ternary-brained` | ELF x86-64 (Go 靜態連結) | Go `string` 標頭提取、Floyd-Warshall Brainfuck 編譯器逆向、Base-3 解碼與 VM 執行 | [Writeup](DUCTF2024/04_ternary_brained/writeup.md) · [solve.py](DUCTF2024/04_ternary_brained/solve.py) |
| 05 | DownUnderCTF 2025 | `bilingual` | Python + **PE32+ x86-64 DLL** | Python `ctypes` 雙向回呼、有狀態 RC4 + djb2-XOR 解密鏈、跨平台 Unicorn 模擬 Windows DLL | [Writeup](DUCTF2025/05_bilingual/writeup.md) · [solve.py](DUCTF2025/05_bilingual/solve.py) |
| 06 | DownUnderCTF 2025 | `SwiftPasswordManager`（三部曲：`ClickMe` / `LoadMe` / `CrackMe`） | ELF x86-64 (**Swift** / SwiftCrossUI) | Swift 閉包與小字串 ABI、43,690 輪 SHA-256 KDF + AES-256-GCM 密碼庫、z3 + 雙向 64-bit 雜湊逆向 | [Writeup](DUCTF2025/06_swift_password_manager/writeup.md) · [solve.py](DUCTF2025/06_swift_password_manager/solve.py) |
| 07 | LA CTF 2024 | `java-island` | **JVM Bytecode** (JAR / Java 21 Swing) | `jadx`/`javap` 位元組碼逆向、8 狀態 FSM 建模、$2^8$ SHA-256 原像枚舉與 BFS 最短路徑求解 | [Writeup](LACTF2024/07_java_island/writeup.md) · [solve.py](LACTF2024/07_java_island/solve.py) |
| 08 | BYUCTF 2025 | `Baby Android 2` | **Android APK** (`DEX` + ARM64 JNI `.so`) | `jadx` DEX 與 JNI 符號定位、ARM64 魔數除法取模（`% 47`）還原、Unicorn ARM64 原生機器碼模擬驗證 | [Writeup](BYUCTF2025/08_baby_android_2/writeup.md) · [solve.py](BYUCTF2025/08_baby_android_2/solve.py) |
| 09 | HeroCTF 2025 | `Freeda Native Hook` | **Android APK** (`DEX` + ARM64 JNI `libv3.so`) | 原生 Root/Frida 自檢分析、CFF 控制流平坦化＋仿射置換 `ROR8` 解密還原、Unicorn ARM64 完整 JNI 模擬 | [Writeup](HeroCTF2025/09_freeda_native_hook/writeup.md) · [solve.py](HeroCTF2025/09_freeda_native_hook/solve.py) |
| 10 | MHC CTF 2025 | `Native Echoes Of Moria` | **Android APK** (`DEX` + ARM64 JNI `libnative-lib.so`) | `jadx` 資源與靜默 JNI 追蹤、NDK `libc++` SSO 內聯字串佈局解析、Unicorn ARM64 `NewStringUTF` 模擬驗證 | [Writeup](MHC2025/10_native_echoes_of_moria/writeup.md) · [solve.py](MHC2025/10_native_echoes_of_moria/solve.py) |
| 11 | DownUnderCTF 2024 | `pressing-buttons` | **iOS `.ipa`** (Mach-O ARM64 / Objective-C) | Mach-O ARM64 ObjC 逆向、HSV 彩度衰減機制、5-排列 Lehmer Code (`tgamma`) 解碼、Unicorn ARM64 實機驗證 | [Writeup](DUCTF2024/11_pressing_buttons/writeup.md) · [solve.py](DUCTF2024/11_pressing_buttons/solve.py) |
| 12 | DaVinciCTF 2025 | `VinciVault` | **iOS `.ipa`** (Fat Mach-O `armv7`/`arm64`/`arm64e` / ObjC) | Fat Mach-O 多架構比對、`__cfstring`/`__objc_selrefs` 還原、循環 XOR 與 Unicorn ARM64 `_objc_msgSend` 模擬 | [Writeup](DaVinciCTF2025/12_vincivault/writeup.md) · [solve.py](DaVinciCTF2025/12_vincivault/solve.py) |
| 13 | DownUnderCTF 2025 | `skippy` | **Windows PE32+** Console x86-64 (MinGW GCC) | PE32+ COFF/TLS 分析、7 處故意存取違規跳過、位移金鑰 + `tiny-AES-c` CBC、Unicorn x86-64 頁保護模擬 | [Writeup](DUCTF2025/13_skippy/writeup.md) · [solve.py](DUCTF2025/13_skippy/solve.py) |
| 14 | LA CTF 2026 | `reflection` | ELF x86-64 (**Rust** + `.eh_frame` DWARF VM) | Rust `panic!` 展開鏈劫持、4-FDE DWARF CFI Weird Machine、40×7 位元 Nonogram z3 求解與 DWARF 堆疊機驗證 | [Writeup](LACTF2026/14_reflection/writeup.md) · [solve.py](LACTF2026/14_reflection/solve.py) |
| 15 | LA CTF 2026 | `1986` | **DOS/MBR FAT12** (16-bit MS-DOS MZ) | FAT12 映像解析、16-bit Open Watcom 逆向、20-bit 滾動雜湊 + Fibonacci LFSR 代數還原、Unicorn 16-bit 實模式驗證 | [Writeup](LACTF2026/15_1986/writeup.md) · [solve.py](LACTF2026/15_1986/solve.py) |
| 16 | BYUCTF 2025 | `llir` | **LLVM IR** (`.ll`, Clang 19.1.7) | LLVM IR SSA 自動提升至 z3 SMT 求解、33 條線性約束唯一性證明與純 Python IR 直譯器驗證 | [Writeup](BYUCTF2025/16_llir/writeup.md) · [solve.py](BYUCTF2025/16_llir/solve.py) |
| 17 | SekaiCTF 2025 | `what-in-ternation` | ELF x86-64 (**AVX-512-VBMI**) | AVX-512 `vpermi2b`/`vpternlogd` 5,017 指令符號提升、Tseitin CNF z3 唯一解與純 Python 模擬驗證 | [Writeup](SekaiCTF2025/17_what_in_ternation/writeup.md) · [solve.py](SekaiCTF2025/17_what_in_ternation/solve.py) |
| 18 | SekaiCTF 2025 | `gondola` | **Wasm-to-LuaJIT** (`.lua`) | WebAssembly/WASI 轉譯降噪、8 路 64-bit 混淆雜湊 `z3` BitVec 求解與碰撞成因分析 | [Writeup](SekaiCTF2025/18_gondola/writeup.md) · [solve.py](SekaiCTF2025/18_gondola/solve.py) |
| 19 | DownUnderCTF 2025 | `godot` | **Godot 4.4.1** (PE32+ + 加密 `.pck`) | PE 交叉參照提取 `script_encryption_key`、AES-256-CFB `.pck` 解密與 TileMap 像素字 OCR 還原 | [Writeup](DUCTF2025/19_godot/writeup.md) · [solve.py](DUCTF2025/19_godot/solve.py) |
| 20 | LA CTF 2026 | `starless_c` | ELF x86-64 (靜態無節頭 / SMC) | 58-`PT_LOAD` 頁記憶體推箱子、自修改 NOP-sled 勝利鏈、BFS 最短路徑與 Unicorn 實機驗證 | [Writeup](LACTF2026/20_starless_c/writeup.md) · [solve.py](LACTF2026/20_starless_c/solve.py) |
| 21 | SekaiCTF 2024 | `x64-extension` | ELF x86-64 (靜態 Stripped / AES-NI) | 靜態入口定位、x86-64 AES-NI 金鑰排程逆向、魔改 Rcon AES-256-CBC 解密與重加密驗證 | [Writeup](SekaiCTF2024/21_x64_extension/writeup.md) · [solve.py](SekaiCTF2024/21_x64_extension/solve.py) |
| 22 | corCTF 2025 | `tagme` | ELF x86-64 (PIE Stripped) | De Mol 3 符號 Collatz 2-Tag System、$n=27$ 冰雹峰值溢位與 Unicorn 實機驗證 | [Writeup](corCTF2025/22_tagme/writeup.md) · [solve.py](corCTF2025/22_tagme/solve.py) |
| 23 | corCTF 2025 | `bubble-vm` | ELF x86-64 (自訂 29 指令 Tape VM) | VM 跳躍表逆向、64-bit LCG 大小寫翻轉狀態機、$6\times 6$ 矩陣方程式 $M B^2 = B$ 求逆與 VM 驗證 | [Writeup](corCTF2025/23_bubble_vm/writeup.md) · [solve.py](corCTF2025/23_bubble_vm/solve.py) |
| 24 | corCTF 2025 | `roll-vm` | ELF x86-64 (靜態 Stripped / 滾動暫存器 VM) | 19 指令滾動暫存器 VM 逆向、$2^{64}-1$ 延遲迴圈不變量證明與狀態快轉模擬 | [Writeup](corCTF2025/24_roll_vm/writeup.md) · [solve.py](corCTF2025/24_roll_vm/solve.py) |
| 25 | corCTF 2024 | `digest_me` | ELF x86-64 (PIE Stripped / 969 KB 布林電路) | 176k 位元級指令常數辨識、全零 IV 64 輪 MD5 還原、結構約束分析與雙重驗證 | [Writeup](corCTF2024/25_digest_me/writeup.md) · [solve.py](corCTF2024/25_digest_me/solve.py) |
| 26 | DiceCTF 2025 | `ono` | ELF x86-64 (4 層 `memfd_create` 洋蔥鏈) | ELF 魔數已知明文反推、雙射/模 $2^{64}$ 求解、`memfrob` 與 `z3` 8×8 Nurikabe 唯一解 | [Writeup](DiceCTF2025/26_ono/writeup.md) · [solve.py](DiceCTF2025/26_ono/solve.py) |
| 27 | DiceCTF 2025 | `debugalyzer` | ELF x86-64 (DWARF v4 `.debug_line` VM) | 自訂 DWARF Extended Opcode (`0x51`/`0x52`) 解析、200 條約束 `z3` 唯一解與原位修補驗證 | [Writeup](DiceCTF2025/27_debugalyzer/writeup.md) · [solve.py](DiceCTF2025/27_debugalyzer/solve.py) |
| 28 | UofTCTF 2025 | `py-flagchecker` | **Python 3.10 Bytecode** (`marshal` + Pickle) | 原始碼自檢完整性繞過、多層 `marshal` 跨版本解析、環境指紋金鑰還原與 Pickle 解碼 | [Writeup](UofTCTF2025/28_py_flagchecker/writeup.md) · [solve.py](UofTCTF2025/28_py_flagchecker/solve.py) |

---

## 分析與求解工具鏈

- **靜態反編譯與結構分析**：IDA Pro 9.1、`radare2`、`jadx`、`LIEF`、`pefile`
- **反組譯與模擬執行**：`Capstone`、`Unicorn Engine`
- **約束求解與密碼分析**：`z3-solver` (SMT)、`PyCryptodome`、C 語言平行搜尋

---

## 環境配置與複現方式

建議使用 Python 3.12 虛擬環境（透過 `uv` 或標準 `venv`）：

```bash
git clone https://github.com/juzhongGao/ctf-writeups.git
cd ctf-writeups

# 使用 uv 快速建立環境並安裝依賴
uv venv --python 3.12 .venv
source .venv/bin/activate
uv pip install -r requirements.txt

# 執行任一題目的獨立求解 / 驗證腳本
python3 <platform>/<challenge>/solve.py
```

---

## 目錄規範

```text
re-writeups/
├── README.md                  # 索引與環境說明
├── requirements.txt           # Python 求解依賴
├── templates/                 # 題解與求解腳本標準模板
└── <platform>/
    └── <challenge>/
        ├── writeup.md         # 完整分析報告（定位、演算法還原、求解推導）
        └── solve.py           # 內嵌提取常數、含自檢斷言的獨立求解腳本
```

## 聲明

本倉庫內容僅供逆向工程與資安防禦技術學習交流。所有原始題目版權歸各平台與原出題作者所有，倉庫不包含題目原始二進位執行檔。
