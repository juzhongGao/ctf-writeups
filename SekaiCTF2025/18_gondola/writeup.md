# [SekaiCTF 2025] gondola

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | SekaiCTF 2025（Reverse Engineering） |
| **檔案格式** | LuaJIT 腳本（`chal.lua`，286,793 位元組、10,541 行），實為 **WebAssembly (WASI) 轉譯至 LuaJIT** 的輸出 |
| **SHA-256** | `85848c44d967c1b700d9fa0830381e34b89ad2c245aacd16ce7105e19ee75e47` |
| **保護 / 特徵** | Wasm-to-LuaJIT 轉譯降噪（夾雜完整 `dlmalloc` 與 `wasi-libc` 函式共 80 個）、8 路獨立 64 位元混淆雜湊 |
| **核心技術** | Wasm-to-Lua 執行期結構識別、64 位元位元運算語意還原、`z3` BitVec 逐區塊求解、碰撞原因數學分析 |

---

## 2. 初步偵察與關鍵邏輯定位

檢視 `chal.lua` 的頭尾結構，可立刻辨識其為 **WebAssembly（WASI）經轉譯工具產生的 LuaJIT 腳本**：
- 檔頭（L1..L890）定義了 `rt` 執行期模組，透過 LuaJIT `bit` 與 `ffi`（`int64_t` / `uint64_t`）實作 WebAssembly 數值與記憶體操作，例如 `add_i32`、`shl_i64`、`shr_u64`、`rotl_i64`、`rotr_i64` 等；所有移位與旋轉指令在 LuaJIT 64 位元 `bit.*` 上皆自動將位移量對 `63` 取模（與 WebAssembly `i64` 規格完全一致）。
- 檔尾（L10398..L10541）包含線性記憶體初始化 `run_init_code()` 與 WASI 系統呼叫封裝（`fd_close`、`fd_fdstat_get`、`fd_read`、`fd_seek`、`fd_write`、`os.exit` 掛載至 `FUNC_LIST[0..5]`），最後呼叫入口函式 `FUNC_LIST[7]()`（即 `_start`）。

追蹤呼叫鏈並對照 `run_init_code()` 寫入線性記憶體的靜態字串，迅速過濾掉大量 `wasi-libc`（如 `FUNC_LIST[9]` 為 `dlmalloc`、`FUNC_LIST[25]` 為 `strlen`、`FUNC_LIST[75]` 為 `scanf`、`FUNC_LIST[77]` 為 `puts`），鎖定使用者程式主函式：

| 位置 | 角色 | 說明 |
| :--- | :--- | :--- |
| `FUNC_LIST[7]`（L898） | `_start` | 初始化環境並呼叫 `FUNC_LIST[78]()` |
| `FUNC_LIST[78]`（L10220..L10382） | `main` | 印出 `"Enter flag: "`、讀入輸入字串、檢查長度並逐區塊驗證 |
| `MEMORY[1024..]`（L10409） | `.rodata` | 含 `"Incorrect flag!"`（`2803`）、`"Correct flag!"`（`2819`）、`"Enter flag: "`（`2833`） |
| `MEMORY[4352..4479]`（L10410） | `.data` | 連續存放 8 組 64 位元種子（`4352..4408`）與 8 組 64 位元目標雜湊值（`4416..4472`） |

---

## 3. 演算法與約束還原

### 3.1 `main`（`FUNC_LIST[78]`）主流程

還原 L10220..L10382 的偽代碼如下：

```c
int main(void) {
    char buf[112];
    printf("Enter flag: ");
    fflush(stdout);
    scanf("%s", buf);

    if (strlen(buf) != 32) {
        puts("Incorrect flag!");
        return 1;
    }

    // 預先由 .data (@4352..4408) 載入並轉換 8 組 64-bit 種子
    uint64_t seed0 = SEEDS[0];
    uint64_t seed0_mix = rotl64(seed0, 39) ^ seed0;
    uint64_t seed4_bswap = bswap64(SEEDS[4]);
    uint64_t seed6_mul = SEEDS[6] * (uint64_t)(-511LL);
    uint64_t seed7_mul = SEEDS[7] * (uint64_t)(-511LL);

    // 將 32 位元組輸入切為 8 個獨立的 little-endian uint32 區塊
    for (int i = 0; i < 8; i++) {
        uint64_t x = (uint64_t)(*(uint32_t *)(buf + i * 4)); // 零擴展至 64 位元
        uint64_t h = hash_branch[i](x, seeds[i]);
        if (h != TARGETS[i]) {
            puts("Incorrect flag!");
            return 0;
        }
    }

    puts("Correct flag!");
    return 0;
}
```

### 3.2 靜態常數表（抽取自 `MEMORY_LIST[0]` @ `4352..4479`）

| 區塊 $i$ | `SEEDS[i]`（`@4352 + 8i`） | `TARGETS[i]`（`@4416 + 8i`） | 對應分支標籤 |
| :---: | :--- | :--- | :--- |
| 0 | `0x77ab3bd16e69044a` | `0x291b5ac66a3ae85c` | `::continue_at_12::` |
| 1 | `0x28613e1ba1b3368c` | `0xdf1ef268bd407c90` | `::continue_at_11::` |
| 2 | `0x5b80a90427dfd027` | `0xa9f798551b79797a` | `::continue_at_10::` |
| 3 | `0x7dd093e0ac1273c0` | `0x91e5b6efce05735a` | `::continue_at_9::` |
| 4 | `0xed2c47435820775f` | `0xf565b92f43a07c75` | `::continue_at_8::` |
| 5 | `0xd86cfa00c18d6218` | `0x8e3dc34d4d9107bd` | `::continue_at_7::` |
| 6 | `0x5ea21a12280769d4` | `0xb43335bfc0181b24` | `::continue_at_6::` |
| 7 | `0xf40d246c3242308d` | `0xd569cc8badd8c4eb` | `::continue_at_5::` |

### 3.3 `chunk[3]` 數學碰撞成因分析

在以 `z3` 求解 8 個獨立 4 位元組區塊時，其他 7 個區塊在完整可印 ASCII 空間（`0x20..0x7E`）內均嚴格為**唯一解**，唯獨 `chunk[3]`（`::continue_at_9::`）存在 **224 組完全合法的可印 ASCII 碰撞解**（在 `[a-z0-9_]` 範圍內有 72 組，其中唯一符合自然語意的解答為 `sm_1`）。

檢視 `::continue_at_9::`（L10326..L10336）即可確認此非求解器誤差，而是原式本身的資訊遺失：
1. 對 `x = u32("sm_1") = 0x315f6d73`，低位遮罩為 `loc_16 = x & 62 = 50`、`loc_17 = 51`。
2. `shr_u64(bor_i64(x, 323389404160168651), 51)` 會將 32 位元的 `x` 整個右移 51 位元而歸零，完全消去 `x` 的貢獻。
3. 運算中唯一保留高位元組資訊的項 `(2924367758 - x) & x` 與後續位移 `(x + 565) >> 5`、`(const << 50 ^ -1) * x & 62`、`((const >> 50) - x) << 51 & 62`，使 `x` 的部分高位元（特別是第 1、2、3 位元組的若干位元）呈現不敏感，導致這 224 組輸入皆算出完全相同的 64 位元雜湊 `0x91e5b6efce05735a`，在原版 `chal.lua` 皆會印出 `Correct flag!`。

---

## 4. 求解器設計與實作

完整獨立腳本見 [solve.py](./solve.py)（不依賴原始 `chal.lua` 與 LuaJIT 環境）：

1. **逐區塊 `z3` 64-bit `BitVec` 建模**：
   - 因 8 個 4 位元組區塊彼此完全獨立，各自只需 4 個 8 位元 `BitVec` 變數（約束為可印 ASCII `0x20..0x7E`）零擴展為 64 位元 `x`。
   - 所有位移與旋轉輔助函式（`z_shl`、`z_lshr`、`z_ashr`、`z_rotl`、`z_rotr`）均顯式對位移量做 `& 63`，精確對齊 WebAssembly / LuaJIT 行為。
2. **碰撞枚舉與語意選定**：
   - 對 `chunk[3]` 透過 blocking clause 完整枚舉全部 224 組碰撞解並驗證 `sm_1` 位於解集中；其餘 7 個區塊均直接由 `z3` 求得唯一解。
3. **純 Python 64 位元正向驗證器**：
   - 獨立實作 `eval_chunk_concrete()` 與 `verify_flag()`，同時驗證語意旗標 `SEKAI{lua_wasm_1s_very_fun_3hee}`、碰撞範例與竄改反例。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[*] chunk[0] = 'SEKA'（唯一解，耗時 0.20s）
[*] chunk[1] = 'I{lu'（唯一解，耗時 6.22s）
[*] chunk[2] = 'a_wa'（唯一解，耗時 10.60s）
[*] chunk[3] = 'sm_1'（共 224 組數學碰撞解，耗時 0.71s）
[*] chunk[4] = 's_ve'（唯一解，耗時 0.01s）
[*] chunk[5] = 'ry_f'（唯一解，耗時 0.01s）
[*] chunk[6] = 'un_3'（唯一解，耗時 0.12s）
[*] chunk[7] = 'hee}'（唯一解，耗時 0.07s）
[+] Flag：SEKAI{lua_wasm_1s_very_fun_3hee}（總耗時 17.94s）
[*] 純 Python 64-bit 正向驗證（語意旗標）：verify_flag('SEKAI{lua_wasm_1s_very_fun_3hee}') = True
[*] 純 Python 64-bit 正向驗證（碰撞範例）：verify_flag('SEKAI{lua_wasm^=s_very_fun_3hee}') = True
[*] 純 Python 64-bit 正向驗證（竄改反例）：verify_flag('SEKAI{lua_wasm_1s_very_fun_3heX}') = False
[+] 全部驗證通過！
```

**Flag**：`SEKAI{lua_wasm_1s_very_fun_3hee}`

### 關鍵收穫
1. **快速穿透轉譯層降噪**：面對上萬行的 Wasm-to-Lua 檔案，無須逐行閱讀 `wasi-libc` 函式，直接從底部的 `_start`（`FUNC_LIST[7]`）與 `run_init_code()` 靜態字串表交叉定位，即可在數分鐘內鎖定 160 行的 `main`。
2. **位移寬度遮罩一致性**：在將 WebAssembly / LuaJIT 64 位元算術提升至 `z3` 時，務必對所有動態位移量加上 `& 63`，否則 `z3` 在位移量 $\ge 64$ 時會將結果清零，與目標執行期語意不符。
3. **非單射混淆函式的碰撞檢核**：當 `z3` 回傳的第一組解出現奇怪字元（如 `se^|`）時，不應急著懷疑模型寫錯，而應透過 blocking clause 枚舉多解並檢查算式本身是否存在位元截斷或遮罩造成的資訊遺失。
