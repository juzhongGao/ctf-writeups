# [BYUCTF 2025] llir

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | BYUCTF 2025 — Reverse Engineering (`llir`) |
| **檔案格式** | LLVM Intermediate Representation（`checker?.ll`，Clang 19.1.7 產生、未最佳化 `-O0`） |
| **SHA-256** | `0f5eacd999dd46d3b2936827fb8b1d5eb07ab54c63147214febf6fc50f04e622` |
| **保護 / 特徵** | 保留完整 SSA 型別與函式名稱（`@checker_i_hardly_know_her`、`@main`）、無混淆，採 33 個基本塊的短路 `&&` 鏈 |
| **核心技術** | LLVM IR SSA 靜態分析、自動 SSA-to-z3 約束提升（Lifter）、SMT 全域唯一性證明與 LLVM IR 直譯器驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

題目直接給出一份 476 行的 LLVM IR 檔案 `checker?.ll`（由 `clang -S -emit-llvm -O0 source.c` 生成）。檢視頂部全域常數與函式定義：

- `@.str`：`"byuctf\00"`（前綴常數）
- `@.str.4` / `@.str.5`：`"You win!!\n"` / `"Womp womp\n"`
- `@main`（第 431–459 行）：透過 `fgets(buf, 64, stdin)` 讀入輸入後呼叫 `@checker_i_hardly_know_her(buf)`，依回傳值是否非 0 決定勝負。
- `@checker_i_hardly_know_her(ptr %0)`（第 15–425 行）：核心驗證函式，由 33 個串接基本塊（入口塊 `%1` 至 `%329`）構成；任一條件失敗即短路跳轉至匯合塊 `%340`，透過 `phi i1` 決定最終布林結果並以 `zext i1 ... to i32` 回傳。

---

## 3. 演算法與約束還原

逐一剖析 `@checker_i_hardly_know_her` 的 LLVM IR 指令模式，全部 33 個基本塊僅包含下列幾種指令：
- `getelementptr inbounds i8, ptr %base, i64 <idx>` + `load i8` + `sext i8 ... to i32`：讀取 `flag[idx]` 並符號擴展為 `i32`。
- `call i32 @strncmp(ptr %s, ptr @.str, i64 6)`：比對前 6 位元組 `flag[0..5] == "byuctf"`。
- 線性整數運算（`add nsw i32`、`sub nsw i32`、`mul nsw i32`）與等值比較（`icmp eq i32`）。

整理後可得覆蓋全部 37 字元（索引 `0`～`36`）的聯立線性約束系統，核心結構如下：

```c
// @checker_i_hardly_know_her 等價 C 邏輯（共 33 條短路 && 條件）
int checker_i_hardly_know_her(const char *s) {
    return
        // 1. 字元等值群組（等價類）
        s[4] == s[14] && s[14] == s[17] && s[17] == s[23] && s[23] == s[25] &&  // 't'
        s[9] == s[20] &&                                                        // '1'
        s[10] == s[18] &&                                                       // 'r'
        s[11] == s[15] && s[15] == s[24] && s[24] == s[31] && s[31] == s[27] && // '_'
        s[13] == s[26] &&                                                       // 'o'
        s[16] == s[29] &&                                                       // 's'
        s[19] == s[28] && s[28] == s[32] &&                                     // '4'
        // 2. 格式錨點
        s[36] == '}' && s[6] == '{' && strncmp(s, "byuctf", 6) == 0 &&
        // 3. 線性差分與倍數約束
        s[8] == s[7] - 32 &&              // 大寫/小寫 ASCII 差 32 ('L' vs 'l')
        s[9] + s[20] == s[31] + 3 &&      // 2 * s[9] == s[31] + 3
        s[31] + 3 == s[0] &&              // s[31] == 'b' - 3 = '_' (95) -> s[9] = 49 ('1')
        s[10] == s[7] + 6 && s[8] == s[9] + 27 &&
        s[12] == s[13] - 1 && s[13] == s[10] - 3 &&
        s[10] == s[16] - 1 && s[16] == s[14] - 1 &&
        s[35] == s[5] - 2 && s[5] == s[21] - 1 &&
        s[21] == s[22] - 1 && s[22] == s[28] * 2 &&
        s[33] == s[32] + 1 && s[32] + 1 == s[34] - 3 &&
        s[30] == s[7] + 1;
}
```

可以看到從已知前綴 `"byuctf"`（如 `s[0] = 'b' = 98`、`s[4] = 't' = 116`、`s[5] = 'f' = 102`）出發，整條方程鏈呈現滿秩線性依賴，所有 37 個字元皆被唯一決定。

---

## 4. 求解器設計與實作

為避免人工抄寫 33 條方程式可能產生的筆誤，[solve.py](./solve.py) 內嵌完整 `checker.ll` 原文（`zlib + base64`），並以**全自動解析＋雙重驗證**方式完成求解：
1. **LLVM IR SSA-to-z3 自動提升器（`lift_ir_to_z3`）**：直接掃描 `@checker_i_hardly_know_her` 的 SSA 指令，追蹤 `alloca`/`store`/`load`/`getelementptr` 與 `add`/`sub`/`mul`/`icmp eq`/`strncmp`，自動生成全部 33 條 `z3` 約束並以否定解驗證全域僅存唯一解。
2. **純 Python LLVM IR SSA 直譯器（`interpret_ir`）**：按基本塊控制流（`br i1`、`br label`、`phi i1`、`zext`、`ret`）實際執行 `@checker_i_hardly_know_her`，驗證正解回傳 `1`，且改字元與錯前綴皆回傳 `0`。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[+] 解析 LLVM IR @checker_i_hardly_know_her: 長度 37 bytes，共提取 33 條基本塊約束
[+] Recovered Flag (z3 唯一解): byuctf{lL1r_not_str41ght_to_4sm_458d}
[+] LLVM IR 直譯器驗證        : 正例 -> 1 (You win!!), 改字元 -> 0, 錯前綴 -> 0
[+] 全部驗證 100% 通過！
```

最終 Flag：
```text
byuctf{lL1r_not_str41ght_to_4sm_458d}
```

### 關鍵收穫
1. **LLVM IR SSA 的結構化優勢**：未最佳化的 Clang LLVM IR 具有高度規則的 SSA 形態（每個變數僅定義一次、記憶體偏移明確由 `getelementptr` 給出），非常適合直接撰寫數十行的語法提升腳本轉交 `z3` 求解，比人工閱讀或先編譯再反編譯更精準快速。
2. **短路 `&&` 在 LLVM IR 的經典表示**：C 語言長串邏輯與運算會被編譯成線性串接的基本塊與單一匯合塊的巨型 `phi i1` 節點，只需辨識失敗跳轉目標即可直接抽出全部必為真的合取條件。
