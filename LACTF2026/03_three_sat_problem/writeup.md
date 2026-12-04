# [LA CTF 2026] the-three-sat-problem

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源賽事** | UCLA LA CTF 2026（Reverse） |
| **檔案格式** | ELF 64-bit LSB PIE executable, x86-64（C 編譯，**符號已剝離 `stripped`**） |
| **SHA-256** | `8617b16a760e73b48061b5868b7a8852c3b60dbfa0771bb58d9b2f60e3f92e5a` |
| **核心技術** | Stripped ELF 入口定位、`Capstone` 無分支布林電路符號提升（Symbolic Lifting）、GCC De Morgan 與 XOR 窺孔最佳化正規化、`z3-solver` 求解與唯一性證明、Unicorn 機器碼驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

目標二進位檔已剝離符號表（`stripped`），檔案大小約 82 KB，其中 `.text` 段（`0x1090`～`0x12982`）佔比超過 71 KB。由 ELF 入口 `start`（`0x11a0`）追蹤傳入 `__libc_start_main` 的首參數 `rdi`，定位主函式 `main`（`0x1090`）：

```c
int __fastcall main(int argc, char **argv, char **envp)
{
  char *p = input_buf_15060;
  char flag_out[41] = {0};

  puts("Have you solved the Three-Sat Problem?");
  fflush(stdout);
  fgets(input_buf_15060, 1280, stdin);
  input_buf_15060[strcspn(input_buf_15060, "\n")] = 0;

  // 1. 長度必須恰好為 1279，且每個字元僅能為 '0' (0x30) 或 '1' (0x31)
  if ( strlen(input_buf_15060) == 1279 )
  {
    while ( (uint8_t)(*p - '0') <= 1u )
    {
      if ( ++p == &input_buf_15060[1279] )
      {
        // 2. 通過巨型布林驗證函式 sub_1289，且 input_buf_15060[754] 最低位元必須為 1
        if ( !eval_circuit_1289() || (input_buf_15060[754] & 1) == 0 )
        {
          puts("I see you haven't.");
          return 1;
        }
        puts("Incredible! Let me get the flag for you...");

        // 3. 依 .rodata @ 0x13080 的 320 個索引組裝 40-byte Flag
        for ( int i = 0; i < 320; ++i )
        {
          int idx = flag_bit_indices_13080[i];
          flag_out[i >> 3] |= (input_buf_15060[idx] & 1) << (i & 7);
        }
        puts(flag_out);
        return 0;
      }
    }
  }
  puts("Please be serious...");
  return 1;
}
```

注意 `0x111b` 處的額外測試指令 `test byte ptr cs:0x15352, 1`：由於輸入緩衝區始於 `0x15060`，偏移 `0x15352 - 0x15060 = 0x2F2 = 754`，即額外指定單文字約束 $v_{754} = \text{True}$。

---

## 3. 巨型布林電路剖析與符號提升

### 3.1 指令集統計與位元平行特性

`sub_1289`（`0x1289`～`0x12982`，共 `0x116f9` = 71,417 bytes）體積龐大，若直接交由通用反編譯器生成巨型 C 表達式會既慢又難以解析。先用 `Capstone` 掃描該函式的全部 **13,801 條指令**並統計助記符分佈：

| 指令助記符 | 出現次數 | 角色說明 |
| :--- | :---: | :--- |
| `mov` | 5,151 | 讀取 `.bss` 輸入位元組與 `0x3c0` 堆疊暫存槽交換 |
| `and` | 3,661 | 子句合取累積與 `& 1` 位元遮罩 |
| `or` | 3,411 | 子句內部文字析取（Disjunction） |
| `not` | 1,466 | 負文字取反（Negation） |
| `xor` | 97 | `xor reg, 1`（GCC 對布林最低位元取反的窺孔最佳化） |
| `push` / `pop` / `sub` / `add` / `ret` | 15 | 固定函式序言與尾聲（無任何分支跳躍指令） |

這個統計揭示了兩個極其關鍵的代數性質：

1. **完全無分支（Branchless Straight-Line Code）**：全函式沒有任何一條 `jmp`/`jcc`/`cmov` 指令，本質上是一張展開為機器碼的布林有向無環圖（Boolean DAG）。
2. **位元位置完全正交（無進位與移位）**：函式主體僅含 `mov`、`and`、`or`、`not`、`xor`，沒有任何加減法或移位指令。由於每個輸入字元皆屬於 `{'0', '1'}`（即 `0x30` 或 `0x31`），其高 7 位元恆為常數 `0x30`，**唯有最低位元（Bit 0）攜帶符號變數 $v_i \in \{\text{False}, \text{True}\}$**；而最終回傳前的高 7 位元經 `& 1` 遮罩恆收斂為 `0x0`，因此只需在單一位元布林代數 $(\{\text{False}, \text{True}\}, \land, \lor, \neg)$ 上對 `sub_1289` 做一遍線性符號模擬即可精確提取全部約束。

### 3.2 編譯器最佳化還原與 Tseitin 轉換結構揭秘

在符號執行提取 AST 時發現，GCC 在編譯期對局部布林式做了兩項等價變換：
- **De Morgan 合併**：將 $(\neg a \lor \neg b)$ 改寫為 `not(and(a, b))`（例如將子句內部的負文字析取合併為先 `and` 再統一 `not`）。
- **單一位元取反指令替換**：將已遮罩過的布林值取反編譯為 `xor reg, 1`（共 97 處），等價於 $\neg\text{reg}$。

透過在 AST 上遞迴下推否定號（$\neg(A \land B) \equiv \neg A \lor \neg B$、$\neg(A \lor B) \equiv \neg A \land \neg B$）並展開分配律，整座 71 KB 機器碼電路被無損還原為 **2,877 條純 CNF 子句**，且子句規模呈現驚人的精確數學對稱性：

- **變數總數**：$1,279 = 320\text{（Flag 位元）} + 959\text{（Tseitin 輔助邏輯閘變數）}$
- **子句分佈**：恰好由 **$1,918$ 條 2-SAT 子句**與 **$959$ 條 3-SAT 子句**組成（$1,918 = 2 \times 959$，$1,918 + 959 = 2,877$）！

這完美揭示了出題者的底層構造方式：先以 320 個 Flag 位元為輸入構造包含 **959 個二輸入邏輯閘（AND / OR / NAND / NOR）** 的驗證電路，每個邏輯閘經標準 **Tseitin Transformation** 恰好產生 2 條二元子句與 1 條三元子句（共 $959 \times 3 = 2,877$ 條子句），最後在 `main` 中以 `test byte ptr [0x15352], 1`（即 $v_{754} = \text{True}$）釘住整座電路的最終輸出線！

---

## 4. SMT 求解、唯一性證明與指令級驗證

完整程式碼見 [solve.py](./solve.py)（正規化子句資料封裝於同目錄 [cnf_data.py](./cnf_data.py)，確保無原始執行檔時依然真實執行完整 SAT 求解）：

1. **`z3` 求解與唯一性驗證**：將 2,877 條 CNF 子句與 $v_{754} = \text{True}$ 送入 `z3.Solver()`，約 **0.1 秒**即得滿足賦值；進一步加入阻斷子句 $\bigvee_{k=0}^{319} (v_{\text{idx}[k]} \neq \text{model}[v_{\text{idx}[k]}])$ 後再次求解返回 `unsat`，從數學上證明 320 個 Flag 位元具有**全局唯一解**。
2. **雙向二進位驗證**：當本機存在原始 ELF 時，腳本自動執行 `LIEF` + `Capstone` 即時符號提升比對全部 2,877 條子句，並將解出的 1,279 字元寫入 **Unicorn `x86-64` 模擬器** `.bss @ 0x15060`，真實跑完 `sub_1289` 的 13,801 條機器碼確認 `AL == 1`。

---

## 5. 驗證結果與收穫

```text
$ python3 LACTF2026/03_three_sat_problem/solve.py
[+] Variables / Clauses : 1279 vars, 2877 CNF clauses + 1 unit constraint
[+] Witness Sample      : 011111110011010111011011000001010111001111011111... (len=1279)
[+] Unique Flag         : lactf{is_the_three_body_problem_np_hard}
[+] LIEF + Capstone symbolic CNF lifting verified (2,877 clauses exact match)!
[+] Unicorn x86-64 native execution of sub_1289 (13,801 insns -> AL=1) passed!
```

### 關鍵收穫
1. **先做指令集剖析再決定逆向策略**：面對數萬行規模的巨型驗證函式，先用 `Capstone` 統計指令種類（確認無分支、無跨位元進位），能將原本複雜的 64-bit 機器碼模擬直接降維成純 1-bit 布林符號求值，速度比通用符號執行引擎（如 `angr`）快上百倍。
2. **阻塞子句（Blocking Clause）驗證唯一性**：在多變數欠定或含輔助 Tseitin 變數的 SAT 題目中，總變數可能有不只一組解，但透過對目標輸出位元施加阻塞子句檢查 `unsat`，可嚴密確認 Flag 唯一無誤。
