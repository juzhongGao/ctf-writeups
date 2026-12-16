# [corCTF 2025] tagme

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | corCTF 2025（Reverse Engineering） |
| **檔案格式** | ELF 64-bit LSB PIE executable, x86-64, dynamically linked, stripped（14,552 位元組） |
| **SHA-256** | `0b28202ec2787d3e5b490f06b09e061139f846c1c817ee92350e7dbd49ed5b4e` |
| **保護 / 特徵** | 符號剝離、PIE、10 條規則的 2-Tag System（環狀佇列容量 `0x11f8 = 4600`） |
| **核心技術** | 2-Tag System（De Mol Collatz 編碼）識別、位置字元約束還原、Collatz(27) 冰雹峰值溢位分析、Unicorn Engine x86-64 實機驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

本執行檔體積僅 14.5 KB，`.text` 區段僅 `0x645` 位元組，完整反組譯即可將全部函式一目了然：

| 虛擬位址 | 功能角色 | 說明 |
| :--- | :--- | :--- |
| `0x1209` | `reject(msg)` | 印出 `"%s\nRejected\n"` 並呼叫 `exit(1)` |
| `0x123b` | `accept(msg)` | 印出 `"%s\nAccepted\n"` 並呼叫 `exit(0)` |
| `0x126d` | `queue_init()` | 重置環狀佇列 `head = tail = 0`，清空 `0x11f8`（4,600）位元組緩衝區 |
| `0x12a4` | `enqueue(ch)` | 將 `ch` 寫入 `buf[tail]`、`tail = (tail + 1) % 0x11f8`；**若 `tail == head`（佇列滿溢），立刻呼叫 `accept("Interesting")`！** |
| `0x1318` | `dequeue()` | 若佇列為空則 `reject("Dry")`，否則自 `buf[head]` 彈出 1 位元組 |
| `0x13ab` | `lookup_rule(ch)` | 於 `.data.rel.ro` 規則表 `0x3ce0`（10 筆 `{char, char*}`）查找 `ch`，找不到回傳 `-1` |
| `0x13f8` | `tag_step()` | 執行一步 **2-Tag System**：彈出 2 個字元 `(c1, c2)`（任一不在表內即 `reject("Bizzare")` / `reject("Bizzarre")`），並將 `rule[c1]` 字串逐字元 `enqueue`；若佇列長度 $< 2$ 則回傳 `1`（停機） |
| `0x1505` | `main()` | 讀入輸入、檢驗格式與逐字元位置約束、將內部字串入佇列後反覆呼叫 `tag_step()`，停機時呼叫 `reject("Boring")` |

---

## 3. 演算法與數學結構還原

### 3.1 10 條 2-Tag System 規則表（`0x3ce0`）

解析 PIE `R_X86_64_RELATIVE` 重定位後，10 條展開規則為：

| 規則 | 符號 | 展開字串 | 狀態分析 |
| :---: | :---: | :--- | :--- |
| 0 | `'a'` | `"ns"` | **核心有效規則** |
| 2 | `'n'` | `"a"` | **核心有效規則** |
| 6 | `'s'` | `"aaa"` | **核心有效規則** |
| 1, 3, 4, 5, 7, 8, 9 | `'b','d','p','f','e','j','c'` | `"jjj","q","cor","gg","tt","gg","flag"` | 皆會展開出不在表內的非法字元（`q/g/t/o/r/l`），一經展開必觸發 `Bizzare` 失敗 |

扣除 7 條干擾規則後，剩下的 3 條規則：

$$
a \to ns, \qquad n \to a, \qquad s \to aaa
$$

正是 Liesbeth De Mol（2008）提出的經典 **3 符號 Collatz（$3n+1$）2-Tag System**！對任意正整數 $m$ 編碼為 $a^m$：
- 若 $m$ 為偶數：$a^m \xrightarrow{m/2\text{ 步}} (ns)^{m/2} \xrightarrow{m/2\text{ 步}} a^{m/2}$（對應 $m \mapsto m / 2$）
- 若 $m$ 為奇數：$a^m$ 在最後一個 $a$ 吃掉首個 $n$ 後錯位，改由 $s$ 展開為 $aaa$，最終變成 $a^{(3m+1)/2}$（對應 $m \mapsto (3m + 1) / 2$）。

### 3.2 `main` 的輸入與逐字元約束

1. 輸入須符合 `corctf{<inner>}\n`，`getline` 回傳長度須滿足 $9 \le \text{len} \le 39$，即內部字串長度 $1 \le L \le 30$。
2. 逐字元位置約束（`0x161d..0x16ac`）：
   - **偶數位置（$i \equiv 0 \pmod 2$）**：要求 `c <= 'l'` 且 `c != 'c'`。因第一輪偶數位置會被當成展開符號 `c1`，唯有 `'a'` 不會產生表外非法字元。
   - **奇數位置且 $i \bmod 6 \in \{1, 3\}$**：要求 `c > 'k'` 且 `c != 's'`（有效字母表中為 `'n'` 或 `'p'`）。
   - **奇數位置且 $i \bmod 6 = 5$**：要求 `c > 'p'`（有效字母表中唯一為 `'s'`）。

> [!TIP]
> 在 2-Tag System 第一輪執行時，奇數位置字元只作為 `c2` 被檢驗是否在 10 字元規則表內隨即丟棄。依此位置規則填入 `'a'`、`'n'`、`'s'`，構成重複的鳳梨字串 **`ananas...`**！

### 3.3 唯一通關條件：Collatz(27) 冰雹峰值撞破 `0x11f8`

由於程式**唯一**的 `accept("Interesting")` 位於 `enqueue()` 的環狀佇列滿溢檢查（容量 `0x11f8 = 4600`），而對所有 $L \in [1, 30]$：
- 其他長度最終皆快速停機（最高峰值不超過 80），回傳 `Rejected: Boring`；
- 唯獨 **$L = 27$**（`ananasananasananasananasana`）在首輪過後進入著名的 **Collatz(27)** 冰雹軌道（$27 \to 82 \to 41 \to \dots \to \mathbf{9232} \to \dots \to 1$），在第 **28,370 步**時佇列長度衝破 `4,600` 觸發滿溢，立刻印出 `Interesting\nAccepted` 並 `exit(0)`！

---

## 4. 求解器設計與實作

完整獨立腳本見 [solve.py](./solve.py)（內嵌壓縮後的 `tagme` 載入區段與重定位資訊，不依賴原始執行檔）：

1. **完整 2-Tag System 搜尋**：依 `main` 的位置約束構造 $L = 1..30$ 的候選字串並以精確環狀佇列模擬，證明唯有 $L = 27$ 觸發滿溢（28,370 步、峰值 4,600），還原旗標 `corctf{ananasananasananasananasana}`。
2. **Unicorn Engine x86-64 實機模擬驗證**：載入原始 PIE `tagme` 機器碼、套用全部 13 筆 `R_X86_64_RELATIVE` 與 7 筆 `PLT/GOT` 函式 stub，真實執行 `main`（`0x1505`）驗證正例輸出 `Interesting\nAccepted`（`exit=0`）、反例 `corctf{ananas}` 輸出 `Boring\nRejected`（`exit=1`）。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[*] 命中發散／溢位長度 L=27：步數=28370，峰值=4600，inner='ananasananasananasananasana'
[+] Flag：corctf{ananasananasananasananasana}
[*] Unicorn 實機驗證（正確旗標）：exit=0, output=['Enter flag:', 'Interesting\nAccepted']
[*] Unicorn 實機驗證（停機反例）：exit=1, output=['Enter flag:', 'Boring\nRejected']
[+] 全部驗證通過！
```

**Flag**：`corctf{ananasananasananasananasana}`

### 關鍵收穫
1. **辨識經典計算模型**：看到「每次彈出 $k$ 個字元、只依第一個字元查表附加字串到尾端」的迴圈，即可立即認出 Emil Post 的 $k$-Tag System，並透過過濾產生表外死字元的干擾規則，直指核心的 3 符號 Collatz 系統。
2. **將「佇列溢位」視為正向勝利條件**：不同於常見的密碼比對題，本題把 `accept()` 藏在環狀佇列 `tail == head` 的溢位分支中，巧妙結合了數論中 $n = 27$ 的異常冰雹峰值（9,232）。
