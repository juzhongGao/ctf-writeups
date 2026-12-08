# [DownUnderCTF 2024] pressing-buttons

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | DownUnderCTF 2024 — Reverse Engineering (`pressing-buttons`) |
| **檔案格式** | iOS `.ipa`（內含 `Payload/chal.app/chal`：Mach-O 64-bit ARM64 / Objective-C UIKit） |
| **SHA-256** | `pressing-buttons.ipa`：`5ba9a5331684654ff71c236953baf1312fca8d44da35c0cf71b4027f88ceff7c`<br>`Payload/chal.app/chal`：`0358b7bdfca0e9dc6e278be14a609f2217f091651112125197708ca5bef86ebf` |
| **保護 / 特徵** | 未剝離符號（保留完整 Objective-C 方法與局部 C 符號）、Xcode 15.4 / iPhoneOS 17.5 SDK、無加殼 |
| **核心技術** | Mach-O ARM64 Objective-C 靜態逆向、HSV 彩度指數衰減分析、Lehmer Code 排列字典序解碼、Unicorn ARM64 機器碼模擬驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

將 `pressing-buttons.ipa` 解壓縮後，核心套件位於 `Payload/chal.app/`。檢視 `Info.plist` 可知其 `CFBundleIdentifier` 為 `d.chal`、`CFBundleExecutable` 為 `chal`，並以 Storyboard（`Main.storyboardc`）載入主畫面 `ViewController`。

對主執行檔 `chal`（80,288 位元組）執行 `nm -m` 與 `otool -v -s __TEXT __cstring`，可立即定位全部自訂符號與明文字串：

- **`(__TEXT,__cstring)` 關鍵字串**：
  - `0x100005418`：`"Flag: "`
  - `0x10000541f`：`"button %d pressed"`
  - `0x100005431`：`"You lose..."`
  - `0x10000543d`：`"%c"`
  - `0x100005440`：`"\nYou win!"`
- **`(__TEXT,__text)` 核心函式與方法**（整個 `__text` 區段僅 `0xdc0` 位元組）：
  - `_setCircleButtonColour`（`0x100004000`）：將按鈕設為圓形並套用背景色
  - `_ptoc`（`0x10000408c`）：將 5 按鈕排列轉換為單一字元（**Flag 產生核心**）
  - `_hsvToUIColor`（`0x100004254`）：HSV 轉 `UIColor`（含關卡彩度衰減邏輯）
  - `-[ViewController B1:]` ～ `B5:`（`0x1000042c0`～`0x1000042e0`）：分別對應呼叫 `[self doPress:0]` ～ `doPress:4`
  - `-[ViewController viewDidLoad]`（`0x100004354`）與 `-[ViewController restart]`（`0x1000042ec`）：初始化 `game` 狀態結構與 `FL` 標籤文字
  - `-[ViewController renderState]`（`0x1000043f0`）：繪製上方 5 個目標圓圈（`S1`～`S5`）與下方 5 個按鈕（`B1`～`B5`）顏色
  - `-[ViewController doPress:]`（`0x1000046e0`）：驗證按鈕順序、推進關卡並將 `_ptoc` 結果附加至 `FL.text`
- **`(__DATA,__data)` 全域資料表**：
  - `_LEVELS`（`0x10000d938`）：74 組 5 位元組陣列（共 370 位元組，後接 2 位元組對齊填充），每組皆為 `{0, 1, 2, 3, 4}` 的合法排列
  - `_COLOURS`（`0x10000daac`）：5 組 HSV 浮點數三元組（每組 12 位元組，共 60 位元組）

---

## 3. 演算法與約束還原

透過 `otool -tV chal` 完整反組譯 `0x100004000`～`0x100004948`，可將整個應用程式還原為以下等價 Objective-C / C 邏輯：

### 3.1 遊戲狀態機與視覺干擾陷阱（`renderState` / `_hsvToUIColor`）

`viewDidLoad` 以 `malloc(0xc)` 配置 `game` 結構（三個 32-bit 整數欄位：`level`、`step`、`finished`）。每次進入新關卡時，`renderState` 會讀取 `_LEVELS[game->level][0..4]` 決定上方 5 個圓點 `S1..S5` 的目標顏色順序，而下方按鈕 `B1..B5` 則固定依序對應 `_COLOURS[0..4]`。

然而 `_hsvToUIColor`（`0x100004254`）從 `(__TEXT,__const)`（`0x100005410`）載入雙精度浮點常數 `0.6`（`0x3fe3333333333333`）：

```c
// 0x100004254: _hsvToUIColor(int level, float h, float s, float v)
UIColor *hsvToUIColor(int level, float h, float s, float v) {
    float factor = 1.0f;
    if (level >= 5) {
        factor = (float)pow(0.6, (double)(level - 4));
    }
    return [UIColor colorWithHue:h saturation:(s * factor) brightness:v alpha:1.0];
}
```

觀察 `_COLOURS` 的 5 組 HSV 數值：

| 按鈕索引 | Hue ($H$) | 角度 | Saturation ($S$) | Brightness ($V$) |
| :-: | :-: | :-: | :-: | :-: |
| `0` (`B1`) | `0.6944` | $250.0^\circ$（藍紫） | `0.50` | `0.65` |
| `1` (`B2`) | `0.8139` | $293.0^\circ$（紫紅） | `0.50` | `0.65` |
| `2` (`B3`) | `0.5500` | $198.0^\circ$（青藍） | `0.50` | `0.65` |
| `3` (`B4`) | `0.3345` | $120.4^\circ$（草綠） | `0.50` | `0.65` |
| `4` (`B5`) | `0.0001` | $0.0^\circ$（正紅） | `0.50` | `0.65` |

所有 5 個按鈕的明度 $V$ 皆完全相同（`0.65`）。當關卡數超過 5 後，彩度以 $0.6^{\text{level}-4}$ 指數衰減——第 15 關時彩度僅剩 $0.5 \times 0.6^{11} \approx 0.0018$，所有圓圈與按鈕在螢幕上都會退化成肉眼完全無法分辨的相同灰色，迫使參賽者透過逆向靜態分析而非手動遊玩來取得 Flag。

### 3.2 按鈕驗證與通關流程（`doPress:`）

```objc
// 0x1000046e0: -[ViewController doPress:]
- (void)doPress:(int)btn {
    NSLog(@"button %d pressed", btn);
    if (self.game->finished != 0) return;

    if (LEVELS[self.game->level][self.game->step] != btn) {
        self.game->finished = 1;
        [self.FL setText:@"You lose..."];
        return;
    }

    if (self.game->step != 4) {
        self.game->step += 1;
        return;
    }

    // 該關卡 5 顆按鈕全數按對：由本關排列計算一個 Flag 字元
    char c = ptoc(&LEVELS[self.game->level][0]);
    self.game->level += 1;
    self.game->step = 0;

    [self.FL setText:[[self.FL text] stringByAppendingFormat:@"%c", c]];
    if (self.game->level == 0x4a) { // 74 關全數通關
        self.game->finished = 1;
        [self.FL setText:[[self.FL text] stringByAppendingString:@"\nYou win!"]];
        return;
    }
    [self renderState];
}
```

### 3.3 排列解碼核心（`_ptoc` @ `0x10000408c`）

`_ptoc(const uint8_t *perm)` 先將 5 位元組排列包裝進 `NSMutableArray<NSNumber *>`，接著在堆疊上建立布林陣列 `available[5]` 並以 `memset(available, 1, 5)` 初始化，計算該 5-排列的**字典序排名（Lehmer Code）**：

```c
// 0x10000408c: _ptoc(const uint8_t *perm)
char ptoc(const uint8_t *perm) {
    // 實際以 NSMutableArray/NSNumber 包裝 perm[0..4]，n = 5
    bool available[5];
    memset(available, 1, 5);

    uint64_t rank = 0;
    for (int i = 0; i <= 3; i++) { // n - 2 = 3
        int val = perm[i];
        int smaller_avail = 0;
        for (int j = 0; j < 5; j++) {
            // 對應 ARM64 指令: cmp w10, #0; ccmp x9, x23, #0, ne; cinc x8, x8, lt
            if (available[j] != 0 && j < val) {
                smaller_avail++;
            }
        }
        // tgamma(5 - i) = (4 - i)!，以 fmadd / fcvtzu 累加
        rank = (uint64_t)((double)smaller_avail * tgamma((double)(5 - i)) + (double)rank);
        available[val] = 0;
    }

    // 關鍵平移：0x1000041f0: cmp x26, #0x9; b.hi ...; add x26, x26, #0x78
    if (rank <= 9) {
        rank += 0x78; // +120
    }
    return (char)rank; // sxtb w0, w26
}
```

數學表達式如下（設 $p = (p_0, p_1, p_2, p_3, p_4)$ 為 $\{0,1,2,3,4\}$ 之排列）：

$$r(p) = \sum_{i=0}^{3} c_i \cdot (4 - i)!, \qquad c_i = \bigl|\{\,j < p_i \mid j \notin \{p_0, \dots, p_{i-1}\}\,\}\bigr|$$

$$\text{ptoc}(p) = \begin{cases} r(p) + 120, & \text{if } 0 \le r(p) \le 9, \\ r(p), & \text{if } 10 \le r(p) \le 119. \end{cases}$$

這個設計非常巧妙：5 個按鈕共有 $5! = 120$ 種排列，原本排名落在 $[0, 119]$，無法涵蓋 ASCII `120..125`（即 `x`、`y`、`z`、`{`、`|`、`}`）；作者將不可列印區段 $[0, 9]$ 加上 $120$ 平移到 $[120, 129]$，使整個映值域 $[10, 129]$ 恰好完整覆蓋全部可列印 ASCII 字元（`32..126`）。

---

## 4. 求解器設計與實作

由於 `_LEVELS` 靜態儲存在 Mach-O 的 `(__DATA,__data)` 區段中，無需在 iOS 裝置上實際執行 370 次點擊，直接套用 `_ptoc` 即可還原完整 Flag。

為確保分析零誤差且完全不依賴外部執行檔，[solve.py](./solve.py) 採用**雙軌獨立驗證**架構：
1. **純數學 Lehmer Code 解碼**：內嵌提取出的 `_LEVELS`（370 位元組 Base64），逐關檢查排列合法性並依數學公式還原 74 字元。
2. **Unicorn Engine ARM64 原生機器碼交叉驗證**：直接內嵌從 `chal`（`0x10000408c`～`0x100004254`）提取的 456 位元組原始 ARM64 `_ptoc` 機器碼，啟用 `CPACR_EL1` 浮點／SIMD 權限，並以輕量 hook 模擬 `NSMutableArray`、`NSNumber`、`memset`、`tgamma` 與 stack canary，讓 Unicorn 實機執行每一關的原始二進位指令並比對輸出是否 100% 一致。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[+] 共驗證 74 關卡（每關 5 按鈕排列，總計 370 次按鈕輸入）
[+] 數學 Lehmer Code 解碼 : DUCTF{y0u_ar3_g00d_at_pr3ssing_butt0ns_z8y2hzjbx0y7xy19alewp8z9x01pvzq9xy}
[+] Unicorn ARM64 實機驗證: DUCTF{y0u_ar3_g00d_at_pr3ssing_butt0ns_z8y2hzjbx0y7xy19alewp8z9x01pvzq9xy}
[+] 雙重驗證 100% 吻合！
```

最終 Flag：
```text
DUCTF{y0u_ar3_g00d_at_pr3ssing_butt0ns_z8y2hzjbx0y7xy19alewp8z9x01pvzq9xy}
```

### 關鍵收穫
1. **iOS Mach-O Objective-C 逆向效率**：macOS 原生 `otool -tV` 與 `nm -m` 已能自動解析 Objective-C selector stub（`_objc_msgSend$<selector>`）與類別指標，搭配 LIEF 讀取資料區段，對中小型 iOS `.ipa` 可在數分鐘內完成精確靜態還原。
2. **ARM64 條件比較慣用法與浮點階乘**：`cmp w10, #0` 後接 `ccmp x9, x23, #0, ne` 與 `cinc x8, x8, lt` 是編譯器處理短路邏輯 `available[j] && j < val` 的經典無分支模式；而以 `tgamma(n - i)` 計算 $(n - i - 1)!$ 則是 Lehmer Code 在 C 語言中的簡潔實作。
3. **跨平台原生驗證**：即便目標為 iPhoneOS ARM64 Mach-O（無法直接在 macOS 上啟動 UIKit App），將純演算法函式與少數 Foundation stub 載入 Unicorn ARM64 模擬器，仍能完成 100% 原生機器碼等級的離線交叉驗證。
