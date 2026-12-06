# [LA CTF 2024] java-island

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源賽事** | LA CTF 2024（Reverse） |
| **檔案格式** | Java Archive (`game.jar`，5,446 bytes；內含 `JavaIsland.class`，Java 21 / classfile major version `65`，9,621 bytes） |
| **SHA-256** | `game.jar`: `6967b0055c7c3a14ae555f800b96da5bdbe8bdda92151b812fb57a1f79b51974`<br>`JavaIsland.class`: `f4cb0efb476dd0edbe63806d395acb44d567bf759e74a6a983022dd1c386c08b` |
| **保護 / 特徵** | 無混淆、保留源檔行號與欄位名稱、Java Swing 桌面文字冒險介面（`JFrame` + 雙按鈕 `JButton`） |
| **核心技術** | `jadx` / `javap` JVM 位元組碼逆向、8 狀態有限狀態機（FSM）分析、$2^8$ SHA-256 雜湊原像枚舉、BFS 最短路徑求解與真實 JVM 反射驗證 |

---

## 2. 初步偵察與關鍵邏輯定位

以 `jar tf game.jar` 與 `unzip -p game.jar META-INF/MANIFEST.MF` 檢視壓縮內容，整個 JAR 僅包含單一入口類別 `JavaIsland.class`（`Main-Class: JavaIsland`）。

透過 `jadx` 反編譯並以 `javap -v -c -p` 核對位元組碼後，確認程式結構相當精簡，核心狀態全為 `JavaIsland` 靜態欄位：

- `state` / `prevState`（`int`，初值 `0`）：當前與前一個場景編號（`0`～`7`）。
- `hasGlove`（`boolean`，初值 `false`）：是否持有防護手套（防蜘蛛咬傷，但同時觸發電腦旁毒氣陷阱）。
- `exploit`（`String`，初值 `""`）：於場景 `4` 累積的 8 字元攻擊動作序列（`'d'` 或 `'p'`）。
- `history`（`ArrayList<Integer>`）：記錄玩家自開局起的**每一次**按鈕選擇（`button1 -> 0`、`button2 -> 1`）。

兩顆按鈕在 `main()` 中分別透過 `LambdaMetafactory` 綁定至 `transitionState(0)` 與 `transitionState(1)`；每次狀態轉換後呼叫 `updateGame()` 更新劇情與按鈕文案，並在進入 `state == 5` 時連線至遠端驗題伺服器 `chall.lac.tf:31151`，將完整 `history` 串接為數字字串送出以換取 Flag。

---

## 3. 有限狀態機與約束還原

### 3.1 完整狀態轉換圖

```mermaid
flowchart LR
    S0["state 0: 房間中央"] -->|"0: 檢查電腦"| S1["state 1: 電腦前"]
    S0 -->|"1: 檢查拉桿"| S2["state 2: 拉桿前"]
    S1 -->|"1: 後退"| S0
    S1 -->|"0 (無手套): 登入"| S4["state 4: 駭入 X Enterprises"]
    S1 -->|"0/1 (有手套): 毒氣"| EXIT1["Game Over (System.exit)"]
    S2 -->|"1: 後退"| S0
    S2 -->|"0: 拉下拉桿"| S3["state 3: 蜘蛛網拉桿"]
    S3 -->|"0/1 (無手套): 蜘蛛咬傷"| EXIT2["Game Over (System.exit)"]
    S3 -->|"0/1 (有手套): 閱讀 Flag"| S5["state 5: TCP 送出 history 取得 Flag"]
    S4 -->|"8 次 0/1: SHA-256 吻合"| S6["state 6: 取得手套 hasGlove=true"]
    S4 -->|"8 次 0/1: SHA-256 不符"| S7["state 7: 防火牆封鎖 (exit)"]
    S6 -->|"0: 逃離通風口"| S0
    S6 -->|"1: 調查通風口"| S1
```

### 3.2 `state == 4` 的 SHA-256 驗證邏輯

`transitionState(int i)` 在 `tableswitch` 的 `case 4`（位元組碼偏移 `155..472`）會依序拼接 `'d'`（`i == 0`, `"Clobber the DOM"`）與 `'p'`（`i == 1`, `"Pollute the prototype"`），累積滿 8 個字元後直接進行 SHA-256 比對：

```java
// JavaIsland.transitionState(int i) — case 4 核心驗證
exploit += (i == 0) ? "d" : "p";
if (exploit.length() == 8) {
    byte[] target = new byte[]{
        69, 70, -81, -117, -10, 109, 15, 29,
        19, 113, 61, -123, -39, 82, -11, -34,
        104, -98, -111, 9, 43, 35, -19, 22,
        52, -55, -124, -45, -72, -23, 96, -77
    };
    if (Arrays.equals(MessageDigest.getInstance("SHA-256").digest(exploit.getBytes("UTF-8")), target)) {
        state = 6; // updateGame() case 6 會設定 hasGlove = true
    } else {
        state = 7; // Game over
    }
    updateGame();
}
```

將 Java 有號 `byte[]` 逐位元組以 `& 0xFF` 轉為無號十六進位，得到目標雜湊：

```text
4546af8bf66d0f1d13713d85d952f5de689e91092b23ed1634c984d3b8e960b3
```

### 3.3 `state == 5` 的遠端驗證協定

成功抵達 `state == 5` 後，`updateGame()` 會將 `history` 內所有整數串接成字串並加上換行符 `\n`，透過 TCP 傳送至 `chall.lac.tf:31151`：

```java
Socket socket = new Socket("chall.lac.tf", 31151);
String str = "";
for (Integer step : history) {
    str = str + step.intValue();
}
socket.getOutputStream().write((str + "\n").getBytes("UTF-8"));
Scanner scanner = new Scanner(socket.getInputStream());
story.setText(scanner.nextLine());
```

這表示即使繞過用戶端 UI 直接修改記憶體跳至 `state = 5`，遠端伺服器仍會重播並驗證整段 `history` 序列；必須送出**合法的完整通關點擊軌跡**才能拿到 Flag。

---

## 4. 求解器設計與實作

1. **SHA-256 原像枚舉**：`exploit` 長度固定為 8，且每位僅有 `'d'`、`'p'` 兩種可能，搜尋空間僅 $2^8 = 256$。直接枚舉可得唯一解：
   - `exploit` = **`dpddpdpp`**
   - 對應按鈕序列（`'d' -> 0`、`'p' -> 1`）：**`01001011`**
2. **BFS 狀態空間最短路徑搜尋**：以 `(state, has_glove, exploit)` 為節點建立與位元組碼完全等價的正向模擬器並做廣度優先搜尋（BFS），自動避開 `System.exit(0)` 陷阱（無手套拉拉桿、戴手套調查出風口），求出所有抵達 `state = 5` 的最短 `history` 序列（共 14 步）：

| 步數 | 當前狀態 | 點擊 (`i`) | 劇情動作 | 下一狀態 / 關鍵副作用 |
| :---: | :---: | :---: | :--- | :--- |
| 1 | `0` | `0` | Inspect the computer | `state = 1` |
| 2 | `1` | `0` | Click "LOG IN" | `state = 4` |
| 3–10 | `4` | `01001011` | 輸入 `dpddpdpp` | SHA-256 通過 → `state = 6`，`hasGlove = true` |
| 11 | `6` | `0` | Run away（避開毒氣） | `state = 0` |
| 12 | `0` | `1` | Inspect the lever | `state = 2` |
| 13 | `2` | `0` | Pull the lever（戴手套） | `state = 3`（安全看見 Flag） |
| 14 | `3` | `0` 或 `1` | Read the flag（兩鍵皆可） | `state = 5`（送出 `history` 至伺服器） |

完整離線求解與負例自檢腳本見 [solve.py](./solve.py)（支援可選參數 `--send host:port`）。

---

## 5. 驗證結果與收穫

### 5.1 獨立求解腳本驗證

```text
$ python3 solve.py
[+] Target SHA-256 : 4546af8bf66d0f1d13713d85d952f5de689e91092b23ed1634c984d3b8e960b3
[+] Unique exploit : dpddpdpp (clicks: 01001011)
[+] Shortest paths : len=14, count=2
    [1] 00010010110100
    [2] 00010010110101
[+] FSM forward & negative-branch self-checks passed!
```

### 5.2 真實 JVM 反射重播 `game.jar` 驗證

以本機 OpenJDK 21 直接載入 `game.jar` 的 `JavaIsland.class`，透過反射呼叫私有方法 `transitionState(int)` 重播前 13 步 `0001001011010`，實測狀態與劇情文案完全吻合：

```text
After 13 clicks: state=3 hasGlove=true exploit=dpddpdpp
history=[0, 0, 0, 1, 0, 0, 1, 0, 1, 1, 0, 1, 0]
story=<html>You reach for the lever, plunging your gloved hand into the thick veil of spider webs. ... where you see a flag that must've been there the entire time.</html>
[+] Real JVM JavaIsland.class state=3 + hasGlove=true verified!
```

> 註：第 14 步輸入 `0` 或 `1` 後程式會進入 `state = 5` 並向 2024 賽事伺服器 `chall.lac.tf:31151` 傳送 `00010010110100\n`（或 `00010010110101\n`）；因官方賽事伺服器已下線，本題以完整通關軌跡與真實 JVM 狀態驗證作為最終交付依據。

### 關鍵收穫

1. **Java 有號 `byte` 與 SHA-256 常數轉換**：JVM 的 `bastore` 指令以有號 8-bit 整數（`-128..127`）初始化 `byte[]`，轉回 Python 驗證時須做 `b & 0xFF` 還原無號位元組。
2. **互動式 GUI 題目的伺服器端軌跡檢驗**：面對會將歷史輸入 `history` 上傳驗算的桌面遊戲題，僅修補用戶端跳轉是不夠的，透過完整 FSM 建模與 BFS 搜尋才能同時產出合法且最短的互動輸入序列。
