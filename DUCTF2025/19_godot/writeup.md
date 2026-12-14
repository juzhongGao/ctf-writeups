# [DownUnderCTF 2025] godot

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | DownUnderCTF 2025（Reverse Engineering） |
| **檔案格式** | Windows PE32+ x86-64（Godot 4.4.1 引擎，81.4 MB）+ Godot 加密資源包（`.pck`，474 KB） |
| **SHA-256** | `.exe`: `e3a9dd9c59a7f843ec828cbfc6ec6917c10438f24ba74071119296ff81c83d3a`<br>`.pck`: `ec6e1b475678cd788a890764d12ace16216726e9114727e7fd79e8acee4d852c` |
| **保護 / 特徵** | Godot 4.4.1 `PACK_DIR_ENCRYPTED`（`flags = 0x1`）全目錄與資源檔 AES-256-CFB 加密 |
| **核心技術** | PE32+ 錯誤字串交叉參照提取 `script_encryption_key`、Godot `FileAccessEncrypted` 解密、GDScript 機制逆向與 TileMap 像素字還原 |

---

## 2. 初步偵察與金鑰提取

### 2.1 解析 `.pck` 標頭

檢視 `ductf_2025_godot_encrypted.pck` 前 140 位元組，符合 Godot 4 `GDPC` 格式：
- `magic` = `b"GDPC"`、`fmt_ver = 2`、引擎版本 `4.4.1`
- `flags = 0x1`（`PACK_DIR_ENCRYPTED`），代表目錄表與各檔案皆以 **AES-256-CFB-128** 加密
- `file_base = 0x2930`，目錄區位於 `0x60`：`file_count = 111`，緊接 Godot `FileAccessEncrypted` 結構：
  - `0x64..0x73`：16 位元組明文 MD5
  - `0x74..0x7B`：8 位元組明文長度（`0x2894` = 10,388 位元組）
  - `0x7C..0x8B`：16 位元組 AES IV
  - `0x8C..0x292B`：AES-256-CFB 密文（補齊至 16 位元組倍數）

### 2.2 自 Godot PE 執行檔靜態提取 `script_encryption_key`

Godot 匯出加密專案時，會將 32 位元組的 `script_encryption_key` 直接編譯進引擎執行檔的 `.data` 區段。在 `ductf_2025_godot_encrypted.exe` 中搜尋錯誤字串 `"Can't open encrypted pack directory."`（位於 `.rdata` RVA `0x4413498`），對其搜尋 RIP 相對定址 `LEA` 交叉參照，迅速定位到 `PackedData::try_open_pack` 的呼叫點（RVA `0x26834fd`）。

往後檢視 RVA `0x2683565..0x26835c3` 反組譯結果：

```asm
0x2683565: mov      edx, 0x20                        ; key 長度 = 32 位元組
0x2683588: mov      rdi, qword ptr [rip + 0x1f00f21] ; 讀取指向 script_encryption_key 的指標 (RVA 0x45844b0)
0x26835ac: movzx    r12d, byte ptr [rbp + rdi]       ; 逐位元組複製 32B 金鑰
```

讀取 RVA `0x45844b0` 處的指標得 `0x143f78540`（`.data` 區段 RVA `0x3f78540`、檔案偏移 `0x3f77140`），即刻取得 32 位元組 AES-256 金鑰：

```text
script_encryption_key = 52d066de1115fc479e53fcf821715ad7db73e12df7e557833712136b4ff7529e
```

以此金鑰解密 `.pck` 目錄表後，明文 MD5 100% 吻合，完整列出 111 個封裝檔案，包含 `src/` 下全部 5 支明文 GDScript 腳本。

---

## 3. 遊戲邏輯與隱藏區域還原

本題劇情致敬 Samuel Beckett 荒誕劇《等待果陀》（*Waiting for Godot*），核心腳本僅數十行：

1. **`src/shop.gd`（果陀出現條件）**：
   ```gdscript
   func _ready() -> void:
       var now := int(Time.get_unix_time_from_system())
       var day := 86400  # 24 * 60 * 60
       check = now - day
       godotSprite.hide()

   func _process(delta: float) -> void:
       var now := int(Time.get_unix_time_from_system())
       if now == check and godot == false:
           godot = true
           godotSprite.show()
   ```
   果陀被設定為「昨天（`now - 86400`）」才會現身，正常遊玩永遠等不到；若實機通關須將系統時間倒撥 24 小時。

2. **`src/area_2d.gd` 與 `src/player.gd`（隱藏區傳送）**：
   接觸 Pozzo 區域後會將 `body.lucky = true`；若同時滿足 `lucky and godot` 並在商店按下互動鍵，玩家即被傳送至天空隱藏區 `(0, -10000)`：
   ```gdscript
   if shop:
       if lucky and godot:
           global_position.x = 0
           global_position.y = -10000
   ```

3. **`src/tile_map_layer.gd`（天空像素字旗標）**：
   `_ready()` 會遍歷內嵌的 `coords` 陣列（共 308 個 `Vector2i(x, y)` 座標，分佈於 `x ∈ [-40, 39], y ∈ [-255, -244]`），在 `y = -241` 的天空平台上透過 `set_cell()` 逐格繪製出兩行 5 格高的點陣文字。

---

## 4. 求解器設計與實作

完整獨立腳本見 [solve.py](./solve.py)（不依賴原始 81 MB `.exe` 與 `.pck`，直接內嵌 `src/tile_map_layer.gd` 的原始 Godot `FileAccessEncrypted` 密文區塊與提取出的 AES-256 金鑰）：

1. **AES-256-CFB 解密與 MD5 校驗**：實作 `decrypt_godot_file()`，現場解密出 6,704 位元組的 `src/tile_map_layer.gd` 明文並校驗 16 位元組 MD5 摘要。
2. **TileMap 座標渲染與自動 OCR**：以正規表達式抽出全部 308 個 `Vector2i` 座標並印出完整 ASCII 點陣圖，再以 `ocr_band()` 依空白直行自動切分並比對 5 列高點陣字型表，輸出與斷言完整旗標。

---

## 5. 驗證結果與收穫

```text
$ python3 solve.py
[*] AES-256-CFB 解密 src/tile_map_layer.gd 成功（6704 位元組，MD5 校驗通過）
[*] 解析出 308 個 TileMap 座標（x ∈ [-40, 39], y ∈ [-255, -244]）：

  y=-255 |       ##  # # ### ### ###   # ### # # ###     ##  ### # #     # # # # #   #     
  y=-254 |       # # # # #    #  #    #   #  # # #       # # # # # #     # # # # #   #     
  y=-253 |       # # # # #    #  ###  ##  #  ### ###     ##  # #  #      # # # # #   #     
  y=-252 |       # # # # #    #  #    #   #  # # #       # # # #  #      # # # # #   #     
  y=-251 |       ##  ### ###  #  #     #  #  # # ### ### ##  ###  #  ###  # #  # ### ###   
  y=-250 |                                                                                 
  y=-249 |           #  # ### # # ### ##      ##  ### #   # ### #   # ##  ### ##  #        
  y=-248 |           ## # #   # # #   # #     # # #   ## ## #   ## ## # # #   # #  #       
  y=-247 |           #### ### # # ### ##      ##  ### # # # ### # # # ##  ##  ##  ##       
  y=-246 |           # ## #   # # #   # #     # # #   #   # #   #   # # # #   # #  #       
  y=-245 |           #  # ###  #  ### # # ### # # ### #   # ### #   # ##  ### # # #     ###
  y=-244 | ####                                                                            

[*] 自動點陣字元辨識：Row1='DUCTF{THE_BOY_WILL', Row2='NEVER_REMEMBER}'
[+] Flag：DUCTF{THE_BOY_WILL_NEVER_REMEMBER}
[+] 全部驗證通過！
```

**Flag**：`DUCTF{THE_BOY_WILL_NEVER_REMEMBER}`

### 關鍵收穫
1. **Godot 4 加密資源包靜態破解流程**：即使沒有對應的 PDB 符號檔，透過引擎內建錯誤字串（如 `"Can't open encrypted pack directory."`）做單次 `LEA` 交叉參照，即可在數秒內精確定位 32 位元組 `script_encryption_key`。
2. **Godot `FileAccessEncrypted` 結構**：目錄表與個別加密檔案共用完全相同的封裝格式（`MD5(16B) || plain_len(8B) || IV(16B) || AES-256-CFB-128(ct)`），且內建 MD5 校驗能立即確認金鑰正確無誤。
3. **跨平台無需啟動遊戲引擎**：在 macOS ARM64 環境下完全不需執行 Windows 遊戲檔，僅透過靜態解密與座標視覺化即可 100% 精確還原隱藏關卡內容。
