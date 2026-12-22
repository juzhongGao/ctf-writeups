# [UofTCTF 2025] py-flagchecker

## 1. 題目概況

| 屬性 | 資訊 |
| :--- | :--- |
| **來源平台** | UofTCTF 2025（Reverse Engineering） |
| **檔案格式** | Python 3.10 腳本 `chall.py`（3,866 B）+ 加密位元組碼資料檔 `chall.flag`（44,589 B） |
| **SHA-256** | `chall.py`: `988c3298c6c7f6740d3e4eee7cbf741bd52dfcd9a6cf0a6aea9ec63ab3951091`<br>`chall.flag`: `84a3af03e30227698f491cae8680537054a8d0422552ebd27b4ad99b755243af` |
| **保護 / 特徵** | `inspect.getsource` 原始碼完整性綁定、多層 Python 3.10 `marshal` 位元組碼、執行期環境指紋金鑰派生、44 KB 內嵌標準庫 `pickle.py` 降噪 |
| **核心技術** | 遞迴前綴 XOR 串流解密、跨版本 Python 3.10 `marshal` 解析、執行期 Hook 攔截與 Pickle Protocol 0 還原 |

---

## 2. 初步偵察與三層載入鏈分析

### 2.1 第一層：`chall.py` 原始碼完整性綁定

檢視 `chall.py`（僅 19 行）：

```python
def e(m, k):
    r = [m[0] ^ (sum(k) & 0o377)]
    for _, i in enumerate(m[1:]):
        k = e(k, [m[_]])
        r += [i ^ (sum(k) & 0o377)]
    return bytes(r)

k = [(a * b) & 0xff for a, b in zip(
    map(sum, inspect.getsource(main).encode().splitlines()),
    map(len, inspect.getsource(main).encode().splitlines()),
)]
exec(marshal.loads(e(c, k)))
```

- 任何對 `chall.py` 的註解或插樁修改都會改變 `inspect.getsource(main)` 產生的 15 位元組金鑰 `k = [117, 167, 0, 48, 34, 58, 159, 220, 195, 70, 136, 149, 48, 125, 238]`，進而破壞 `marshal.loads` 觸發 `except` 印出 `"That is not the flag"`。
- 以原封不動的 `k` 解密 1,121 位元組密文 `c`，得到開頭為 `63 00 00 00 00 ...`（無 `qualname` 與 `exceptiontable` 欄位、且跳轉偏移以指令索引計數）的 **Python 3.10 `TYPE_CODE`** 物件（Stage 1）。

### 2.2 第二層：Stage 1 環境指紋與 `chall.flag` 分段解密

解析 Stage 1 的 330 位元組 bytecode，可見它先定義對摺異或函式 `e_fold(m) = bytes(a ^ b for a, b in zip(m, m[len(m)//2:]))`，並把以下執行期特徵全部混入動態金鑰 `l2`：
- `str([dir(_) for _ in locals().values()])`
- `str(marshal)` 與外層密文 `c`
- `marshal.dumps(e_fold.__code__.co_code)` 與 `traceback.format_stack()[-1]`（在 `exec` 內固定為 `File "<string>", line 1, in <module>\n`，與檔案路徑無關）
- `marshal.dumps(inspect.getsource.__code__.co_code)` 與外層 `e.__code__.co_code`（鎖定 **Python 3.10** 版本位元組碼）
- `marshal.dumps(open(__file__).read())`（再次綁定未修改的 `chall.py`）

接著開啟 `chall.flag`（44,589 B），以 3 位元組 big-endian 長度前綴連續讀取 **41 個加密區塊**（長度介於 270..2,035 位元組），每塊以 `e(chunk, l2)` 解密並滾動更新 `l2 = e(l2, l2)`，最後拼出 44,463 位元組的 Stage 2 `marshal` 並 `exec(marshal.loads(I))`。

### 2.3 第三層：Stage 2 內嵌 `pickle.py` 與旗標比對

在 Python 3.10 環境下不改動 `chall.py`，於匯入後對 `marshal.loads` 掛鉤攔截長度大於 5,000 的 `bytes` 參數，順利傾印出 44,463 位元組的 Stage 2（檔名欄位為 `"Yay you almost got it"`）。

反組譯 Stage 2 的 `main(flag)`（1,180 B bytecode）發現，作者把整份 Python 標準庫 `pickle.py` 塞入函式內部當作干擾，直到最尾端 offset `1134..1168` 才執行真正比對：

```python
if flag.encode() == bytes(loads(b'(I117\nI111\nI102\nI116\nI99\nI116\nI102\nI123\n...I125\nt.')):
    print('Congratz!! Now submit that flag')
else:
    print('That is not the flag')
```

`const[124]` 為 211 位元組的標準 **Pickle Protocol 0** 整數 tuple，直接反序列化轉成位元組即得完整旗標，且輸入原始 `chall.py`（Python 3.10）直接印出 `Congratz!! Now submit that flag`。

---

## 3. 求解器設計與實作

完整獨立腳本見 [solve.py](./solve.py)（不依賴原始檔案，且透過自建跨版本 `Py310MarshalReader` 可在 Python 3.8–3.13+ 任意版本直接執行）：

1. **Stage 1 現場解密與解析**：以遞迴串流函式 `decrypt_recursive_e()` 解密內嵌 `c`（1,121 B）並解析驗證 `chall.flag` 常數。
2. **Stage 2 跨版本 `marshal` 解析**：以 `Py310MarshalReader` 解析 44,463 位元組的 Python 3.10 `marshal` 結構，定位 `main` 函式常數池中唯一的 Pickle Protocol 0 負載（211 B）。
3. **Pickle 解碼與斷言驗證**：以標準 `pickle.loads` 還原 ASCII 旗標並完成自檢。

---

## 4. 驗證結果與收穫

```text
$ python3 solve.py
[*] Stage 1 解密成功（1121 B），目標檔名常數：'chall.flag'，bytecode 長度：330 B
[*] Stage 2 解析成功（file='Yay you almost got it'），抽出 Pickle payload（211 B）
[+] Flag：uoftctf{m0d1fy1n6_7h3_50urc3_0f_py7h0n_15_fun}
[+] 全部驗證通過！
```

並已於 Python 3.10 直接對原版 `chall.py` 實機驗證：

```text
$ echo "uoftctf{m0d1fy1n6_7h3_50urc3_0f_py7h0n_15_fun}" | python3.10 chall.py
This is a simple python flag checking service.
Please give the flag to check: Congratz!! Now submit that flag
```

**Flag**：`uoftctf{m0d1fy1n6_7h3_50urc3_0f_py7h0n_15_fun}`

### 關鍵收穫
1. **無侵入式 Hook 繞過原始碼自檢**：當目標使用 `inspect.getsource` 與 `open(__file__)` 綁定原始碼雜湊時，切勿直接編輯目標檔；改由外部驅動腳本先 `import` 再對 `marshal.loads` 掛鉤，即可在不更動半個位元組的前提下完整傾印各階段解包產物。
2. **辨識 CPython 版本特徵**：透過 `TYPE_CODE` 欄位數與 `JUMP_ABSOLUTE` 偏移單位（3.10 起由 byte offset 改為 instruction offset）可精準鎖定目標 CPython 3.10 執行環境。
