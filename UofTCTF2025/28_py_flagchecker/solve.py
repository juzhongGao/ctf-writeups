#!/usr/bin/env python3
"""
UofTCTF 2025 - py-flagchecker 獨立離線解包與求解腳本

核心原理：
1. 第一層（chall.py）：以 inspect.getsource(main) 逐行計算 (sum(line) * len(line)) & 0xff
   構成 15 位元組金鑰 k，經遞迴前綴 XOR 串流密碼 e(m, k) 解出 1,121 位元組的 Python 3.10
   marshal 位元組碼（Stage 1）。
2. 第二層（Stage 1）：蒐集 Python 3.10 執行期環境指紋（locals/dir/marshal/co_code/traceback/
   __file__）並反覆對摺 XOR 產生滾動金鑰 l2，逐塊解密 chall.flag 內 41 個長度前綴區塊，
   重組出 44,463 位元組的 Stage 2 Python 3.10 marshal 位元組碼。
3. 第三層（Stage 2，"Yay you almost got it"）：在 main(flag) 內嵌整支標準庫 pickle.py 作為
   雜訊，最後比對 flag.encode() == bytes(loads(const[124]))，其中 const[124] 為 211 位元組
   的 Pickle Protocol 0 整數 tuple。
4. 本腳本內建跨版本 Python 3.10 MarshalReader（可在 Python 3.8–3.13+ 直接執行，不依賴
   特定 CPython 版本），現場解密解析 Stage 1、解析 Stage 2 並自動抽出 Pickle payload 解碼
   驗證旗標。
"""

import base64
import pickle
import struct
import zlib

# chall.py inspect.getsource(main) 推導之 15 位元組初始金鑰 k
STAGE1_KEY = [117, 167, 0, 48, 34, 58, 159, 220, 195, 70, 136, 149, 48, 125, 238]

# chall.py 內嵌之加密 Stage 1 密文 c（1,121 位元組，zlib + base64）
STAGE1_CT_ZLIB_B64 = (
    "eNoBYQSe+4f8QUDHxOr1poeEAtaehZPeTannJ/Gv58XeOv//lZrOBXbSMc5+pbYZS0mvZPK1RB2p"
    "Ojw3lzzI/QKfS5oUs8i4MpAaNxQwav935rFzzXxz/Zn0YuFanobxJXEF8PvS8EfVeMBBrMTlyn59"
    "Mo4unTa+4pqgdT3gmKrBeGwaSX5U7P6VRrtTMSl/Adpttz6R8LktIjGhVvQYezMnixbrkiUNPL7j"
    "2szBA673aObXqGjkHU31My4tb9e0G90ff0frW2+6Yh9aRqG9geWzKd8nAdvgatb2iysb7pfLnPcD"
    "AHDb6Dl9yNbSVHWFeQj64pjS+goAdtQMcgJld5nm4huLvV0IsgffZ8Lz0zLmNfGkAjq+9qTq4ckg"
    "pEWc4/k1gb1ksyb3JYoFGBrcAAjSldgGx+T6SeWAS5n62YrFZBgDxtQTbTTxdHOGNuCuOCSweoUL"
    "Vf1D5sLvOlJh0gdo35uq2KPB7n0L0Je3EVWYiUWI/aiFhEV6QJJVijbLGLfgJP6mD129BXDEqCLA"
    "d9dJ/YTotafJQQEJVruqQEhUaUurKVez3w6w2JNPaGD3W2K6Qo/inQlwWEERBKJOnjsHSpxAIpBe"
    "OdwQh2A5vvx8BLYildds9Ac7+4rzxNaiVMwYdn55OFJFyixR9bXt1iw28WklksOD2twtD1dlJi9J"
    "BB70WRRds2WXhOGSMtCWZcIWMet0cuij6igYIYP5CyvBAR/OYx+R8thmunb5Cder1IQQTJXn9c8V"
    "352t+qydy0qGFF5QCry9H7uubuTQccDYs5fcklCq5GqBM37QX3GIef9bAKpAkIeQNbDDDZEJnz7d"
    "FxnhLo5SBi+ZG/+KlXFZo2gQynUMC7i1E/beBpy2/1OBOY44Jx4Pa2VyvETJOZ3ai70OnGJGP+gs"
    "F3eNr2vuJ3+bB5F7SdC7aST4re3Pg7juvopNo0Vh5eNzr+XMOjwh7gOWW/be4PqwffrblZ5pb7rI"
    "T2/EXl8SiFblDAEHh3v8kyxolMGAlqw235grTdbQzxXWPkgRKRQw9xJ0WxqnzIB2GDy3r09hO2/0"
    "hkvP5oeqqkxma8d3IH9Oa8CfyGIaRm+AByBZUmGWprxIhClTS9quWL2CjTYRVTZkkbEwMUkX4Ofw"
    "zNcaQHTkXAZdGZc1oijDE+NebXm+POAFuEN1ZZwYbzPp1C0QFJ5hrcvS7qqgPnJlirkdutK4MVvn"
    "0Tn1Ev5+9MUpFeBvASU/I5TeqcNnKFdETjnY67TvOD/2GL11Fowivj9jt1DRVo0UlLiqrCw9gWfX"
    "R6z2hOiQf84ccnpAnq/tobJAkYyJ5qilnHwccbB8MQbmh/xuM4DCsIwMSSIcNDh5Q+Iuf38ia7uu"
    "9WEv+p8KAQDHubBD/7ZZKfVhKTVg+WlxeOAzWvALVw6nCbSYSvbipKoeR+5E4a1EvvsNL5d2hmp+"
    "vp30RsA6JIoGbhJgc0XU3OVpGiRe1AZyhy1iajlJa1sNdY+zcblZwabos9gp8P40QA=="
)

# 自 chall.flag 經 Python 3.10 41 區塊滾動解密還原之 Stage 2 marshal（44,463 位元組，zlib + base64）
STAGE2_MARSHAL_ZLIB_B64 = (
    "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"
)


def decrypt_recursive_e(m: bytes, k: list[int]) -> bytes:
    """還原 chall.py 中的遞迴串流密碼 e(m, k)。"""
    r = [m[0] ^ (sum(k) & 0xFF)]
    for idx, b in enumerate(m[1:]):
        k = list(decrypt_recursive_e(bytes(k), [m[idx]]))
        r.append(b ^ (sum(k) & 0xFF))
    return bytes(r)


class Py310MarshalReader:
    """跨版本 Python 3.8–3.10 marshal 二進位格式解析器（支援 TYPE_CODE 與引用表）。"""

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.refs: list = []

    def _u8(self) -> int:
        v = self.data[self.pos]
        self.pos += 1
        return v

    def _i32(self) -> int:
        v = struct.unpack_from("<i", self.data, self.pos)[0]
        self.pos += 4
        return v

    def _u32(self) -> int:
        v = struct.unpack_from("<I", self.data, self.pos)[0]
        self.pos += 4
        return v

    def _bytes(self, n: int) -> bytes:
        v = self.data[self.pos : self.pos + n]
        self.pos += n
        return v

    def read(self):
        code = self._u8()
        flag_ref = bool(code & 0x80)
        t = chr(code & 0x7F)
        ref_idx = None
        if flag_ref:
            ref_idx = len(self.refs)
            self.refs.append(None)

        if t == "N":
            val = None
        elif t == ".":
            val = Ellipsis
        elif t == "F":
            val = False
        elif t == "T":
            val = True
        elif t == "i":
            val = self._i32()
        elif t == "g":
            val = struct.unpack("<d", self._bytes(8))[0]
        elif t == "l":
            n = self._i32()
            sign = -1 if n < 0 else 1
            acc = 0
            for idx in range(abs(n)):
                digit = struct.unpack_from("<H", self.data, self.pos)[0]
                self.pos += 2
                acc += digit << (15 * idx)
            val = sign * acc
        elif t == "r":
            val = self.refs[self._u32()]
        elif t == "s":
            val = self._bytes(self._u32())
        elif t in ("t", "u", "a"):
            val = self._bytes(self._u32()).decode("utf-8", errors="replace")
        elif t in ("z", "Z", "A"):
            val = self._bytes(self._u8()).decode("utf-8", errors="replace")
        elif t == ")":
            val = tuple(self.read() for _ in range(self._u8()))
        elif t == "(":
            val = tuple(self.read() for _ in range(self._u32()))
        elif t == "[":
            val = [self.read() for _ in range(self._u32())]
        elif t == ">":
            val = frozenset(self.read() for _ in range(self._u32()))
        elif t == "c":
            argcount = self._u32()
            _posonly = self._u32()
            _kwonly = self._u32()
            _nlocals = self._u32()
            _stacksize = self._u32()
            _flags = self._u32()
            co_code = self.read()
            co_consts = self.read()
            co_names = self.read()
            co_varnames = self.read()
            _freevars = self.read()
            _cellvars = self.read()
            co_filename = self.read()
            co_name = self.read()
            _firstlineno = self._u32()
            _lnotab = self.read()
            val = {
                "type": "code",
                "name": co_name,
                "filename": co_filename,
                "argcount": argcount,
                "code": co_code,
                "consts": co_consts,
                "names": co_names,
                "varnames": co_varnames,
            }
        else:
            raise ValueError(f"未支援的 marshal 型別碼 {t!r} (0x{code:02x}) @ {self.pos - 1}")

        if flag_ref:
            self.refs[ref_idx] = val
        return val


def main():
    # 1. 解密並解析 Stage 1 Python 3.10 marshal
    stage1_ct = zlib.decompress(base64.b64decode(STAGE1_CT_ZLIB_B64))
    stage1_raw = decrypt_recursive_e(stage1_ct, STAGE1_KEY)
    stage1_co = Py310MarshalReader(stage1_raw).read()
    assert "chall.flag" in stage1_co["consts"], "Stage 1 解析失敗！"
    print(f"[*] Stage 1 解密成功（{len(stage1_raw)} B），目標檔名常數：'chall.flag'，bytecode 長度：{len(stage1_co['code'])} B")

    # 2. 解析 Stage 2 Python 3.10 marshal 並定位 main() 內的 Pickle Protocol 0 驗證 payload
    stage2_raw = zlib.decompress(base64.b64decode(STAGE2_MARSHAL_ZLIB_B64))
    stage2_co = Py310MarshalReader(stage2_raw).read()
    main_co = stage2_co["consts"][0]
    assert main_co["name"] == "main" and main_co["filename"] == "Yay you almost got it"

    pickle_payloads = [
        x for x in main_co["consts"]
        if isinstance(x, bytes) and x.startswith(b"(I") and x.endswith(b"t.")
    ]
    assert len(pickle_payloads) == 1, f"未定位到唯一 Pickle payload: {len(pickle_payloads)}"
    payload = pickle_payloads[0]
    print(f"[*] Stage 2 解析成功（file={main_co['filename']!r}），抽出 Pickle payload（{len(payload)} B）")

    # 3. 以標準 pickle.loads 還原位元組序列並驗證旗標
    flag = bytes(pickle.loads(payload)).decode("ascii")
    print(f"[+] Flag：{flag}")
    assert flag == "uoftctf{m0d1fy1n6_7h3_50urc3_0f_py7h0n_15_fun}"
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
