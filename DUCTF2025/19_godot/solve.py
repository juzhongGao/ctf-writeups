#!/usr/bin/env python3
"""
DownUnderCTF 2025 - godot 獨立離線解密與像素字還原腳本

核心原理：
1. ductf_2025_godot_encrypted.pck 為 Godot 4.4.1 加密資源包（flags=0x1, PACK_DIR_ENCRYPTED），
   目錄表與各資源檔皆採用 Godot FileAccessEncrypted 格式（16B MD5 + 8B 明文長度 + 16B IV +
   AES-256-CFB-128 密文）。
2. 32 位元組 AES 金鑰（script_encryption_key）編譯於 ductf_2025_godot_encrypted.exe 的
   .data 區段（RVA 0x3f78540），可由錯誤字串 "Can't open encrypted pack directory." 的
   交叉參照（RVA 0x2683588）直接取得。
3. 遊戲腳本 src/shop.gd 需將系統時間回撥 86,400 秒觸發果陀出現，與 Pozzo 對話取得 lucky
   狀態後，src/player.gd 會將玩家傳送至天空隱藏區 (0, -10000)，由 src/tile_map_layer.gd
   以 308 個 TileMap 座標繪製出兩行像素字旗標。
4. 本腳本內嵌 PCK 中原始加密的 src/tile_map_layer.gd 區塊，執行 AES-256-CFB 解密、
   MD5 完整性校驗、ASCII 點陣渲染與像素字自動辨識。
"""

import base64
import hashlib
import re
import struct
import zlib
from Crypto.Cipher import AES

# 自 ductf_2025_godot_encrypted.exe (.data RVA 0x3f78540) 提取之 32 位元組金鑰
SCRIPT_ENCRYPTION_KEY = bytes.fromhex(
    "52d066de1115fc479e53fcf821715ad7db73e12df7e557833712136b4ff7529e"
)

# PCK 中 src/tile_map_layer.gd 的原始 FileAccessEncrypted 加密區塊（zlib+base64）
ENCRYPTED_TILEMAP_GD_ZLIB_B64 = (
    "eNoBWBqn5UkH0zIx/XXEsTq6sv8R66QwGgAAAAAAAOpz2sJ4lIojXs019GjifTR7u2WVTFZZwOJG"
    "S5bMOugRrFhcjFqi5z6T1NC3m5QSqWL3TDng8NPCAqV8q6oRTJqhugyJzwRvHLrTIRA8BzTjIqnR"
    "MKmg1HxV6OFqndoNOtzOr7ZsJDWg8y+4Aumi4KzXTeU5kg2u3XKxYNwdI3rh5GCVvsvhi2Gpnojk"
    "6RtAh5YQGgqskN66e4aX5NwqZcYsk6tEO+jLmS9NNRYHs7Ko8nxbr6ehOhssD12ewV6gBng0c2v6"
    "hQ0OYKytWFX/f0wsG1B+eN3uJoL+YWAUSs1giaqopBSwZtUMmUEX8Iizue76Ta4YiC7Yx0o3B/HH"
    "9YyoF89lp4wR4SQyb/FwfqS5NBZ1QQi9unqdbM6ptd2QzLTJxfmis1kT6vVOTqQtXMgNPInNZY5g"
    "VGtkFoFe0Vf4FOewdby/xir7ekpnoYWPHJNysq/GjMl2J1ONXz55GR4XiWgsUmBCmiX3rPi3tnjf"
    "MnvuvTBpmjbM5ZeMbOLAm2hFTO2mWKXQ+lUqGm4+SHcjza1zGmLRhplj0A/Scle37aL1PrHyZr5L"
    "cQWkB3/SHcjrvPwjQ6lXOZ1880X6e16dvWg1z0qPXo4+6gk3bz28pWRfmKVJ3FgjcyS2ATnvlxHA"
    "AZ81c7xvFKZKe3pzbZsN+7AyLnLdIGwil4fo1nU/LpRcWJrcA6CojpYzRsp9qUWp5snzJCmCQKDn"
    "DrlcTvY4V9G4gzC7/c+3TUUeZRBnvrxZYQCTDzT+1ZDoQt9V7kk0PlR8hrZTNo7qApkqgCYTZQub"
    "saT4qRm1MMLnokEJvbzPJT3Cw+n0ejHNv1tK6PnhAqBO76Y7MdTRwlvQeb91eJ+TQFM5XaqV1Upw"
    "DpBGNSedfpCufbNWuEtYjnC69xe3uzSOHikhzpo0XsFxnxZeXy3mg7vQUltm+U08XaODi22w7AX8"
    "tBrKOiFD/DGRijNdDxz/1pQ0tO+UbTwA7J8tmQp2NkNhTf73f5M1iTJoNeRUY3+MasEgLxPntxLj"
    "/TENQ13N+VaJdhGKGblV0grXH6dkzl6Fkp/sSvib0nZKWJhCo1cJy7vxNJg+u2VGONUqHcYabjE4"
    "6VmtCPPXoBmFMVBBqN3vj6izvarHxlwWraFFpBv9MwDzwd+QrLqHNuPeVVZz9L9MwJswJHIp20e1"
    "OUH1j1WQ6SkicidgvtxVb0cTE0p3jqp/0TPw9F3+dRMBmp8sz+y+T/ZmCnTmdnA0iAhrZgqrml6G"
    "bGVATMVNXK+VsxrqjNrvyVwKg8TDCts1RH8XAC7sh9d3v56hkZue85qXV6bqf90jp4tYYY5ZKQfI"
    "GLCUPDzLZX8Tpq07bDttl00CuLkxNNUb7Du4BNuYupy/1GKpo0vkkp2BMJglDpm7+ToECoh3g+76"
    "ABw45scuZ6/g7sf5x1AuI+Y4cVvlreF0ZJnNwLnU2Nycvg7jIkk6Ndgm4+oVtiUFN3y6sCAy0NHF"
    "6EAavG9U3JIa5ObemEOh7YRqxSWpBqtUxohd0r3OHINoWaTosX0lZPvTvfpyGSWsY9ib363UCi4g"
    "5ULIGR1Y7CLwKk5Z4zojLvVP5bNvZmprieYjHuV0bh3ZlJUwnwUFjYg3qYGff3k6NWgnFToAD3Sg"
    "LxQMI4UfnVZ6CbdX1k7yDvRVg3XfJfYZelpNbSbvQMl+MsLGgLsCpukI5mgbX5JJ97VeGg2kaeBc"
    "gbL10b4lRolJZAvckqkElnGS/CWFtb5zKh0O+ls00hLC861UinjFv+X3VwJI04eag8SG8phMFxQy"
    "V/GFzLdaYTpZ45hBFKhKENI6ZwDFbNi6jWOy33jFLandVuWgIqrUvm4bmJHtRugx15GQCoPYALEs"
    "16wBDO7crSDTffnuunttsnHTzaBorinB2LD0ci8OXuq/iLKjp1uRw2962p4ikdvH9gXKUh2Meu4Q"
    "e3qy8wfjihfpDk6El20or9MLv9VYE93Bat4dzjLhSsiBjDCYb9y1zl7+mG9QMnNfoTN1jvTJHtco"
    "E4bt6TOmImkN0lo+WSU+UVeaPKt68QHXUCQo3BjYcv3FBlmGoVwafn6HNb06p59roufitMEqeyaL"
    "UO4cWRUTe7Vo7nlsrKHRiWTV3hVqWPPlLtXuXJlcSK9n9jxiVL9X/fL80Gv8wdgCk/rMinOB5iJz"
    "q8+0wayqRADTv5eHVJiHtUCdffhriGD/us+ZaftbZZcGmoRtVmlXcT5noDE1jX0eGLG5h3Zxiu/W"
    "rSL2lcqzoPq2USXh3QnR9yPEAkvyWI+W0kmGLbFdfT6sT8leuFwV9BUJvaZF/o8H4DFG1bkmj97B"
    "ZeZ0APe3SQli/DGPJiKtRiq20ZNQc3CUgutpF3Q0cp+BWEaMfd5R4iHI4VSkkCNPsBxVKHczinlX"
    "SfHDqd6vbcJlulVcecUJkRW788wChhKOVzRMnj0y6Tl4OmNVXqN5ufX34eYMbv8trT6I73/gUMgv"
    "dZrKZK/JGVhPWwV0Z8Fj+us0D3jpa2/3b6Hy/XlMFvaUUihqFqF9GdUcmgu6vth/T2dGKwTkuoIn"
    "pooOcpYrmhK5/aB0MYCCwW4OWu9iJn/LebUqjZzxLj+zPqV8N4CpK3pJYjYIKpXCpUWdts+uuplU"
    "7W8Kr2ayYCcxY8WWdYB5cMd+S6cnythSv5HJexLBNPIbGMTY0fcGkZ9j704n1QgOjsaatUyCp+GH"
    "iklAFjd7ebTtSt5H7PdYLKzqch429+GX9mg5GlUS1302eOr/tHtSgTDNNvNuRqh2GQXtkJmyGuQ3"
    "33yWAbYNE98BxYYObsXUXghSmF5vlgMqJXHhcRGLb+yQShkYjvJdR38o54EdRfq5QGFl1+/Inr6x"
    "IYJ1SMI8svcbmkpPH71FwW/BkAc1mvCaevIwPN4Kbyk0z7pCw7Nus7BjqMukR7EnroYv3O/jdCG5"
    "mZB0RMprP2Kh7NOpMfpJHPZKsXMZo/tz0JJHTgej3hjgPTX6mL1oCh6aushO7i02M+kQjTqgXx+A"
    "6zyNFgC2iSHXg99iuq2nqnPHifWtcroSnrGqQNsPNBp7Z8669pyn6AWm7wXwUvt6x24ROcOJnBUF"
    "1nofml/4ml3eEPr96LuNZjzjRa+QPOsi6xx74vclWg7SDKg6JAPhTQhLeyWCiRwjntPtLap6ZeyY"
    "GgS0nS0nKHDKkLswkxxdDU05MyCRMMFv3RV4Xe6et7cfQu5n4rF+wtU1GN0DGexAsJ3pE9DTz06J"
    "dDslV5aRKYCnAlOgN1j5PaJiQzCjk+ZOYy5D4WshBMJ+/U2OKjtTK8fmWV4PHrkBi4XJmuiAmLNj"
    "9Zin56Dx90L7H6UocyI7qt/4YMNbLAiuD7F53nfe2PS2zlZk+Q0OYN/ipBjwVFmf9F2rCuhFIu6P"
    "VZQDqAcarM/jBwtw8+u7mCtyj1nkghIYBL+oPi9sqwn9qL3jeeK7sEUGLsvmvvwze/GdHFewneWL"
    "Ft/ytZ4ZUOUDiqyI/rQoPatnsjD24J1fiUJbi7QmqdZnk+OeZ1Vknl7DwkOJuCwyD1kF6VNVBRlB"
    "4ESMR9r2hbal4aYPN/b3Tugj9Xc1ePUpwhbqEc4bC9+l0XJ6Sh6kKIiEBitpGO61cnHjHlOyHDoC"
    "4tAC6nWji+dEzKm4QfR+CGKk2urKbLmQ/JwSwdnmU8j3EvCxqF/rQ2wvSF60ZWjyulk+AcdTEIlb"
    "3YAPtFw4fI3d8B+Hr39QnMZscfAdp/rcKM4fgI1uj+YmDdkx4TMmWPGOrC04x4KEcTWnnC3zA3t1"
    "k0KbSbWOoIvxrPMgT8Jz/yVaIpNdovAAnWkjC5keMYBBHLYdofK3bNY2daX5wVrI2sEY6VgAV9gL"
    "96GoR2JbyecPld3jsaGP/pBqgCFs7k+KLxQtS/itGM1ihcCMv4NE1z/sLSWDS7wS1q0QknzUEvJO"
    "F0SU2W5WtJ24JBvqmwCCRSKIcGN525/L9wIhb3u0ZCK/4IrZUrNOxFY8A00TALFB4BebYl02HcCJ"
    "H6aZ+EEWCxt5djsnvMSnEvrZ9JYIZuM6EBsgbXM/o5xxj6I2Dj48xVpAwnWryFOn5Ma1gUDOc6ju"
    "xhVwi+T4nBn3Tyg1WhGYVdAauz/zHlu2jbpsLFYWju0VsQBcFmhb9P2h//nAajGFz6T5I5aB4yvq"
    "Iqsxg7VgGJfrRnyBGcTg6xobRhcVSIF1SGQ31nnuBnRDH4oAwbJU9pM43/TDELzKYE7FJ0yuA0VD"
    "Hfrw6WwSLtMUOMixFVKlnj5Clic8p8noqeqBIA1CpKmqOZRIj/eDV23RZYYX+o4511fmFHh/eVoO"
    "tMSJ5TpcKPFBwh1F+3xbN7hgnkSmCyNmD1BGu3dthHzF3xbqy1NcufPO6YVLDqyGIdW4R0a7ptSU"
    "LneNsfhfuLFd5VsNBdboBiVyh9Q1tmrvxQTjdPXyYndxeK6mzQYW+sim0Nl94LiNdf99rTzFMdJh"
    "VKYtsToyqrIEzTa9MJP4em6KQpcY6N0k+NUPF+Bgl82JZNWgak9C5CRvfb+LMyIYSLTOti9OOqbQ"
    "28wKn47Sle4MLpntiHXIpIl3NrRjQBju4itIAEx7mbL693j/4ZDDY2HugdTLSKo1rq4iQQZJXxVq"
    "cbXIR6kKsAXGSHnyVqyk+4JE7kWdKjNyCiBY+EeTnF0JvAya8pHQwHTJpiasSGpZEFb9PznkK5J3"
    "rLgNbbCj+gmTi4Lz6wN9D3y0F+umYGm0Z3HchuGw72I2qfJlZIv5T+iyBSiNzavzcoanMlTq3z5+"
    "Usfq6rqbqtP2svkwhwCuyJzVzjw0ax9NigbiIx7rRKpJlVUZOfzphjvRaCei45y5W1O+6LOvcIB1"
    "5FZSwbgddPi1pcS4Bnph05oznbZJ21KEr62urNz5ilAlGoJSsCnXl7GQH812+2Qp3C9QILRKqTnO"
    "WoxZ6CzIpXzKcvvGT35aAiVtZJ1x2HdOAbwb2CBW+T5dX/1OEUdU9FkWanVMWXt6yRpeRNeGeeg6"
    "1McEDna/DzYE1pTWZkemSqOyxvW6iMtQZd0NfQ+YpxBj284Lw/UEWZSlTz1q0ygldq1yvwuUOpr0"
    "lpHI63olxcMIwaI2gErQaIptpOh1vtI53EYyd4PV8IHvCMccSOlruLgy+z7rSp3BAMyqzU6S7ev5"
    "KcL/u/CWO7+AU5ewjPEGyCCxoKTbtBz8t6StjP+7zp4FjwWhx/OT2FO0iORPAz3y0PAcjHkZH9H1"
    "Sq0qjHRHPF7cZlepVQCBecvlveLp3ng7UYTtb55eJtgKEPUZwdfW2D6HOpDh3nweUAo5LRWAf+MP"
    "xPCp2ssx4I8MTvomwTtUFCuLVCf0ghqVxacq0032tWZul1OlPWtDxMTXMbTXpbtW9P7q1RDRaoiO"
    "C8Vl0+DVVH/ko9EP+7jZCkRSFSb9PTMQdT8PNLr+09UTen2fuI7+21IOrAaLy5ioNmkirgSZjpND"
    "K9ajXuQekeVN5vz9hAock9dwmHcJca85MrwVki5GXS0xuQ4urUXK1/MtIKkzo+A+BSYPO+AXMWkf"
    "r13BA0NMifCwEnY/pc4UxO4z0LPqHfOc/fkZA1h37k86dGKBx1CRN36fZd1JwDwEUB3enHmkLNw2"
    "ODCIXGH6HljUKw4RGKqk6M+IEW9uvZ8FwQ31brwPFl8AyuAxrbYQep1VnG9ho+OHMisEjAMGy15x"
    "TiANHyM7I81iQ7Kma9wOmQdH62ksQjCcp+TFcn6B0jL958/YXjvnySwAjaLXyZQQmxS+5aP5MmCr"
    "VtPVccbEWo7McJPxfTZgV2twbX3g3qeA3G/DAF7X1LTlm19iM65rsMP1hcus4GV7Lxo2dMVCgOTe"
    "nUKIG0Qcuolf/xHuMFtsZXjpz9fsYHnMJDA4DrLOET3Ek4+zDccOxF+1Vw0b6cBZ3NsKJnxh/iU3"
    "lyE14D0SPwmPMvmgQt4jYrpCq/KrqQ6tKWNqOKzqfdJAE67fnIAjzpfS2eXcgjz+gJVrbQakd/Z9"
    "5Ndv+eGxCW27K2t5m2YEsFM0IcRwduZxnO4kOXUTpDQ7hXhDjdOr1NmhAT8VBxXeufgnOgzB9KU+"
    "7mMZA3hH2KGXoxc7DAK4UW66DdJmTDlFLA7Db0HG8nwpSDsqqUhdIXbm6IsN/mydI816Nrt3tvuo"
    "96jWL9Tb2Lvh3EkiqdGgv/CQwzm4lFZqHSRCtqH3L15po4rJPqOVjq66Vr0pzehR9KfRFgdpfRFW"
    "JB23HE7Ji4SKBHy2mPIKM1XHf0/gJbFz2FHcp9VkkgAOCOM8qOa9qHaBIORPLhPQJtYgmV585jn7"
    "LZf/CUL5FpBNkhOODhbUskQk/FNvbsXb8i+MERs8S9JzThr9fXpTXAT4LI5lppxiPJCv6pkF3S8G"
    "PIGguK1xgYpIK1h9yM0nrNjyWQQQhnLQlbQCHNhdq2ZCLbaS5GqQQKeMQ0yomvN/4KJLiPmEVgFv"
    "Muvq0+jAanErSjs9q9aFGJBAR7PbkwwmzgVFXqK4wbo43flxh8L6DHPNBFFMssNOlGvoprj5lUjt"
    "zz4Nt5og4lgykDQUvbaJBrg/yP0rjuCVXyqprS2Z6e4PCE3wMGDMklEEbfzrTet/vucHtDEDoJDV"
    "XZzW302iaEFSTBkIXUey0eR0QXYWaa4g67dPPh0Shyq15Z9rQKt46NHtg8Xy9q0SMgZLAMdiA32k"
    "M22iqv5KIflLT64jtB0z6jGUhWAahjRJXuBLtE4m+aNTlDvNx3K3SqS3zcIJd6a/ksjucrvfCWEI"
    "VHF3xGD9T/EIpfuSQSvzZ9/PNVsP1GilVB4iZpZX6EAMmHkYxo+XRrWvlknTwUcyBCZimZBpUC7i"
    "opf2ho19baLqtPnokkZIB4Lb/AJ9iyEUSviHC0pqbweSmGDSd+jQ78cSOEZHmBEpmHE568jMR3Z7"
    "FqtzblQaufc1HNLv3r/27rCiWqjkzrODXVi09Fe1cs5pUVXsfqotdqdomP/sOldPWG8zDxu9B/h+"
    "6fSqV9UiVfseDrXv6MQw3OcLuSIXMMj4dJ74VT8Qb/3QYOQNORunc8XwFW5zfsZSqGvIvKO07dkz"
    "uxKyt871Qpuc7l0crBgrIfe3RRKkY/drO+depgwnyFamRomBlLu/Sl6Q16GUG48mR8ijoJNkr43H"
    "2CGYMXOr5zIqBlcg3QzyW6Z385JvWzayXyQIbZNqOevL/DnPN6KeazssLXFp/txhDpuymoKMDMAC"
    "crn3vdxWQicbjrYS4cAP8TnpwLSSz85YYnUt0eTrLR1826mfXq25jtlto+ltJ3i8iw3VjCI+irky"
    "owwdD1os3STGXshC3N8BjrrmmfHtVrZBsmtHhvWUy0lkMrlGkU2MBcPcoErqQb483zFHdxwt28wI"
    "WMpdquQqpSA+eYvFQMsBB9V1KjCI7mWwx+HpJFEiv5nJ5swxXo+wp69alGLU3R1XoystgFiii34q"
    "sDy6vADe2H43HdLN5BZBYYLUpiBv5Jw05lt46C8W1U91mD839NzacWppFRbapTmdATaNVmBx3JXQ"
    "WpQcOY664cmlCMyW9ABoNe/it4cAaRzH1A4nP5dEobeUyyqHLERY+liVA+KykKFeCVOyehApGiRO"
    "dGEb1HsW+3JhPb+bZCDUBlduW/nTcyQZPAwNgEs8aB5IeFIP+8xBaNXbFVUilVIFm75jlEMjq3yz"
    "B/f1diuGiF9Wmu9v4prXdz7ZfnYHHzQpgVQ3TE0CbisCNoGHVC6KtWPiZ4BnaIH9k0tO9kZhHQnk"
    "XmgK4MC8Q151vykyu+24qVQftgRzriAJdMAr1lbfIKmU6CdaWc9w+t1C7OjJiQJy4VguSV52zXYh"
    "wvmaplPWnGw7JJsS8F8S7fbZXaiITluphNSlNlFdbVzbnvTtZIGyNiyMD2kGYDJd1IEKViLegiD7"
    "DcYWPagE53vIY2eMXyZ4ZzsHBN9HIBFlcTB3aACatMgdDfQVjT2S2rKu4oNr6cYSGqJn+QWekgpM"
    "VKmZ4ypWGSzqNZdnsvj3eZAX8qAMvEExvMbxfVctfCnYxKQHeL5+EtVCcxU5yZyXGYs2QvLUzBCj"
    "EgWre3eL7g5MOZtr4xIOQzw2iGc88X3DXUH9XVK4ueuqsfWK55RtYkH3rzCqtt7hn5survHP1fCy"
    "jX4xH6VV//2nCm2sZnZKoQnRcRdlwFezA2w55ue3C6t3H349CE4oEhMqm8x5VE761RV5rdI6iVdv"
    "oFXT8cm3qKKBBc/4o8s2oWNdDsKgHHkZuJGNvJ/OasSrz/6HawyPnpGGINLwNWwlzDQCusfW09EG"
    "GVLm+rhEysQtVIxNk+z/zUYxrZX/bnl6g+7rdm3b/zsTUrHGOK2m+EHQs4bLDRb6qHaVmBFi53G/"
    "Cb+ADscA2GhA/dxii14TJe+xBJrjXPxKVWF0FxB5zbEuW7I8J4k/BykBGUBdlNBK62v1i1FkVLiQ"
    "nm8pPvCEXB0pdbW2ZnV25iAA+IRg4SHg++2+ckqyAchcjOLU4MkUDtiJHneQ2LQRH3h3l+ofWDFx"
    "BlUWXSafIGJpIa1VpjvZRtBel01oPi8s/rl14YoGe6d6qydWRbwLr2m/N/qjsMuc7kGVOeOIBaNo"
    "1lrTFzNPEjVWweDSrSEiLI9cB1/4MR8FSefbj/jzLAm9X35U7hfFG/EuK//GvybHwLOUl7D+gV1x"
    "VPWtZpM9o00WQZj1rkswNiBF99RpBEPk+CsYx+Z9Wrv8JhFAhCVqzimsTeyhTy7FpKfYu4vBqrsn"
    "SC2Wu1wbBWWNZrUE6HWjk24XLKHb3+eIeCOS5/DaWnYAx7IpY3nunTPymjcXiMROhBjiLe4ej1Lp"
    "meCObC5K023e7Mov1hN2DrswVwew81W/YkVSqX7Klp9hO+QRKo1cCCI2EBqkHZA9X8Y5gqOkGa95"
    "dXN9GVHo3ObEfRzyIrPBhdU8F9Y4CopuTFaaHs3F8b2peguD/Ap7rQluB9cLNZCZGw2FqVRQHppR"
    "mOS8YuFMLn5Y+csnPxYiSSKJZZlqoLiA4Qn8JvM="
)

# 5 列高度點陣字型對照表（用於自動 OCR 辨識渲染結果）
FONT_5ROW = {
    ("## ", "# #", "# #", "# #", "## "): "D",
    ("# #", "# #", "# #", "# #", "###"): "U",
    ("###", "#  ", "#  ", "#  ", "###"): "C",
    ("###", " # ", " # ", " # ", " # "): "T",
    ("###", "#  ", "###", "#  ", "#  "): "F",
    (" #", "# ", "##", "# ", " #"): "{",
    ("# ", " #", "##", " #", "# "): "}",
    ("# #", "# #", "###", "# #", "# #"): "H",
    ("###", "#  ", "###", "#  ", "###"): "E",
    ("###", "#  ", "## ", "#  ", "###"): "E",
    ("   ", "   ", "   ", "   ", "###"): "_",
    ("## ", "# #", "## ", "# #", "## "): "B",
    ("###", "# #", "# #", "# #", "###"): "O",
    ("# #", "# #", " # ", " # ", " # "): "Y",
    ("# # #", "# # #", "# # #", "# # #", " # # "): "W",
    ("#", "#", "#", "#", "#"): "I",
    ("#  ", "#  ", "#  ", "#  ", "###"): "L",
    ("#  #", "## #", "####", "# ##", "#  #"): "N",
    ("# #", "# #", "# #", "# #", " # "): "V",
    ("## ", "# #", "## ", "# #", "# #"): "R",
    ("#   #", "## ##", "# # #", "#   #", "#   #"): "M",
}


def decrypt_godot_file(blob: bytes, key: bytes) -> bytes:
    """依 Godot 4 FileAccessEncrypted 規格解密並校驗 MD5。"""
    expected_md5 = blob[0:16]
    plain_len = struct.unpack_from("<Q", blob, 16)[0]
    iv = blob[24:40]
    ct = blob[40:]
    pt = AES.new(key, AES.MODE_CFB, iv=iv, segment_size=128).decrypt(ct)[:plain_len]
    actual_md5 = hashlib.md5(pt).digest()
    if actual_md5 != expected_md5:
        raise ValueError(f"MD5 校驗失敗: expected={expected_md5.hex()}, actual={actual_md5.hex()}")
    return pt


def ocr_band(pts: set[tuple[int, int]], y_top: int, x_min: int, x_max: int) -> str:
    """將 5 列高的點陣區域依空白直行切分為字元並比對字型表。"""
    rows = [
        "".join("#" if (x, y_top + dy) in pts else " " for x in range(x_min, x_max + 1))
        for dy in range(5)
    ]
    width = len(rows[0])
    # 找出非全空直行的連續區段
    glyphs = []
    col = 0
    while col < width:
        if all(rows[r][col] == " " for r in range(5)):
            col += 1
            continue
        start = col
        while col < width and any(rows[r][col] == "#" for r in range(5)):
            col += 1
        glyph = tuple(rows[r][start:col] for r in range(5))
        glyphs.append(glyph)

    chars = []
    for g in glyphs:
        if g not in FONT_5ROW:
            raise ValueError(f"未知點陣字元: {g}")
        chars.append(FONT_5ROW[g])
    return "".join(chars)


def main():
    enc_blob = zlib.decompress(base64.b64decode(ENCRYPTED_TILEMAP_GD_ZLIB_B64))
    gd_bytes = decrypt_godot_file(enc_blob, SCRIPT_ENCRYPTION_KEY)
    gd_src = gd_bytes.decode("utf-8")
    print(f"[*] AES-256-CFB 解密 src/tile_map_layer.gd 成功（{len(gd_bytes)} 位元組，MD5 校驗通過）")

    pts = {
        (int(x), int(y))
        for x, y in re.findall(r"Vector2i\((-?\d+),\s*(-?\d+)\)", gd_src)
        if int(y) < -100
    }
    xs = [p[0] for p in pts]
    ys = [p[1] for p in pts]
    print(f"[*] 解析出 {len(pts)} 個 TileMap 座標（x ∈ [{min(xs)}, {max(xs)}], y ∈ [{min(ys)}, {max(ys)}]）：\n")

    for y in range(min(ys), max(ys) + 1):
        line = "".join("#" if (x, y) in pts else " " for x in range(min(xs), max(xs) + 1))
        print(f"  y={y:4d} | {line}")

    line1 = ocr_band(pts, -255, -34, 36)
    line2 = ocr_band(pts, -249, -30, 32)
    flag = f"{line1}_{line2}"
    print(f"\n[*] 自動點陣字元辨識：Row1={line1!r}, Row2={line2!r}")
    print(f"[+] Flag：{flag}")
    assert flag == "DUCTF{THE_BOY_WILL_NEVER_REMEMBER}", f"旗標不符預期: {flag}"
    print("[+] 全部驗證通過！")


if __name__ == "__main__":
    main()
