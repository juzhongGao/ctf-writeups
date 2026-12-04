#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Decoder, Brainfuck VM & LIEF Verifier for: [DownUnderCTF 2024] ternary-brained
Target Binary SHA-256 : b30e9d1e2463557a9b1640a76b8a3ea5733a486604bc28a8fe42a18d2e683f1f
Target Message SHA-256: 36c5ef9d9179c550e83c6f2f69ff346b9f13cdfd8f97119b72df44dbdaf84450

演算法鏈（逆向自 Go 二進位檔 main.init.0 @ 0x493de0 / main.generate @ 0x494520 / main.main @ 0x494960）：
1. 程式預先以 Floyd-Warshall 全點對最短路徑計算 256×256 Brainfuck 最短轉換表 main.G。
2. 讀入明文後，依 main.generate 產生可印出該明文的 Brainfuck 程式，並將 7 個指令以 2-trit
   三進位碼編碼（取自 .data Go string header 0x5516c0..0x55172f）：
     00 -> '>'   01 -> '<'   02 -> '+'   10 -> '-'
     11 -> '.'   20 -> '['   21 -> ']'
3. 以 math/big.Int.SetString(ternary_str, 3) 轉為大整數，輸出大端序位元組流即 message.bin。
   注意：開頭若為 '0'（如第一個指令為 '+'="02"），SetString 會吃掉前導 0，還原時須補齊偶數長度。
"""

import base64
import os
import re
import struct

# ── 1. 提取自 encoder (.data @ 0x5516c0..0x55172f) 的 2-trit 指令表 ──
TRIT_TO_BF = {
    "00": ">",  # main.opMoveRight @ 0x5516c0 -> 0x4b348b
    "01": "<",  # main.opMoveLeft  @ 0x5516d0 -> 0x4b348d
    "02": "+",  # main.opIncrement @ 0x5516e0 -> 0x4b348f
    "10": "-",  # main.opDecrement @ 0x5516f0 -> 0x4b3491
    "11": ".",  # main.opWrite     @ 0x551700 -> 0x4b3493
    "20": "[",  # main.opLoopStart @ 0x551710 -> 0x4b3495
    "21": "]",  # main.opLoopEnd   @ 0x551720 -> 0x4b3497
}
BF_TO_TRIT = {v: k for k, v in TRIT_TO_BF.items()}

# 內嵌題目附檔 message.bin (3,362 bytes)，確保無外部檔案時亦可 100% 獨立執行
MESSAGE_BIN_B85 = (
    'aD?sV_?TS(CY4>$Ni8Rj!YeJw-'
    '2Cd09MhP{){zm>7Z|=WpUEKyy~LQ*$JU*LFEv24pxt5~#6bgwfJz6aKrCKZ2TOm!LoQF$L3Xlq2~V@o&=qo9c)yf'
    'Red>HUK>bt<jpk@28-HauudnuwvDnAYU(aqN%m@t8Es63~xAhbnQqP(@eC!VjhK%^Xf*bWWfN5)-'
    'UEm}+&^i!BC`_5XUYbGAd%LxcO4=fi1o4h@cZcJOHQE#CMv=&ynmyc!tiQOsk&H*BIkKUqb+q1kAyrq4NwFe9WzR'
    '5_C6>RGwz%bhSw@PsL=x-'
    'LN;kEO^wR&U*q;L>>+Pi&qo^4{AkeFv1;k~A@hTc+;zWFPdVjb*mHr0(L(9&dG&y0nFk;E2oM<7EUuF5E4WCBTnp'
    '++H%?+7`wDeLYIj<;?R>;kHqNwU|myglUwHZZ;ai@<4!Tzyl(tIQxf`+x897Ife){|4bE=dMj7)gULHL?d%Bh=68'
    '9Ckgr>Le9@ff&KhV8*JNMczp50Kqcag&}ivR#lC3+d3u)-a@|JpnY;1pHV`<c{a>)w$B&GKD=f>{<JwWO2-'
    '@M*Zpb`;EZ3LV@%UJt%x;ePKvRFd_b+KmZQBTIzH_1F8$Pv?+ha1VX{}Kb!&5QQD#9%&aT*}quYaG(U;xkeF2iM&'
    'Y7Ck+OQiMG$WG)3i<Qe4lQY?ZP}lQg`8;vj!1OtLZ0@cG7YI0FZmLWU@F<+e}pRXl%48P=gZGx`(Zg<w-'
    'A96_2=u2{+z*V8>+pMZII8ONnTbRL1sz_88CJdlUUuN1iJwmKsC@7U`A7Fy0vnmCjyPtkza!qNwG7C^3qsL4#*rn'
    'lyyk9qEP2gdW^ftdus$=R*B^~Hq#k?QV^_Nlfi-Cc0DJe<Z(e}U?Gdo(f=pAtBb;xy4%%g{R_W+Ls2R_QG1>QN{}'
    'm2_8ySla~}5&+Fv3cN?d(GAV7wW5R0KiLiTR1?N-rU-PY|_*auGe78g(*4|f%R{JNxcf@Tr;ARZp4neB12H#?kss'
    '9v~0MZPQ#!dL6|Ae?uj2MK?a+ZK~U<mi*z8w75D`jaaGKgZ>(^wm003umoCOpmLC_E!M#7hE!80WONN_BU#eqP5u'
    'tp+c)-'
    'ZYD`+PFld*4X_okn@h~sk*V^QRdM}Kj1y|6RMa9K#t&1o1?SjY9pTO&+I971sY(=XR+F_0cf*qMCdB2oYdV}nrF}'
    'ABw<a5<iD=ye@Oe@59Ui6L5vhuysBc@`VB#xX+vZVmg+F{)F-'
    'drjlFqb$|7k%oduGWOMnavNn<GLTLY#O`^w7kPfjqIWJ)7jfM*#7<P_aO&8a$EXLM%qV4s80G!P^=gCg3tzVb3DM'
    'vUOwf<Gd$hU;Q=n50P}^3QOJ5dpB|gBMy3lGBPZ&&y$KOg%SQa0=0<~se!q@dCy+Vo;TmwcO96?_B#__=yHWe9uM'
    'zpO0~?netnAhc~v#Fj#1h@R1DC}wY``rL9BsqGZM5RgQO(+0IHo~>aw;?WhK7jD*3Q!6TCvU@dl5k|IG~9xM1a@e'
    'sBdKB3m~e%PtpkuTsaJyof?e2067yLJ*Z@lWg&V$+8HJ2#-'
    'vhA$krqU5G~dWFsG_`??)@w(t;1U0(N@V_6cRuECTB$CCH*y^x*)yPiZ(8a~I0u6U!tP+xk$4O8cmOR<8vQwV3+^'
    'm8rCAZRbuL}Zy!Tb1S2^M^9P1wXK;82EYKvJ8O~Rc2H|_}^^j|4m48Ea%uh@_D8{o&Y=$SPm)-'
    'q^Ov*erzJ3J);3KpzYzyjer&<gSwuNZ+?5&H2w1}06L*O8G4>E=2|<}JwMN?C-'
    'kKn>Hw}N55NKc*P^^Pmx^<*`}^aovq%<*Lja{7TocCO<@>RY2Us>?soX5aHQs17h&_A_W)k#POUK-'
    '&(>#y^h0W!0ADoY3Utj;zY6pxjn$-Oky8wt0x1t;*^(4V!j(Lt@7(3i@vm*80h-'
    'wCV?IJ9QT$`3y^;q*{!b#q;Ic#lnyi<w3Z|_a?h_m?;r_em?^MVoS!QLU-Sw0NKRnl%;I7vmM`2N;&lOo0_j0paD'
    '$HsLRCVNPbt+j~T1THFfVmMUFP|%c6^DO2LP|%k6s4oqM!7U(tDu43|0R1q87ZGunuzX~(z$@;>$76eKy8kNAT?u'
    '8PH*edV(_5qvO}&q`%@pLLnrQ2myH2L!6C;fHLQO-LVN;Qf)(xk9y#7N9YG1$MF0o%@Z7@j?P+@Mun|^6@yRyl&a'
    'VPfb(D_R@sJ+L1!xt1H`GZo;zWFD(UY%8Ov(>nl7Rmq%Cd5ARkwBNeU`SI#@I{>PUyK*$^5obybx}jdp0(IuD3Il'
    'k$WeDndZt~6T=!`Ox!>!Ukff5~sYy}OO;|&y@_2{0v&pS%Hv|HCyNx#Z%6-7Ne@6($$Z-'
    ';IQI{NsADzOjTy;R75{@W4C6;1Y!45q%?VcZ#ljB<b=nBky_j)6KXaCmrDnmBaYBJ9oRRe<&%Huchfj*@=U^}}Wn'
    'DjKVyqL-nrXFmfLE4m8xu2q46K*{C3&LLu_(rp%(>3F-7Z94!a%d`f0+c1)h9Mq*N2e(L?-'
    ';Q@cy=FyD|$`zo=D0c##VGBuSp+=iG5fwXbEVXRG#LuP0xL-C>mvXh?L)mY*Eru9C2h_<4*c3Nvkmsf+L9yr!yd-'
    '<1v;fQNJF=Fs!Xy+8>kEQMqrbUMNfy1M6KhA~oCVaO5zg0@u^<5vE_uuIC0Hl{(|{aQc_dopc;;K-'
    'XSP_bK4Gx{df7N7o~;{#-v=wZCvhS0`o~o3>&EXbk-1yMdeT;l0^HKEDPbt8$d){66CiXO>)-'
    'J~bU8#7YfnAbbd$0oVRsn9ti&J3p>@nqrGp&|5*Y--CwL<KtvH1GpJFI+WSuVI_Z`2Mhc*p@9uJOgMwms`#WRgFu'
    '1x1<`_sgl1yVUnrPQ7r$XDAZyZDK*6N-B9z#tT)SnhYcEk70*~hLYts1f#3sU_2c_-'
    '(xs0g{?O4AF%2wQTsKuiF@@zamjuCQ167H-'
    '@rWI9BBU$fx86UHum2}qoC~{D_%baelqyAeEeqsPD90#~FKq@JOXgD~4BMmtm^qeo6?)ATFO}wUEhO+q6CTADom5'
    'tPRaYF0*aU(fmpFk87-'
    'xJ9uDA&L2jQ$jz9FpGrYz2jtor{xhKQi9zePUrVvQY%Lbjj3)(al^~R6rv=6qHQRj*NRBtnX_2z)AD!|8!HI-'
    '2M&Zs>M315(2rYMZhF$QKgg4xKu7Xl$0`og(&2Zb-iavz`{ov%Y`;TM5i9WYZexRwm)R-'
    'p4MO$r)~ep83~GOCVwKWBxYTl9}o>n?{|3fR}!0a)0)V$Y-'
    'X&@!bl9;j@1|1`#ntDDH6*LM;xML<5`Ul8hyK8kAWY7?FjXI9dftfZX^xp-'
    'c=;L{(m^Ce`><UrX5Ftx3;_TSjqf6lto>GnOykIELV+qM+QnAU4GKqw$iEfddR(255uAzzxs-'
    'a8lZM)C`RAeV~MCeg(Ng{m^DF=W-mczeM(KtUCdZ7um*tZEvk|mS6%-'
    '(cJvoBo}lD9Dwuf$4wVWhsVY?6wuyV<bqQu&m&bwO_s@R>n7rg+sV0LnT8XKgVgc|CpJrWx!8n^;=eBfZ8t+G*-'
    'qR(3akRCzhdJ&&KZu{AYGlKgy_nIioWkwO#GHPSX95lcct?BS2iqF?1Pqk<5sqqQW3+8!az?Y)m1TDpR+rPw$ZXK'
    '1blJ?dn4M;dnvmoHWXqt$B|v_VclPpxsuL73cjdte6$p*ccIBF%)WM2Yd{$c5XhH6@o3y<dDQ*C%FDFuEbk!!c<M'
    'SK(z%R>p<^cxk+Q(&lbjpMjBW^8<XM{Er4A{>04e&3GbRZcVlnYa$s^Ut10X)FW3UFDJzMKq*Un5ySIN@(Ug&j*9'
    'W%CFnh9bG)(SCEfO@zIE-+3Q^``1PcJh=x2_a(0dN}wIK2G-'
    'ZBoUpTgrSeSyvx$)mIIfP8%gpr>S*i!4+j8k(55Jv3FGc6!?|wU#bz&9JhJFyG93Z*VvYOd#68aKFYfz<U>6_?fB'
    'B*kXEE5~zZO3Ix_PEz93I?t~Tp9J)ox!DXUZvDE^%APcytB%!lw`<rbpVlLhdw<-'
    'jq0cyn3P!yDu!2;6~G6P&RJNBL1N`t|5CY0%Tgcs#6GA>sWY~osJV?GIV(o9f0uVl2>9=jQ0R2ku2=7zT@~Y^E<J'
    'ma!3thTu0ZGmv5^AVE<^x`sp5R=?q#BN|3|<d5*PMw0B0Vu&S(2)M%CV!z8%sM1lV>^{kH=X*)2QaII4nhvzS2ik'
    '#LlDOuM?#d~ynXr%8dw%n^t?9v?F-h4gu}aqo&eWg@N9Zqd{uJPhh)YL2Ek4{t8}kSfnfHqUYzg3b'
)
MESSAGE_BIN = base64.b85decode(MESSAGE_BIN_B85)


def bytes_to_bf(data: bytes) -> str:
    """將大端序整數位元組轉回 Base-3 字串，補回遭 SetString 截斷的前導 '0'，轉譯為 Brainfuck。"""
    n = int.from_bytes(data, "big")
    trits = []
    while n:
        n, r = divmod(n, 3)
        trits.append(str(r))
    ternary = "".join(reversed(trits))
    if len(ternary) % 2 == 1:
        ternary = "0" + ternary

    ops = []
    for i in range(0, len(ternary), 2):
        pair = ternary[i : i + 2]
        if pair not in TRIT_TO_BF:
            raise ValueError(f"Unknown 2-trit opcode {pair!r} at offset {i}")
        ops.append(TRIT_TO_BF[pair])
    return "".join(ops)


def bf_to_bytes(bf_code: str) -> bytes:
    """正向重現 main.main 的 Base-3 big.Int.Bytes() 序列化流程，供等價自檢使用。"""
    ternary = "".join(BF_TO_TRIT[ch] for ch in bf_code)
    val = 0
    for i in range(0, len(ternary), 32):
        chunk = ternary[i : i + 32]
        val = val * (3 ** len(chunk)) + int(chunk, 3)
    return val.to_bytes((val.bit_length() + 7) // 8, "big")


def run_brainfuck(code: str, tape_size: int = 30000) -> bytes:
    """執行標準 8-bit 迴繞單元（wrapping uint8）Brainfuck 虛擬機。"""
    stack = []
    jump: dict[int, int] = {}
    for i, ch in enumerate(code):
        if ch == "[":
            stack.append(i)
        elif ch == "]":
            start = stack.pop()
            jump[start] = i
            jump[i] = start
    assert not stack, "Unmatched Brainfuck brackets"

    tape = bytearray(tape_size)
    ptr = 0
    ip = 0
    out = bytearray()
    n = len(code)
    while ip < n:
        ch = code[ip]
        if ch == ">":
            ptr += 1
        elif ch == "<":
            ptr -= 1
        elif ch == "+":
            tape[ptr] = (tape[ptr] + 1) & 0xFF
        elif ch == "-":
            tape[ptr] = (tape[ptr] - 1) & 0xFF
        elif ch == ".":
            out.append(tape[ptr])
        elif ch == "[" and tape[ptr] == 0:
            ip = jump[ip]
        elif ch == "]" and tape[ptr] != 0:
            ip = jump[ip]
        ip += 1
    return bytes(out)


def verify_against_elf(elf_path: str, msg_path: str) -> bool:
    """
    可選交叉驗證：若本機存在原始 Go ELF 與 message.bin，利用 LIEF 直接解析
    .data @ 0x5516c0..0x55172f 的 7 個 Go string header (ptr, len) 並核對映射表與密文。
    """
    import lief

    elf = lief.parse(elf_path)
    expected_ops = [">", "<", "+", "-", ".", "[", "]"]
    extracted: dict[str, str] = {}
    for idx, bf_op in enumerate(expected_ops):
        hdr = bytes(elf.get_content_from_virtual_address(0x5516C0 + idx * 16, 16))
        str_ptr, str_len = struct.unpack("<QQ", hdr)
        trit_str = bytes(elf.get_content_from_virtual_address(str_ptr, str_len)).decode("ascii")
        extracted[trit_str] = bf_op

    with open(msg_path, "rb") as fp:
        disk_msg = fp.read()
    return extracted == TRIT_TO_BF and disk_msg == MESSAGE_BIN


if __name__ == "__main__":
    bf_program = bytes_to_bf(MESSAGE_BIN)
    assert bf_to_bytes(bf_program) == MESSAGE_BIN, "Round-trip Base-3 encoding mismatch!"

    decoded_text = run_brainfuck(bf_program).decode("utf-8")
    match = re.search(r"DUCTF\{[^}]+\}", decoded_text)
    assert match is not None, "Flag not found in Brainfuck output!"

    print(f"[+] Encoded Size : {len(MESSAGE_BIN)} bytes -> {len(bf_program)} Brainfuck ops")
    print(f"[+] BF Head      : {bf_program[:64]}...")
    print(f"[+] Output Bytes : {len(decoded_text.encode('utf-8'))} bytes (UTF-8)")
    print(f"[+] Flag         : {match.group(0)}")
    print("[+] Base-3 round-trip serialization self-check passed!")

    base_dir = os.path.join(
        os.path.dirname(__file__), "..", "..", "binaries", "04_ductf24_ternary_brained"
    )
    elf_file = os.path.join(base_dir, "encoder")
    msg_file = os.path.join(base_dir, "message.bin")
    if os.path.exists(elf_file) and os.path.exists(msg_file):
        assert verify_against_elf(elf_file, msg_file)
        print("[+] LIEF Go string-header opcode table & message.bin verification passed!")
