"""SM3 标准参数（GM/T 0004-2012 / GB/T 32905）。

压缩函数在 32 bit 字上运算，分组 512 bit，摘要 256 bit，共 64 轮。
消息填充：先补 1 bit，再补 0 至长度 ≡ 448 (mod 512)，最后附加 64 bit 消息比特长度。
"""

from cryptokit._shift import rotl32, UINT32_MAX

""" 字长 / 分组 / 摘要 / 轮数
WORD_BITS = 32
BLOCK_BITS = 512
DIGEST_BITS = 256
ROUNDS = 64

消息扩展：16 个字 W[0..15] -> 68 个字 W[0..67]，再生成 64 个字 W'[0..63]
W_LEN = 68
WP_LEN = 64
"""

# ---------------------------------------------------------------------------
# 初始值 IV：8 个 32 bit 字
# ---------------------------------------------------------------------------
H = (
    0x7380166F,
    0x4914B2B9,
    0x172442D7,
    0xDA8A0600,
    0xA96F30BC,
    0x163138AA,
    0xE38DEE4D,
    0xB0FB0E4E,
)

# ---------------------------------------------------------------------------
# 常量 T_j：前 16 轮与后 48 轮各用一个值
# T_j = 0x79CC4519  (0 <= j <= 15)
# T_j = 0x7A879D8A  (16 <= j <= 63)
# ---------------------------------------------------------------------------
T_0_15 = 0x79CC4519
T_16_63 = 0x7A879D8A


# ---------------------------------------------------------------------------
# 布尔函数 FF_j / GG_j
# FF_j(X,Y,Z) = X ⊕ Y ⊕ Z                      (0 <= j <= 15)
# FF_j(X,Y,Z) = (X ∧ Y) ∨ (X ∧ Z) ∨ (Y ∧ Z)    (16 <= j <= 63)
# GG_j(X,Y,Z) = X ⊕ Y ⊕ Z                      (0 <= j <= 15)
# GG_j(X,Y,Z) = (X ∧ Y) ∨ (¬X ∧ Z)             (16 <= j <= 63)
# ---------------------------------------------------------------------------
def _ff(j: int, x: int, y: int, z: int) -> int:
    """ FF_j(X,Y,Z) """
    if 0 <= j <= 15:
        return (x ^ y ^ z) & UINT32_MAX
    if 16 <= j <= 63:
        return ((x & y) | (x & z) | (y & z)) & UINT32_MAX
    raise ValueError("The sm3 FF j must in [0,63]")


def _gg(j: int, x: int, y: int, z: int) -> int:
    """ GG_j(X,Y,Z) """
    if 0 <= j <= 15:
        return (x ^ y ^ z) & UINT32_MAX
    if 16 <= j <= 63:
        return ((x & y) | (~x & z)) & UINT32_MAX
    raise ValueError("The sm3 GG j must in [0,63]")


# ---------------------------------------------------------------------------
# 置换函数
# P0(X) = X ⊕ (X <<< 9) ⊕ (X <<< 17)   压缩函数用
# P1(X) = X ⊕ (X <<< 15) ⊕ (X <<< 23)  消息扩展用
# ---------------------------------------------------------------------------


def _p0(x: int) -> int:
    """ P0(X)"""
    x &= UINT32_MAX
    return x ^ rotl32(x, 9) ^ rotl32(x, 17)


def _p1(x: int) -> int:
    """ P1(X)"""
    x &= UINT32_MAX
    return x ^ rotl32(x, 15) ^ rotl32(x, 23)


# 填充
def _padding(data: bytes) -> bytes:
    """ 1 0 len_bit_bytes填充

    先补 0x80，再补 0x00，使长度 ≡ 56 (mod 64)，最后附加 8 字节大端比特长度。
    0x80 占 1 字节，零字节数必须把这一字节算进去；len % 64 >= 56 时还要多填一整块。
    """
    # (n + 1 + k) ≡ 56 (mod 64)  =>  k = (56 - (n + 1) % 64) % 64
    zero_len = (56 - (len(data) + 1) % 64) % 64
    len_bit_bytes = (len(data) * 8).to_bytes(8, "big")

    # data + 0x80 + 若干个0x00 + 8B的len_bytes
    return data + b'\x80' + b'\x00' * zero_len + len_bit_bytes


# 消息处理
def _message_schedule(block: bytes) -> tuple[list[int], list[int]]:
    # 输入必须64字节
    if len(block) != 64:
        raise ValueError("The sm3 _message_expansion data must 512bit")

    # 拆分成32bit的字 W0 ~ W15
    W = [
        int.from_bytes(block[i:i + 4], "big")
        for i in range(0, 64, 4)
    ]
    # 扩展W16~W67
    # W_j = P1(W_{j-16} ⊕ W_{j-9} ⊕ (W_{j-3} <<< 15)) ⊕ (W_{j-13} <<< 7) ⊕ W_{j-6}
    for j in range(16, 68, 1):
        x = W[j - 16] ^ W[j - 9] ^ rotl32(W[j - 3], 15)
        wj = _p1(x) ^ rotl32(W[j - 13], 7) ^ W[j - 6]

        # 追加字
        W.append(wj)

    # 生成w_prime 64个字
    w_prime = [W[j] ^ W[j + 4] for j in range(64)]

    # 返回W和w_prime
    return W, w_prime


# 压缩
def _compress(blocks: bytes, Hi: list[int]):
    # 初始化a,b,c,d,e,f,g,h = H0,H1,H2......H7
    a, b, c, d, e, f, g, h = Hi
    # 消息扩展 获取 W 和 w_prime
    W, w_prime = _message_schedule(blocks)

    # 64轮次迭代
    for j in range(64):
        tj = T_0_15 if j <= 15 else T_16_63
        # SS1=ROTL((ROTL(A,12)+E+ROTL(T_j,j)) mod 2^32,7)
        ss1 = rotl32(
            (rotl32(a, 12) + e + rotl32(tj, j)) & UINT32_MAX, 7
        )
        # SS2 = SS1 ^ ROTL(A,12)
        ss2 = ss1 ^ rotl32(a, 12)

        # tt1
        tt1 = (_ff(j, a, b, c) + d + ss2 + w_prime[j]) & UINT32_MAX
        # tt2
        tt2 = (_gg(j, e, f, g) + h + ss1 + W[j]) & UINT32_MAX

        # a, b, c, d, e, f, g, h = tt1, a, rotl32(b, 9), c, _p0(tt2), e, rotl32(f, 19), g
        h = g
        g = rotl32(f, 19)
        f = e
        e = _p0(tt2)
        d = c
        c = rotl32(b, 9)
        b = a
        a = tt1

    # 原地跟新Hi sha算法中是 Hi[i] = (Hi[i] + a)
    Hi[0] ^= a
    Hi[1] ^= b
    Hi[2] ^= c
    Hi[3] ^= d
    Hi[4] ^= e
    Hi[5] ^= f
    Hi[6] ^= g
    Hi[7] ^= h


def sm3(data: bytes) -> bytes:
    # 填充
    padded_data = _padding(data)

    Hi = list(H)

    # 每512bit即64B做一次处理
    for i in range(0, len(padded_data), 64):
        # 截取512bit
        blocks = padded_data[i:i + 64]

        # 原地压缩
        _compress(blocks, Hi)

    # 拼接返回结果 int 转 4B
    return b"".join(
        h.to_bytes(4, "big") for h in Hi
    )


if __name__ == '__main__':
    data = ("123" * 1000).encode()
    print(sm3(data).hex().upper())
