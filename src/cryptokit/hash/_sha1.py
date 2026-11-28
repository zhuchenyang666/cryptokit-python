"""SHA-1 标准常量表（FIPS 180-4 / NIST）。

字长 32 bit；消息按 512 bit 分组；80 轮压缩；摘要 160 bit。
"""

from cryptokit._shift import UINT32_MAX, rotl32

"""
# 字长（bit），SHA-1 固定为 32
WORD_BITS = 32

# 分组长度（bit / 字节），SHA-1 固定为 512 bit = 64 B（与 SHA-256 相同）
BLOCK_BITS = 512
BLOCK_SIZE = 64

# 摘要长度（bit / 字节）
DIGEST_BITS = 160
DIGEST_SIZE = 20

# 压缩函数轮数；消息扩展后共 80 个 32 bit 字
ROUNDS = 80

# 初始哈希字数（H0..H4）
NH = 5
"""

# ---------------------------------------------------------------------------
# 初始哈希值 IV：与 MD4 相同的 “无隐藏” 十六进制序列（非素数小数）
# 字节序：01 23 45 67 | 89 AB CD EF | FE DC BA 98 | 76 54 32 10 | F0 E1 D2 C3
# 按大端 32 bit 字读出即为下列五个常量。
# ---------------------------------------------------------------------------
H = (
    0x67452301,  # H0
    0xEFCDAB89,  # H1
    0x98BADCFE,  # H2
    0x10325476,  # H3
    0xC3D2E1F0,  # H4
)

# ---------------------------------------------------------------------------
# 轮常量 K[0..79]：每 20 轮共用一个，K = floor(2^30 * sqrt(n))
#   t =  0..19  sqrt(2)
#   t = 20..39  sqrt(3)
#   t = 40..59  sqrt(5)
#   t = 60..79  sqrt(10)
# 第 t 轮：T += K[t]
# ---------------------------------------------------------------------------
K = (
    # t = 0..19   floor(2^30 * sqrt(2))
    0x5A827999, 0x5A827999, 0x5A827999, 0x5A827999,
    0x5A827999, 0x5A827999, 0x5A827999, 0x5A827999,
    0x5A827999, 0x5A827999, 0x5A827999, 0x5A827999,
    0x5A827999, 0x5A827999, 0x5A827999, 0x5A827999,
    0x5A827999, 0x5A827999, 0x5A827999, 0x5A827999,
    # t = 20..39  floor(2^30 * sqrt(3))
    0x6ED9EBA1, 0x6ED9EBA1, 0x6ED9EBA1, 0x6ED9EBA1,
    0x6ED9EBA1, 0x6ED9EBA1, 0x6ED9EBA1, 0x6ED9EBA1,
    0x6ED9EBA1, 0x6ED9EBA1, 0x6ED9EBA1, 0x6ED9EBA1,
    0x6ED9EBA1, 0x6ED9EBA1, 0x6ED9EBA1, 0x6ED9EBA1,
    0x6ED9EBA1, 0x6ED9EBA1, 0x6ED9EBA1, 0x6ED9EBA1,
    # t = 40..59  floor(2^30 * sqrt(5))
    0x8F1BBCDC, 0x8F1BBCDC, 0x8F1BBCDC, 0x8F1BBCDC,
    0x8F1BBCDC, 0x8F1BBCDC, 0x8F1BBCDC, 0x8F1BBCDC,
    0x8F1BBCDC, 0x8F1BBCDC, 0x8F1BBCDC, 0x8F1BBCDC,
    0x8F1BBCDC, 0x8F1BBCDC, 0x8F1BBCDC, 0x8F1BBCDC,
    0x8F1BBCDC, 0x8F1BBCDC, 0x8F1BBCDC, 0x8F1BBCDC,
    # t = 60..79  floor(2^30 * sqrt(10))
    0xCA62C1D6, 0xCA62C1D6, 0xCA62C1D6, 0xCA62C1D6,
    0xCA62C1D6, 0xCA62C1D6, 0xCA62C1D6, 0xCA62C1D6,
    0xCA62C1D6, 0xCA62C1D6, 0xCA62C1D6, 0xCA62C1D6,
    0xCA62C1D6, 0xCA62C1D6, 0xCA62C1D6, 0xCA62C1D6,
    0xCA62C1D6, 0xCA62C1D6, 0xCA62C1D6, 0xCA62C1D6,
)

# 四个阶段各 20 轮使用的 f 函数名（便于对照 FIPS）
#   0..19  Ch      (x & y) ^ (~x & z)
#  20..39  Parity  x ^ y ^ z
#  40..59  Maj     (x & y) ^ (x & z) ^ (y & z)
#  60..79  Parity  x ^ y ^ z

"""
生成SHA1相关参数
"""


def _k32(x: float) -> int:
    """取 floor(x * 2^30) 的低 32 bit（FIPS 180-4 定义 SHA-1 轮常量的方式）。

    注意：SHA-256 的 IV/K 用的是「小数部分 × 2^32」；
    SHA-1 的 K 用的是「整个实数 × 2^30 再取整」。
    """
    return int(x * (1 << 30)) & 0xFFFFFFFF


def _gen_k() -> tuple[int, ...]:
    """由 sqrt(2), sqrt(3), sqrt(5), sqrt(10) 生成 80 个轮常量（每阶段 20 个相同值）。"""
    bases = (2 ** 0.5, 3 ** 0.5, 5 ** 0.5, 10 ** 0.5)
    return tuple(_k32(x) for x in bases for _ in range(20))


"""
SHA1算法核心实现
"""


def _ch(x: int, y: int, z: int) -> int:
    """x的某一位是1 → 选择y x的某一位是0 → 选择z（t = 0..19）

    :param x:
    :param y:
    :param z:
    :return:
    """
    return (x & y) ^ ((~x & UINT32_MAX) & z)


def _parity(x: int, y: int, z: int) -> int:
    """三位异或（t = 20..39 与 t = 60..79）

    :param x:
    :param y:
    :param z:
    :return:
    """
    return x ^ y ^ z


def _maj(x: int, y: int, z: int) -> int:
    """三个位中，哪个值占多数，就输出哪个值。（t = 40..59）

    :param x:
    :param y:
    :param z:
    :return:
    """
    return (x & y) ^ (x & z) ^ (y & z)


def _f(t: int, x: int, y: int, z: int) -> int:
    """按轮次选择非线性函数 f_t。"""
    if 0 <= t < 20:
        return _ch(x, y, z)
    if 20 <= t < 40:
        return _parity(x, y, z)
    if 40 <= t < 60:
        return _maj(x, y, z)
    if 60 <= t < 80:
        return _parity(x, y, z)
    raise ValueError("The sha1 _f t must between 0~79")


def _padding(data: bytes) -> bytes:
    """ 512块填充（规则与 SHA-256 相同）

    :param data:
    :return:
    """
    # 原始数据长度bit
    ell = 8 * len(data)
    # k = (448 - (ell + 1)) % 512 补充的bit数量
    zero_bytes = b"\x00" * ((56 - (len(data) + 1)) % 64)
    # 原始数据 +1bit的1 + 填充若干bit0 + 原始数据长度
    return data + b"\x80" + zero_bytes + ell.to_bytes(8, "big")


def _message_schedule(data: bytes) -> list[int]:
    """ 按512bit分块 将16个32bit的字 扩展 成 80个32bit的字

    :param data:
    :return:
    """
    if len(data) != 64:
        raise ValueError("The sha1 padding data must be 512bit")

    W = []
    # 前16个字
    for t in range(0, len(data), 4):
        W.append(int.from_bytes(data[t:t + 4], "big"))

    # 后64个字：t = 16..79
    # W[t] = ROTL1(W[t-3] ^ W[t-8] ^ W[t-14] ^ W[t-16])
    for t in range(16, 80, 1):
        W.append(
            rotl32(W[t - 3] ^ W[t - 8] ^ W[t - 14] ^ W[t - 16], 1)
        )

    # 返回
    return W


def _compress(W: list[int], Hi: list[int]):
    """ 单块 80 轮次压缩

    :param W:
    :return:H:
    """
    if len(W) != 80:
        raise ValueError("The sha1 _compress W length must be 80")
    if len(Hi) != 5:
        raise ValueError("The sha1 _compress H length must be 5")
    # 初始化 a,b,c,d,e 为 H0..H4
    a, b, c, d, e = Hi
    # 80次轮次
    for t in range(80):
        # T = ROTL5(a) + f_t(b,c,d) + e + K[t] + W[t]  （加法均 mod 2^32）
        T = (rotl32(a, 5) + _f(t, b, c, d) + e + K[t] + W[t]) & UINT32_MAX
        e = d
        d = c
        c = rotl32(b, 30)
        b = a
        a = T

    # 更新 H0..H4：各加上对应的工作变量
    Hi[0] = (Hi[0] + a) & UINT32_MAX
    Hi[1] = (Hi[1] + b) & UINT32_MAX
    Hi[2] = (Hi[2] + c) & UINT32_MAX
    Hi[3] = (Hi[3] + d) & UINT32_MAX
    Hi[4] = (Hi[4] + e) & UINT32_MAX


def sha1(data: bytes) -> bytes:
    # 比特填充
    padded_data = _padding(data)
    # 初始化H , H(i+1) = Compress(H(i), M(i))
    Hi = list(H)

    # 每512bit 作1次处理
    for i in range(0, len(padded_data), 64):
        # 得到80个32bit的字
        W = _message_schedule(padded_data[i:i + 64])
        # 压缩 中间会自动更新H值
        _compress(W, Hi)

    # 将最终的结果拼接返回
    return b''.join(
        h.to_bytes(4, "big") for h in Hi
    )


if __name__ == '__main__':
    # print(_generate_k()[:4], _generate_k()[20], _generate_k()[40], _generate_k()[60])
    d = "1234"
    print(sha1(d.encode()).hex().upper())
