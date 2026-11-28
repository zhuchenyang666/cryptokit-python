"""SHA-256 标准常量表（FIPS 180-4 / NIST）。

字长 32 bit；消息按 512 bit 分组；64 轮压缩；摘要 256 bit。
"""
from cryptokit._shift import UINT32_MAX, rotr32, sr32

"""
# 字长（bit），SHA-256 固定为 32
WORD_BITS = 32

# 分组长度（bit / 字节），SHA-256 固定为 512 bit = 64 B
BLOCK_BITS = 512
BLOCK_SIZE = 64

# 摘要长度（bit / 字节）
DIGEST_BITS = 256
DIGEST_SIZE = 32

# 压缩函数轮数；消息扩展后共 64 个 32 bit 字
ROUNDS = 64

# 初始哈希字数（H0..H7）
NH = 8
"""

# ---------------------------------------------------------------------------
# 初始哈希值 IV：前 8 个素数平方根小数部分的前 32 bit
# H0 = floor((sqrt(2)  - 1) * 2^32) ...
# ---------------------------------------------------------------------------
H = (
    0x6A09E667,  # H0  sqrt(2)
    0xBB67AE85,  # H1  sqrt(3)
    0x3C6EF372,  # H2  sqrt(5)
    0xA54FF53A,  # H3  sqrt(7)
    0x510E527F,  # H4  sqrt(11)
    0x9B05688C,  # H5  sqrt(13)
    0x1F83D9AB,  # H6  sqrt(17)
    0x5BE0CD19,  # H7  sqrt(19)
)

# ---------------------------------------------------------------------------
# 轮常量 K[0..63]：前 64 个素数立方根小数部分的前 32 bit
# 第 t 轮：T1 += K[t]
# ---------------------------------------------------------------------------
K = (
    0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5,
    0x3956C25B, 0x59F111F1, 0x923F82A4, 0xAB1C5ED5,
    0xD807AA98, 0x12835B01, 0x243185BE, 0x550C7DC3,
    0x72BE5D74, 0x80DEB1FE, 0x9BDC06A7, 0xC19BF174,
    0xE49B69C1, 0xEFBE4786, 0x0FC19DC6, 0x240CA1CC,
    0x2DE92C6F, 0x4A7484AA, 0x5CB0A9DC, 0x76F988DA,
    0x983E5152, 0xA831C66D, 0xB00327C8, 0xBF597FC7,
    0xC6E00BF3, 0xD5A79147, 0x06CA6351, 0x14292967,
    0x27B70A85, 0x2E1B2138, 0x4D2C6DFC, 0x53380D13,
    0x650A7354, 0x766A0ABB, 0x81C2C92E, 0x92722C85,
    0xA2BFE8A1, 0xA81A664B, 0xC24B8B70, 0xC76C51A3,
    0xD192E819, 0xD6990624, 0xF40E3585, 0x106AA070,
    0x19A4C116, 0x1E376C08, 0x2748774C, 0x34B0BCB5,
    0x391C0CB3, 0x4ED8AA4A, 0x5B9CCA4F, 0x682E6FF3,
    0x748F82EE, 0x78A5636F, 0x84C87814, 0x8CC70208,
    0x90BEFFFA, 0xA4506CEB, 0xBEF9A3F7, 0xC67178F2,
)

"""
生成SHA256相关参数
"""


def _is_prime(n: int) -> bool:
    """判断 n 是否为素数。"""
    if n < 2:
        return False
    if n < 4:
        return True
    if n % 2 == 0 or n % 3 == 0:
        return False
    i = 5
    while i * i <= n:
        if n % i == 0 or n % (i + 2) == 0:
            return False
        i += 6
    return True


def _first_primes(n: int) -> tuple[int, ...]:
    """得到前 n 个素数。"""
    primes = []
    x = 2
    while len(primes) < n:
        if _is_prime(x):
            primes.append(x)
        x += 1
    return tuple(primes)


def _frac32(x: float) -> int:
    """取实数小数部分的前 32 bit（FIPS 180-4 定义 IV / K 的方式）。

    """
    frac = x - int(x)
    return int(frac * (1 << 32)) & UINT32_MAX


def _gen_iv(n: int = 8) -> tuple[int, ...]:
    """由前 n 个素数的平方根小数部分生成初始哈希值。"""
    return tuple(_frac32(p ** 0.5) for p in _first_primes(n))


def _gen_k(n: int = 64) -> tuple[int, ...]:
    """由前 n 个素数的立方根小数部分生成轮常量。"""
    return tuple(_frac32(p ** (1.0 / 3.0)) for p in _first_primes(n))


"""
SHA256算法核心实现
"""


def _ch(x: int, y: int, z: int) -> int:
    """x的某一位是1 → 选择y x的某一位是0 → 选择z

    :param x:
    :param y:
    :param z:
    :return:
    """
    return (x & y) ^ ((~x & UINT32_MAX) & z)


def _maj(x: int, y: int, z: int) -> int:
    """三个位中，哪个值占多数，就输出哪个值。

    :param x:
    :param y:
    :param z:
    :return:
    """
    return (x & y) ^ (x & z) ^ (y & z)


def _sigma0(x: int) -> int:
    """ σ0 = ROTR7  ^ ROTR18 ^ SHR3

    :param x:
    :return:
    """
    return rotr32(x, 7) ^ rotr32(x, 18) ^ sr32(x, 3)


def _sigma1(x: int) -> int:
    """ σ1 = ROTR17 ^ ROTR19 ^ SHR10

    :param x:
    :return:
    """
    return rotr32(x, 17) ^ rotr32(x, 19) ^ sr32(x, 10)


def _big_sigma0(x: int) -> int:
    """ Σ0 = ROTR2 ^ ROTR13 ^ ROTR22

    :param x:
    :return:
    """
    return rotr32(x, 2) ^ rotr32(x, 13) ^ rotr32(x, 22)


def _big_sigma1(x: int) -> int:
    """ Σ1 = ROTR6 ^ ROTR11 ^ ROTR25

    :param x:
    :return:
    """
    return (
            rotr32(x, 6)
            ^ rotr32(x, 11)
            ^ rotr32(x, 25)
    )


def _padding(data: bytes) -> bytes:
    """ 512块填充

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
    """ 按512bit分块 将16个32bit的字 扩展 成 64个32bit的字

    :param data:
    :return:
    """
    if len(data) == 0 or len(data) != 64:
        raise ValueError("The sha256 padding data must be 512bit")

    W = []
    # 前16个字
    for t in range(0, len(data), 4):
        W.append(int.from_bytes(data[t:t + 4], "big"))

    # 后48个字：t = 16..63
    # W[t] = (σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]) mod 2^32
    for t in range(16, 64, 1):
        W.append(
            (_sigma1(W[t - 2]) + W[t - 7] + _sigma0(W[t - 15]) + W[t - 16]) & UINT32_MAX
        )

    # 返回
    return W


def _compress(W: list[int], Hi: list[int]):
    """ 单轮 64轮次压缩

    :param W:
    :return:H:
    """
    if len(W) != 64:
        raise ValueError("The sha256 _compress W length must be 64")
    if len(Hi) != 8:
        raise ValueError("The sha256 _compress H length must be 8")
    # 初始化a,b,c,d,e,f,g,h 为 H0,H1......H7
    a, b, c, d, e, f, g, h = Hi
    # 64次轮次
    for t in range(64):
        # 计算t1,t2（加法均 mod 2^32）
        T1 = (h + _big_sigma1(e) + _ch(e, f, g) + K[t] + W[t]) & UINT32_MAX
        T2 = (_big_sigma0(a) + _maj(a, b, c)) & UINT32_MAX
        # 更新 a,b,c,d,e,f,g,h
        # a, b, c, d, e, f, g, h = h, a, b, c, d, e, f, g
        h = g
        g = f
        f = e
        e = (d + T1) & UINT32_MAX
        d = c
        c = b
        b = a
        a = (T1 + T2) & UINT32_MAX

    # 更新 H0..H7：各加上对应的工作变量
    Hi[0] = (Hi[0] + a) & UINT32_MAX
    Hi[1] = (Hi[1] + b) & UINT32_MAX
    Hi[2] = (Hi[2] + c) & UINT32_MAX
    Hi[3] = (Hi[3] + d) & UINT32_MAX
    Hi[4] = (Hi[4] + e) & UINT32_MAX
    Hi[5] = (Hi[5] + f) & UINT32_MAX
    Hi[6] = (Hi[6] + g) & UINT32_MAX
    Hi[7] = (Hi[7] + h) & UINT32_MAX


def sha256(data: bytes) -> bytes:
    """ sha256摘要计算

    :param data:
    :return:
    """
    # 比特填充
    padded_data = _padding(data)
    # 初始化H , H(i+1) = Compress(H(i), M(i))
    Hi = [h for h in H]
    # 每512bit 作1次处理
    for i in range(0, len(padded_data), 64):
        # 得到64个32bit的字
        W = _message_schedule(padded_data[i:i + 64])
        # 压缩 中间会自动跟新H值
        _compress(W, Hi)

    # 将最终的结果拼接返回
    return b''.join(
        h.to_bytes(4, "big") for h in Hi
    )


if __name__ == '__main__':
    # print(_generate_iv())
    # print(_generate_k())
    d = "1234"
    print(sha256(d.encode()).hex().upper())
