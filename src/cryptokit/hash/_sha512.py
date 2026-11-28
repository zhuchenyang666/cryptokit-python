"""SHA-512 标准常量表（FIPS 180-4 / NIST）。

字长 64 bit；消息按 1024 bit 分组；80 轮压缩；摘要 512 bit。
"""
from cryptokit._shift import rotr64, sr64, UINT64_MAX
from decimal import Decimal, ROUND_FLOOR, getcontext

"""
# 字长（bit），SHA-512 固定为 64
WORD_BITS = 64

# 分组长度（bit / 字节），SHA-512 固定为 1024 bit = 128 B
BLOCK_BITS = 1024
BLOCK_SIZE = 128

# 填充末尾的原始消息长度字段（bit / 字节）；SHA-256 为 64 bit，SHA-512 为 128 bit
LENGTH_BITS = 128
LENGTH_SIZE = 16

# 摘要长度（bit / 字节）
DIGEST_BITS = 512
DIGEST_SIZE = 64

# 压缩函数轮数；消息扩展后共 80 个 64 bit 字
ROUNDS = 80

# 初始哈希字数（H0..H7）
NH = 8
"""

# 消息扩展 / 压缩中的旋转与移位量
# σ0 = ROTR1  ^ ROTR8  ^ SHR7
# σ1 = ROTR19 ^ ROTR61 ^ SHR6
# Σ0 = ROTR28 ^ ROTR34 ^ ROTR39
# Σ1 = ROTR14 ^ ROTR18 ^ ROTR41


# ---------------------------------------------------------------------------
# 初始哈希值 IV：前 8 个素数平方根小数部分的前 64 bit
# H0 = floor((sqrt(2)  - 1) * 2^64) ...
# 高 32 bit 与 SHA-256 的 H 相同。
# ---------------------------------------------------------------------------
H = (
    0x6A09E667F3BCC908,  # H0  sqrt(2)
    0xBB67AE8584CAA73B,  # H1  sqrt(3)
    0x3C6EF372FE94F82B,  # H2  sqrt(5)
    0xA54FF53A5F1D36F1,  # H3  sqrt(7)
    0x510E527FADE682D1,  # H4  sqrt(11)
    0x9B05688C2B3E6C1F,  # H5  sqrt(13)
    0x1F83D9ABFB41BD6B,  # H6  sqrt(17)
    0x5BE0CD19137E2179,  # H7  sqrt(19)
)

# ---------------------------------------------------------------------------
# 轮常量 K[0..79]：前 80 个素数立方根小数部分的前 64 bit
# 第 t 轮：T1 += K[t]
# 前 64 个的高 32 bit 与 SHA-256 的 K 相同。
# ---------------------------------------------------------------------------
K = (
    0x428A2F98D728AE22, 0x7137449123EF65CD, 0xB5C0FBCFEC4D3B2F, 0xE9B5DBA58189DBBC,
    0x3956C25BF348B538, 0x59F111F1B605D019, 0x923F82A4AF194F9B, 0xAB1C5ED5DA6D8118,
    0xD807AA98A3030242, 0x12835B0145706FBE, 0x243185BE4EE4B28C, 0x550C7DC3D5FFB4E2,
    0x72BE5D74F27B896F, 0x80DEB1FE3B1696B1, 0x9BDC06A725C71235, 0xC19BF174CF692694,
    0xE49B69C19EF14AD2, 0xEFBE4786384F25E3, 0x0FC19DC68B8CD5B5, 0x240CA1CC77AC9C65,
    0x2DE92C6F592B0275, 0x4A7484AA6EA6E483, 0x5CB0A9DCBD41FBD4, 0x76F988DA831153B5,
    0x983E5152EE66DFAB, 0xA831C66D2DB43210, 0xB00327C898FB213F, 0xBF597FC7BEEF0EE4,
    0xC6E00BF33DA88FC2, 0xD5A79147930AA725, 0x06CA6351E003826F, 0x142929670A0E6E70,
    0x27B70A8546D22FFC, 0x2E1B21385C26C926, 0x4D2C6DFC5AC42AED, 0x53380D139D95B3DF,
    0x650A73548BAF63DE, 0x766A0ABB3C77B2A8, 0x81C2C92E47EDAEE6, 0x92722C851482353B,
    0xA2BFE8A14CF10364, 0xA81A664BBC423001, 0xC24B8B70D0F89791, 0xC76C51A30654BE30,
    0xD192E819D6EF5218, 0xD69906245565A910, 0xF40E35855771202A, 0x106AA07032BBD1B8,
    0x19A4C116B8D2D0C8, 0x1E376C085141AB53, 0x2748774CDF8EEB99, 0x34B0BCB5E19B48A8,
    0x391C0CB3C5C95A63, 0x4ED8AA4AE3418ACB, 0x5B9CCA4F7763E373, 0x682E6FF3D6B2B8A3,
    0x748F82EE5DEFB2FC, 0x78A5636F43172F60, 0x84C87814A1F0AB72, 0x8CC702081A6439EC,
    0x90BEFFFA23631E28, 0xA4506CEBDE82BDE9, 0xBEF9A3F7B2C67915, 0xC67178F2E372532B,
    0xCA273ECEEA26619C, 0xD186B8C721C0C207, 0xEADA7DD6CDE0EB1E, 0xF57D4F7FEE6ED178,
    0x06F067AA72176FBA, 0x0A637DC5A2C898A6, 0x113F9804BEF90DAE, 0x1B710B35131C471B,
    0x28DB77F523047D84, 0x32CAAB7B40C72493, 0x3C9EBE0A15C9BEBC, 0x431D67C49C100D4C,
    0x4CC5D4BECB3E42B6, 0x597F299CFC657E2A, 0x5FCB6FAB3AD6FAEC, 0x6C44198C4A475817,
)

"""
生成SHA512相关参数
"""

# 64 bit 小数需要高于 float 的精度；float 只够 SHA-256 的 32 bit
getcontext().prec = 100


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


def _frac64(x: Decimal) -> int:
    """取实数小数部分的前 64 bit（FIPS 180-4 定义 SHA-512 IV / K 的方式）。"""
    frac = x - x.to_integral_value(rounding=ROUND_FLOOR)
    return int(frac * Decimal(1 << 64)) & UINT64_MAX


def _gen_iv(n: int = 8) -> tuple[int, ...]:
    """由前 n 个素数的平方根小数部分生成初始哈希值。"""
    return tuple(_frac64(Decimal(p).sqrt()) for p in _first_primes(n))


def _gen_k(n: int = 80) -> tuple[int, ...]:
    """由前 n 个素数的立方根小数部分生成轮常量。"""
    third = Decimal(1) / Decimal(3)
    return tuple(_frac64(Decimal(p) ** third) for p in _first_primes(n))


"""
SHA512算法核心实现
"""


def _ch(x: int, y: int, z: int) -> int:
    """x的某一位是1 → 选择y x的某一位是0 → 选择z

    :param x:
    :param y:
    :param z:
    :return:
    """
    return (x & y) ^ ((~x & UINT64_MAX) & z)


def _maj(x: int, y: int, z: int) -> int:
    """三个位中，哪个值占多数，就输出哪个值。

    :param x:
    :param y:
    :param z:
    :return:
    """
    return (x & y) ^ (x & z) ^ (y & z)


def _sigma0(x: int) -> int:
    """ σ0 = ROTR1  ^ ROTR8  ^ SHR7

    :param x:
    :return:
    """
    return rotr64(x, 1) ^ rotr64(x, 8) ^ sr64(x, 7)


def _sigma1(x: int) -> int:
    """ σ1 = ROTR19 ^ ROTR61 ^ SHR6

    :param x:
    :return:
    """
    return rotr64(x, 19) ^ rotr64(x, 61) ^ sr64(x, 6)


def _big_sigma0(x: int) -> int:
    """ Σ0 = ROTR28 ^ ROTR34 ^ ROTR39

    :param x:
    :return:
    """
    return rotr64(x, 28) ^ rotr64(x, 34) ^ rotr64(x, 39)


def _big_sigma1(x: int) -> int:
    """ Σ1 = ROTR14 ^ ROTR18 ^ ROTR41

    :param x:
    :return:
    """
    return rotr64(x, 14) ^ rotr64(x, 18) ^ rotr64(x, 41)


def _padding(data: bytes) -> bytes:
    """ 1024块填充
    :param data:
    :return:
    """
    # 原始数据长度bit（每字节 8 bit；16 是长度字段的字节数，不是乘数）
    ell = 8 * len(data)
    # k = (896 - (ell + 1)) % 1024 补充的bit数量
    zero_bytes = b"\x00" * ((112 - (len(data) + 1)) % 128)
    # 原始数据 +1bit的1 + 填充若干bit0 + 原始数据长度
    return data + b"\x80" + zero_bytes + ell.to_bytes(16, "big")


def _message_schedule(data: bytes) -> list[int]:
    """ 按1024bit分块 将16个64bit的字 扩展 成 80个64bit的字

    :param data:
    :return:
    """
    if len(data) == 0 or len(data) != 128:
        raise ValueError("The sha512 padding data must be 1024bit")

    W = []
    # 前16个字
    for t in range(0, len(data), 8):
        W.append(int.from_bytes(data[t:t + 8], "big"))

    # 后64个字：t = 16..79
    # W[t] = (σ1(W[t-2]) + W[t-7] + σ0(W[t-15]) + W[t-16]) mod 2^64
    for t in range(16, 80, 1):
        W.append(
            (_sigma1(W[t - 2]) + W[t - 7] + _sigma0(W[t - 15]) + W[t - 16]) & UINT64_MAX
        )

    # 返回
    return W


def _compress(W: list[int], Hi: list[int]):
    """ 单轮 80轮次压缩

    :param W:
    :return:H:
    """
    if len(W) != 80:
        raise ValueError("The sha512 _compress W length must be 80")
    if len(Hi) != 8:
        raise ValueError("The sha512 _compress H length must be 8")
    # 初始化a,b,c,d,e,f,g,h 为 H0,H1......H7
    a, b, c, d, e, f, g, h = Hi
    # 80次轮次
    for t in range(80):
        # 计算t1,t2（加法均 mod 2^64）
        T1 = (h + _big_sigma1(e) + _ch(e, f, g) + K[t] + W[t]) & UINT64_MAX
        T2 = (_big_sigma0(a) + _maj(a, b, c)) & UINT64_MAX
        # 更新 a,b,c,d,e,f,g,h
        # a, b, c, d, e, f, g, h = h, a, b, c, d, e, f, g
        h = g
        g = f
        f = e
        e = (d + T1) & UINT64_MAX
        d = c
        c = b
        b = a
        a = (T1 + T2) & UINT64_MAX

    # 更新 H0..H7：各加上对应的工作变量
    Hi[0] = (Hi[0] + a) & UINT64_MAX
    Hi[1] = (Hi[1] + b) & UINT64_MAX
    Hi[2] = (Hi[2] + c) & UINT64_MAX
    Hi[3] = (Hi[3] + d) & UINT64_MAX
    Hi[4] = (Hi[4] + e) & UINT64_MAX
    Hi[5] = (Hi[5] + f) & UINT64_MAX
    Hi[6] = (Hi[6] + g) & UINT64_MAX
    Hi[7] = (Hi[7] + h) & UINT64_MAX


def sha512(data: bytes) -> bytes:
    """ sha512摘要计算

    :param data:
    :return:
    """
    # 比特填充
    padded_data = _padding(data)
    # 初始化H , H(i+1) = Compress(H(i), M(i))
    Hi = [h for h in H]
    # 每1024bit 作1次处理
    for i in range(0, len(padded_data), 128):
        # 得到80个64bit的字
        W = _message_schedule(padded_data[i:i + 128])
        # 压缩 中间会自动跟新H值
        _compress(W, Hi)

    # 将最终的结果拼接返回
    return b''.join(
        h.to_bytes(8, "big") for h in Hi
    )


if __name__ == '__main__':
    # print(_generate_iv() == H)
    # print(_generate_k() == K)
    d = "1234"

    print(sha512(d.encode()).hex().upper())
