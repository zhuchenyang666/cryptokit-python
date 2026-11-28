"""SHA-384 标准常量表（FIPS 180-4 / NIST）。

字长 64 bit；消息按 1024 bit 分组；80 轮压缩；摘要 384 bit。

SHA-384 不是 SHA-256 的截断版，而是「换 IV 的 SHA-512，最后取前 384 bit」。
填充 / 消息扩展 / Ch、Maj、σ、Σ、T1、T2 压缩 全部与 SHA-512 相同。
"""

from decimal import Decimal, ROUND_FLOOR, getcontext
from cryptokit._shift import UINT64_MAX
from cryptokit.hash._sha512 import (
    _first_primes,
    _padding,
    _message_schedule,
    _compress,
)

"""
# 字长（bit），与 SHA-512 相同，不是 SHA-256 的 32
WORD_BITS = 64

# 分组长度（bit / 字节），与 SHA-512 相同：1024 bit = 128 B
BLOCK_BITS = 1024
BLOCK_SIZE = 128

# 填充末尾的原始消息长度字段，与 SHA-512 相同：128 bit = 16 B
LENGTH_BITS = 128
LENGTH_SIZE = 16

# 摘要长度（bit / 字节）：512 bit 结果截取前 384 bit = 48 B
DIGEST_BITS = 384
DIGEST_SIZE = 48

# 压缩函数轮数；消息扩展后共 80 个 64 bit 字（同 SHA-512）
ROUNDS = 80

# 工作哈希仍是 8 个 64 bit 字（H0..H7）；输出时只用前 6 个字
NH = 8
NH_OUT = 6
"""

# σ / Σ 旋转量与 SHA-512 完全相同
# σ0 = ROTR1  ^ ROTR8  ^ SHR7
# σ1 = ROTR19 ^ ROTR61 ^ SHR6
# Σ0 = ROTR28 ^ ROTR34 ^ ROTR39
# Σ1 = ROTR14 ^ ROTR18 ^ ROTR41

# ---------------------------------------------------------------------------
# 初始哈希值 IV：第 9..16 个素数平方根小数部分的前 64 bit
# （SHA-512 用的是第 1..8 个：2,3,5,7,11,13,17,19）
# H0 = floor((sqrt(23) - 4) * 2^64) ...
# ---------------------------------------------------------------------------
H = (
    0xCBBB9D5DC1059ED8,  # H0  sqrt(23)
    0x629A292A367CD507,  # H1  sqrt(29)
    0x9159015A3070DD17,  # H2  sqrt(31)
    0x152FECD8F70E5939,  # H3  sqrt(37)
    0x67332667FFC00B31,  # H4  sqrt(41)
    0x8EB44A8768581511,  # H5  sqrt(43)
    0xDB0C2E0D64F98FA7,  # H6  sqrt(47)
    0x47B5481DBEFA4FA4,  # H7  sqrt(53)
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
生成SHA384相关参数
"""

# 64 bit 小数需要高于 float 的精度；float 只够 SHA-256 的 32 bit
getcontext().prec = 100


def _frac64(x: Decimal) -> int:
    """取实数小数部分的前 64 bit（FIPS 180-4 定义 SHA-512 IV / K 的方式）。"""
    frac = x - x.to_integral_value(rounding=ROUND_FLOOR)
    return int(frac * Decimal(1 << 64)) & UINT64_MAX


def _gen_iv() -> tuple[int, ...]:
    """由第 9..16 个素数的平方根小数部分生成初始哈希值。"""
    return tuple(_frac64(Decimal(p).sqrt()) for p in _first_primes(16)[8:])


def sha384(data: bytes) -> bytes:
    """ sha384摘要计算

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

    # 将最终的结果拼接返回（压缩写在 Hi 上，不能再用常量 IV 的 H）
    return b''.join(
        h.to_bytes(8, "big") for h in Hi[:6]  # 只取H0..H5，丢掉 H6、H7
    )


if __name__ == '__main__':
    # print(_generate_iv() == H)
    # print(len(K) == 80)
    d = "1234"
    print(sha384(d.encode()).hex().upper())
