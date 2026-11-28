"""ChaCha20 标准参数（RFC 8439 / IETF；Bernstein ChaCha）。

流密码。状态为 16 个 32 bit 字（4×4 矩阵），每块输出 64 B 密钥流。
字按 little-endian 序列化。Quarter round 循环左移量：16, 12, 8, 7。
一轮双轮 = 列轮 + 对角轮，共 10 个双轮（20 轮）。
"""
from cryptokit._shift import rotl32, UINT32_MAX
from cryptokit.symmetric._util import Direction
from typing import Literal

"""
# 字长 / 状态 / 密钥流块
WORD_BITS = 32
STATE_WORDS = 16
BLOCK_SIZE = 64

# RFC 8439：256 bit 密钥 / 32 bit 计数器 / 96 bit nonce / 20 轮
KEY_SIZE = 32
COUNTER_SIZE = 4
NONCE_SIZE = 12
ROUNDS = 20
DOUBLE_ROUNDS = 10

# 原始 Bernstein：64 bit 计数器 + 64 bit nonce（状态第 12..15 字）
ORIG_COUNTER_SIZE = 8
ORIG_NONCE_SIZE = 8
"""

# ---------------------------------------------------------------------------
# 常量字 σ / τ：ASCII 字符串按 little-endian 拆成 4 个 32 bit 字
# 256 bit 密钥用 σ = "expand 32-byte k"（RFC 8439 仅此一种）
# 128 bit 密钥用 τ = "expand 16-byte k"（原始 ChaCha，RFC 8439 不用）
# ---------------------------------------------------------------------------
# "expa" "nd 3" "2-by" "te k"
SIGMA = (
    0x61707865,
    0x3320646E,
    0x79622D32,
    0x6B206574,
)

# "expa" "nd 1" "6-by" "te k"
TAU = (
    0x61707865,
    0x3120646E,
    0x79622D36,
    0x6B206574,
)

# ---------------------------------------------------------------------------
# RFC 8439 初始状态布局（4×4，行优先，下标 0..15）
#
#    0: c0     1: c1     2: c2     3: c3      常量 SIGMA
#    4: k0     5: k1     6: k2     7: k3      密钥低 128 bit
#    8: k4     9: k5    10: k6    11: k7      密钥高 128 bit
#   12: ctr   13: n0    14: n1    15: n2      32 bit 计数器 + 96 bit nonce
#
# 原始 Bernstein：12..13 为 64 bit 计数器，14..15 为 64 bit nonce
# ---------------------------------------------------------------------------
"""
CONST_INDEXES = (0, 1, 2, 3)
KEY_INDEXES = (4, 5, 6, 7, 8, 9, 10, 11)
COUNTER_INDEX = 12
NONCE_INDEXES = (13, 14, 15)
"""

# ---------------------------------------------------------------------------
# Quarter round 循环左移量（对 32 bit 字）
#   a += b; d ^= a; d <<<= 16
#   c += d; b ^= c; b <<<= 12
#   a += b; d ^= a; d <<<=  8
#   c += d; b ^= c; b <<<=  7
# ---------------------------------------------------------------------------
QR_ROTATES = (16, 12, 8, 7)


def _quarter_round(a: int, b: int, c: int, d: int):
    """

    :param a:
    :param b:
    :param c:
    :param d:
    :return:
    """
    a = (a + b) & UINT32_MAX
    d = rotl32(d ^ a, 16)

    c = (c + d) & UINT32_MAX
    b = rotl32(b ^ c, 12)

    a = (a + b) & UINT32_MAX
    d = rotl32(d ^ a, 8)

    c = (c + d) & UINT32_MAX
    b = rotl32(b ^ c, 7)

    return a, b, c, d


# ---------------------------------------------------------------------------
# 列变换：4 组 (a, b, c, d) 下标
# ---------------------------------------------------------------------------
COLUMN_ROUNDS = (
    (0, 4, 8, 12),
    (1, 5, 9, 13),
    (2, 6, 10, 14),
    (3, 7, 11, 15),
)

# ---------------------------------------------------------------------------
# 对角线变换：4 组 (a, b, c, d) 下标
# ---------------------------------------------------------------------------
DIAGONAL_ROUNDS = (
    (0, 5, 10, 15),
    (1, 6, 11, 12),
    (2, 7, 8, 13),
    (3, 4, 9, 14),
)


def _cha_cha_20(data: bytes, key: bytes, counter: int, nonce: bytes) -> bytes:
    # 密钥 256bit
    if len(key) != 32:
        raise ValueError("_cha_cha_20 key must 256bit")

    # nonce 96bit
    if len(nonce) != 12:
        raise ValueError("_cha_cha_20 nonce must 96bit")

    def _u8_to_u32(A: bytes) -> list[int]:
        """前提保证了输入是4B倍数

        :param A:
        :return:
        """
        return [int.from_bytes(A[i:i + 4], 'little') for i in range(0, len(A), 4)]

    cipher_blocks = []

    for r in range(0, len(data), 64):
        plain_block = data[r:r + 64]

        # 初始化s0
        s0 = []
        s0.extend(SIGMA)
        s0.extend(_u8_to_u32(key))
        s0.append(counter & UINT32_MAX)
        s0.extend(_u8_to_u32(nonce))

        s20 = s0[:]
        # 20轮次变换
        for _ in range(10):
            # 每次取一行 进行4轮列变化 再进行4轮对角变换
            for j0, j1, j2, j3 in COLUMN_ROUNDS:
                # 列变换轮
                s20[j0], s20[j1], s20[j2], s20[j3] = _quarter_round(s20[j0], s20[j1], s20[j2], s20[j3])
            for j0, j1, j2, j3 in DIAGONAL_ROUNDS:
                # 对角变换轮
                s20[j0], s20[j1], s20[j2], s20[j3] = _quarter_round(s20[j0], s20[j1], s20[j2], s20[j3])

        # 生成密钥轮
        for i in range(16):
            s20[i] = (s0[i] + s20[i]) & UINT32_MAX
        # 16个uint32按按小端方式转字节
        ks = b"".join(x.to_bytes(4, 'little') for x in s20)

        # 超过 64 字节的数据，Counter 递增后继续生成下一个密钥流块。
        cipher_blocks.append(
            bytes(plain_block[i] ^ ks[i] for i in range(len(plain_block)))
        )

        # 计数器加1
        counter = (counter + 1) & UINT32_MAX

    # 拼接结果
    return b"".join(cipher_blocks)


if __name__ == '__main__':
    _data = bytes.fromhex(
        "12345678123456788765432187654321AABBCCDDAABBCCDD12345678123456788765432187654321AABBCCDDAABBCCDD")
    _key = b'\x11' * 32
    # 8961E8F28BD2E671A4A0A70244A33E919265E8D2699B4649B5A378E0482BAC90ACA76A04A6C906471E9860DBF1ACD009
    _cipher = bytes.fromhex(
        "8961E8F28BD2E671A4A0A70244A33E919265E8D2699B4649B5A378E0482BAC90ACA76A04A6C906471E9860DBF1ACD009")
    _counter = 0x01
    _nonce = b'\x33' * 12
    print(_cha_cha_20(_cipher, _key, _counter, _nonce).hex().upper())
