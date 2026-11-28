"""AES 标准常量表（FIPS 197 / NIST）。

字节运算均在 GF(2^8) 上进行，不可约多项式为 x^8 + x^4 + x^3 + x + 1（0x11B）。
"""

from cryptokit.symmetric._gf8 import (
    _gf_mul,
    _gf_inv_mul,
    _affine_transform,
    _inv_affine_transform
)
from cryptokit.symmetric._util import Direction

# 有限域不可约多项式
IRREDUCIBLE = 0x11B

# 状态矩阵列数（以 32 bit 字计），AES 固定为 4，即 128 bit 分组
NB = 4

# 密钥长度 -> (Nk 字数, 轮数 Nr)
# AES-128: 4 字 / 10 轮 //44数；AES-192: 6 字 / 12 轮 //52数；AES-256: 8 字 / 14 轮 //60数
#
AES_PARAMS = {
    128: (4, 10, 44),
    192: (6, 12, 52),
    256: (8, 14, 60),
}

# ---------------------------------------------------------------------------
# S 盒：SubBytes，字节 x 替换为 SBOX[x]
# ---------------------------------------------------------------------------
SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)

# 逆 S 盒：InvSubBytes
INV_SBOX = (
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
    0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87, 0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
    0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D, 0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
    0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2, 0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
    0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
    0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA, 0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
    0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A, 0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
    0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02, 0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
    0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA, 0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
    0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85, 0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
    0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89, 0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
    0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20, 0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
    0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31, 0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
    0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D, 0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
    0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0, 0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26, 0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
)

# ---------------------------------------------------------------------------
# MixColumns / InvMixColumns 系数矩阵（列向量左乘）
# ---------------------------------------------------------------------------
MIX_COLUMNS = (
    (0x02, 0x03, 0x01, 0x01),
    (0x01, 0x02, 0x03, 0x01),
    (0x01, 0x01, 0x02, 0x03),
    (0x03, 0x01, 0x01, 0x02),
)

INV_MIX_COLUMNS = (
    (0x0E, 0x0B, 0x0D, 0x09),
    (0x09, 0x0E, 0x0B, 0x0D),
    (0x0D, 0x09, 0x0E, 0x0B),
    (0x0B, 0x0D, 0x09, 0x0E),
)

# ---------------------------------------------------------------------------
# 密钥扩展轮常量 Rcon[i] = (x^{i-1}, 00, 00, 00)，i 从 1 起
# AES-128 用到 Rcon[10]；列出到 Rcon[10] 即可覆盖 128/192/256
# ---------------------------------------------------------------------------
RCON = (
    0x00,  # 占位，使下标从 1 开始与 FIPS 197 一致 最多用到RCON[10]
    0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36, 0x6C, 0xD8, 0xAB, 0x4D
)


# ---------------------------------------------------------
# 生成aes相关参数
# ---------------------------------------------------------
def _gen_sbox() -> tuple[int]:
    """ 生成S盒

    :return:
    """
    return tuple(_affine_transform(_gf_inv_mul(b)) for b in range(256))


def _gen_inv_sbox() -> tuple[int]:
    """ 生成逆S盒

    :return:
    """
    return tuple(_gf_inv_mul(_inv_affine_transform(b)) for b in range(256))


def _sbox(a: int) -> int:
    """ 求0~255对应的S盒的值

    :param a:
    :return:
    """
    return _affine_transform(_gf_inv_mul(a & 0xFF))


def _inv_sbox(b: int) -> int:
    """求0~255对应的逆S盒的值

    :param b:
    :return:
    """
    return _gf_inv_mul(_inv_affine_transform(b & 0xFF))


def gen_rcon(n) -> tuple[int]:
    """ 伦常数计算rcon

    :param n:
    :return:
    """
    rcon, value = [0x00], 0x01

    for _ in range(n):
        rcon.append(value)

        value = _gf_mul(value, 0x02)

    return tuple(rcon)


# ---------------------------------------------------------
# aes算法相关逻辑
# ---------------------------------------------------------

def _bytes_xor(left: bytes, right: bytes) -> bytes:
    """
    字节异或操作
    :param left:
    :param right:
    :return:
    """
    # left短则 前补0x00
    if len(left) < len(right):
        left = b'\x00' * (len(right) - len(left)) + left
    # right短 前补0x00
    elif len(left) > len(right):
        right = b'\x00' * (len(left) - len(right)) + right
    return bytes(left[i] ^ right[i] for i in range(len(left)))


def _word_xor_inplace(WA: list[int], WB: list[int]):
    """字异或 原地 WA ^= WB

    :param WA:
    :param WB:
    :return:
    """
    if len(WA) != 4 or len(WB) != 4:
        raise ValueError("The aes _word_xor must be 32bit")

    for i in range(4):
        WA[i] ^= WB[i]


def _bytes_to_state(data: bytes) -> list[list[int]]:
    """对密钥或者数据进行列字快 每一块32bit即4B

    :param data:
    :return:
    """
    # aes数据块必须是128bit
    if len(data) != 16:
        raise ValueError("The aes block must be 128bit")
    # 方法一 直接遍历 列优先存储 （推荐）
    state = [[0] * 4 for _ in range(4)]
    k = 0
    for i in range(4):
        for j in range(4):
            state[j][i] = data[k]
            k += 1
    return state

    # 方法二 计算取数索引 （难理解）
    # return [
    #     # 依次取索引
    #     # 0 4 8 12
    #     # 1 5 9 13
    #     # 2 6 10 14
    #     # 3 7 11 15
    #     [(data[4 * j + i] for j in range(4))]  # 每行生成4列
    #     for i in range(4)
    # ]


def _state_to_bytes(S: list[list[int]]) -> bytes:
    """转原始字节

    :param S:
    :return:
    """
    return bytes(
        S[j][i]
        for i in range(4)
        for j in range(4)
    )


def _sub_word_inplace(W: list[int]):
    """字代换 32bit 原地

    :param W:
    :return:
    """
    for i in range(len(W)):
        W[i] = SBOX[W[i]]


def _inv_sub_word_inplace(W: list[int]):
    """字代换 32bit 原地

    :param W:
    :return:
    """
    for i in range(len(W)):
        W[i] = INV_SBOX[W[i]]


def _sub_bytes_inplace(S: list[list[int]]):
    """ 4 * 4 字节代换 原地

    :param S:
    :return:
    """
    for W in S:
        _sub_word_inplace(W)


def _inv_sub_bytes_inplace(S: list[list[int]]):
    """ 4 * 4 字节代换 原地

    :param S:
    :return:
    """
    for W in S:
        _inv_sub_word_inplace(W)


def _reverse_inplace(W: list, left: int, right: int):
    """list原地翻转

    :param W:
    :param left:
    :param right:
    :return:
    """
    while left < right:
        W[left], W[right] = W[right], W[left]
        left += 1
        right -= 1


def _rot_left_word_inplace(W: list[int], n: int):
    """原地循环左移位

    :param W:
    :param n:
    :return:
    """
    n %= 4
    # # 方法一
    # left, right = W[n:], W[:n]
    # i = 0
    # for b in left:
    #     W[i] = b
    #     i += 1
    # for b in right:
    #     W[i] = b
    #     i += 1

    # 方法二 空 O（1）
    _reverse_inplace(W, 0, n - 1)
    _reverse_inplace(W, n, len(W) - 1)
    _reverse_inplace(W, 0, len(W) - 1)


def _rot_right_word_inplace(W: list[int], n: int):
    """ 原地循环右移位

    :param W:
    :param n:
    :return:
    """
    # 右移n位 等价 左移len(W)-n位
    _rot_left_word_inplace(W, len(W) - n)


def _rot_left_rows_inplace(S: list[list[int]]):
    """ 行循环左移位

    加密
    第 0 行 不动
    第 1 行 循环左移 1 字节
    第 2 行 循环左移 2 字节
    第 3 行 循环左移 3 字节
    总结：索引第i行 循环左移 i 字节 state[row][row:] + state[row][:row]
    :param S:
    :return:
    """
    for row in range(4):
        _rot_left_word_inplace(S[row], row)


def _rot_right_rows_inplace(S: list[list[int]]):
    """ 行循环右移位

    解密
    第 0 行 不动
    第 1 行 循环右移 1 字节
    第 2 行 循环右移 2 字节
    第 3 行 循环右移 3 字节
    总结：索引第i行 循环右移 i 字节 state[row][-row:] + state[row][:-row]
    :param S:
    :return:
    """
    for row in range(4):
        _rot_right_word_inplace(S[row], row)


def _mix_columns_inplace(S: list[list[int]]):
    """ 列混合运算 原地 (MIX_COLUMNS矩阵) * (AES 的列混合以状态矩阵中的每一列为单位)

    :param S:
    :return:
    """
    C = [[0] * 4 for _ in range(4)]
    for i in range(4):
        for j in range(4):
            for k in range(4):
                C[i][j] ^= _gf_mul(MIX_COLUMNS[i][k], S[k][j])

    for i in range(4):
        for j in range(4):
            S[i][j] = C[i][j]


def _inv_mix_columns_inplace(S: list[list[int]]):
    """ 列混合运算原地 (INV_MIX_COLUMNS矩阵) * (AES 的列混合以状态矩阵中的每一列为单位)

    :param S:
    :return:
    """
    C = [[0] * 4 for _ in range(4)]
    for i in range(4):
        for j in range(4):
            for k in range(4):
                C[i][j] ^= _gf_mul(INV_MIX_COLUMNS[i][k], S[k][j])

    for i in range(4):
        for j in range(4):
            S[i][j] = C[i][j]


def _add_round_key_inplace(S: list[list[int]], RK: list[list[int]]):
    """ 轮密钥加 在有限域中 + 即是 常规的 ^ 操作 这里注意需要考虑转置 或者不转置 [i][j] ^ [j][i]

    :param S:
    :param RK:
    :return:
    """
    for i in range(4):
        for j in range(4):
            S[i][j] ^= RK[j][i]


def _gen_round_keys(key: bytes) -> list[list[list[int]]]:
    """ 输入aes密钥(可以是已经按照字拆分)

    :param key:
    :return:
    """

    """
    128bit密钥处理
    RoundKey0 = (W0,W1,W2,W3) 需要再生成W4~W43
    W4,W8,W12......W40特殊处理 Wi = Wi-4 ^ T(Wi-1)
    非上一行 Wi = Wi-4 ^ Wi-1
    # W0~W3生成W4~W43共11个
    for i in range(4, 44, 1):
        # i % 4 == 0特殊处理
        left = words[i - 1] if i % 4 != 0 else _t(words[i - 1], i // 4)
        right = words[i - 4]
        words.append(_word_xor(left, right))
    """

    """
    192bit密钥处理
    RoundKey0 = (W0,W1,W2,W3,W4,W5) 需要再生成W6~W51
    W6,W12,W18......W48特殊处理 Wi = Wi-6 ^ T(Wi-1)
    非上一行 Wi = Wi-6 ^ Wi-1
    # W0~W3生成W4~W43共11个
    for i in range(6, 52, 1):
        # i % 4 == 0特殊处理
        left = words[i - 1] if i % 6 != 0 else _t(words[i - 1], i // 6)
        right = words[i - 6]
        words.append(_word_xor(left, right))
    """

    """
    256bit密钥处理
    RoundKey0 = (W0,W1,W2,W3,W4,W5,W6,W7) 需要再生成W8~W59
    W8,W16,W24......特殊处理 Wi = Wi-8 ^ T(Wi-1)
    W12,W20,W28,......特殊处理 Wi = Wi-8 ^ subword(W[i-1])
    非上一行 Wi = Wi-4 ^ Wi-1
    # W0~W3生成W4~W43共11个
    for i in range(6, 52, 1):
        # i % 4 == 0特殊处理
        left = words[i - 1] if i % 6 != 0 else _t(words[i - 1], i // 6)
        right = words[i - 6]
        words.append(_word_xor(left, right))
    """

    Nk, Nr, total = AES_PARAMS[len(key) * 8]
    # 密钥这一块是按32bit的行拆分 而不是列！！！

    words = [
        [key[4 * i + j] for j in range(4)]
        for i in range(Nk)  # 生成的行数 == Nk
    ]

    for i in range(Nk, total, 1):
        # left 必须拷贝：后续原地 Rot/Sub/XOR 不能改 W[i-1]
        left, right = words[i - 1][:], words[i - Nk]

        # i % Nk == 0 特殊处理
        if i % Nk == 0:
            _rot_left_word_inplace(left, 1)
            _sub_word_inplace(left)
            _word_xor_inplace(left, [RCON[i // Nk], 0, 0, 0])

        # Nk == 8 且 i % Nk == 4特殊处理
        elif Nk == 8 and i % Nk == 4:
            _sub_word_inplace(left)

        _word_xor_inplace(left, right)

        words.append(left)

    # 每4个字 组成 一个round_key
    return [words[i:i + 4] for i in range(0, len(words), 4)]


def _round_data_encrypt(data: bytes, RK: list[list[list[int]]], Nr: int) -> bytes:
    """ 加密数据轮迭代

    :param data:
    :param RK:
    :param Nr:
    :return:
    """
    #  输入块按字块拆分32bit
    S = _bytes_to_state(data)

    # 初始轮
    _add_round_key_inplace(S, RK[0])

    #  中间轮
    for r in range(1, Nr, 1):
        # 字节代换
        _sub_bytes_inplace(S)
        # 行移位
        _rot_left_rows_inplace(S)
        # 列混合
        _mix_columns_inplace(S)
        # 轮密钥加
        _add_round_key_inplace(S, RK[r])

    # 最后轮  没有MixColumns
    # 字节代换
    _sub_bytes_inplace(S)
    # 行移位
    _rot_left_rows_inplace(S)
    # 轮密钥加
    _add_round_key_inplace(S, RK[Nr])

    # State转bytes
    return _state_to_bytes(S)


def _round_data_decrypt(data: bytes, RK: list[list[list[int]]], Nr: int):
    """ 解密数据轮迭代

    :param data:
    :param RK:
    :param Nr:
    :return:
    """
    # 输入块按字块拆分32bit
    S = _bytes_to_state(data)

    # 初始轮：先解开加密最后一轮的 AddRoundKey(K[Nr])
    _add_round_key_inplace(S, RK[Nr])

    # 中间轮：r = Nr-1 ... 1，对应加密的中间轮倒序
    # 加密是 Sub -> Shift -> Mix -> AddKey
    # 解密是 InvShift -> InvSub -> AddKey -> InvMix
    for r in range(Nr - 1, 0, -1):
        # 行移位
        _rot_right_rows_inplace(S)
        # 字节代换
        _inv_sub_bytes_inplace(S)
        # 轮密钥加
        _add_round_key_inplace(S, RK[r])
        # 列混合
        _inv_mix_columns_inplace(S)

    # 最后轮：没有 InvMixColumns，解开加密的初始 AddRoundKey(K[0])
    # 行移位
    _rot_right_rows_inplace(S)
    # 字节代换
    _inv_sub_bytes_inplace(S)
    # 轮密钥加
    _add_round_key_inplace(S, RK[0])
    # 返回结果
    return _state_to_bytes(S)


def _aes_block_encrypt(data: bytes, key: bytes | list[list[list[int]]]) -> bytes:
    """ _aes_block_encrypt

    :param data:
    :param key:
    :return:
    """

    if len(data) != 16:
        raise ValueError("The _aes_block data must be 128bit")

    if isinstance(key, bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("The _aes_block key must in [128,192,256]bit")
        _, Nr, _ = AES_PARAMS[len(key) * 8]
        RK = _gen_round_keys(key)
    else:
        if len(key) not in (11, 13, 15):
            raise ValueError("The _aes_block round_key length must in [11,13,15]")
        Nr = len(key) - 1
        RK = key

    return _round_data_encrypt(data, RK, Nr)


def _aes_block_decrypt(data: bytes, key: bytes | list[list[list[int]]]) -> bytes:
    """ _aes_block_decrypt

    :param data:
    :param key:
    :return:
    """

    if len(data) != 16:
        raise ValueError("The _aes_block data must be 128bit")

    if isinstance(key, bytes):
        if len(key) not in (16, 24, 32):
            raise ValueError("The _aes_block key must in [128,192,256]bit")
        _, Nr, _ = AES_PARAMS[len(key) * 8]
        RK = _gen_round_keys(key)
    else:
        if len(key) not in (11, 13, 15):
            raise ValueError("The _aes_block round_key length must in [11,13,15]")
        # 轮次
        Nr = len(key) - 1
        RK = key

    return _round_data_decrypt(data, RK, Nr)


def _aes_block_crypt(direction: Direction, data: bytes, key: bytes | list[list[list[int]]]) -> bytes:
    if direction is Direction.ENCRYPT:
        return _aes_block_encrypt(data, key)
    else:
        return _aes_block_decrypt(data, key)


if __name__ == '__main__':
    pass
