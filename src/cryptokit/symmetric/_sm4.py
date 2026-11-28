"""SM4 标准常量表（GM/T 0002-2012 / GB/T 32907）。

分组密码：128 bit 明文 / 128 bit 密钥 / 32 轮非平衡 Feistel。
轮函数 F 由非线性变换 τ（字节代换）与线性变换 L 复合而成：
    τ(A) = (Sbox(a0), Sbox(a1), Sbox(a2), Sbox(a3))
    L(B)  = B ⊕ (B <<< 2) ⊕ (B <<< 10) ⊕ (B <<< 18) ⊕ (B <<< 24)
    T(A)  = L(τ(A))
密钥扩展用同一 S 盒，线性变换换成 L'：
    L'(B) = B ⊕ (B <<< 13) ⊕ (B <<< 23)
    T'(A) = L'(τ(A))
"""

from cryptokit._shift import rotl32
from cryptokit.symmetric._util import Direction

# # 字长 / 分组 / 密钥 / 轮数
# WORD_BITS = 32
# BLOCK_BITS = 128
# KEY_BITS = 128
# ROUNDS = 32
#
# # 状态与密钥均拆成 4 个 32 bit 字
# NK = 4
# # 轮密钥 rk[0..31]，共 32 个字
# RK_LEN = 32

# ---------------------------------------------------------------------------
# S 盒：τ 变换，字节 x 替换为 SBOX[x]
# ---------------------------------------------------------------------------
SBOX = (
    0xD6, 0x90, 0xE9, 0xFE, 0xCC, 0xE1, 0x3D, 0xB7, 0x16, 0xB6, 0x14, 0xC2, 0x28, 0xFB, 0x2C, 0x05,
    0x2B, 0x67, 0x9A, 0x76, 0x2A, 0xBE, 0x04, 0xC3, 0xAA, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
    0x9C, 0x42, 0x50, 0xF4, 0x91, 0xEF, 0x98, 0x7A, 0x33, 0x54, 0x0B, 0x43, 0xED, 0xCF, 0xAC, 0x62,
    0xE4, 0xB3, 0x1C, 0xA9, 0xC9, 0x08, 0xE8, 0x95, 0x80, 0xDF, 0x94, 0xFA, 0x75, 0x8F, 0x3F, 0xA6,
    0x47, 0x07, 0xA7, 0xFC, 0xF3, 0x73, 0x17, 0xBA, 0x83, 0x59, 0x3C, 0x19, 0xE6, 0x85, 0x4F, 0xA8,
    0x68, 0x6B, 0x81, 0xB2, 0x71, 0x64, 0xDA, 0x8B, 0xF8, 0xEB, 0x0F, 0x4B, 0x70, 0x56, 0x9D, 0x35,
    0x1E, 0x24, 0x0E, 0x5E, 0x63, 0x58, 0xD1, 0xA2, 0x25, 0x22, 0x7C, 0x3B, 0x01, 0x21, 0x78, 0x87,
    0xD4, 0x00, 0x46, 0x57, 0x9F, 0xD3, 0x27, 0x52, 0x4C, 0x36, 0x02, 0xE7, 0xA0, 0xC4, 0xC8, 0x9E,
    0xEA, 0xBF, 0x8A, 0xD2, 0x40, 0xC7, 0x38, 0xB5, 0xA3, 0xF7, 0xF2, 0xCE, 0xF9, 0x61, 0x15, 0xA1,
    0xE0, 0xAE, 0x5D, 0xA4, 0x9B, 0x34, 0x1A, 0x55, 0xAD, 0x93, 0x32, 0x30, 0xF5, 0x8C, 0xB1, 0xE3,
    0x1D, 0xF6, 0xE2, 0x2E, 0x82, 0x66, 0xCA, 0x60, 0xC0, 0x29, 0x23, 0xAB, 0x0D, 0x53, 0x4E, 0x6F,
    0xD5, 0xDB, 0x37, 0x45, 0xDE, 0xFD, 0x8E, 0x2F, 0x03, 0xFF, 0x6A, 0x72, 0x6D, 0x6C, 0x5B, 0x51,
    0x8D, 0x1B, 0xAF, 0x92, 0xBB, 0xDD, 0xBC, 0x7F, 0x11, 0xD9, 0x5C, 0x41, 0x1F, 0x10, 0x5A, 0xD8,
    0x0A, 0xC1, 0x31, 0x88, 0xA5, 0xCD, 0x7B, 0xBD, 0x2D, 0x74, 0xD0, 0x12, 0xB8, 0xE5, 0xB4, 0xB0,
    0x89, 0x69, 0x97, 0x4A, 0x0C, 0x96, 0x77, 0x7E, 0x65, 0xB9, 0xF1, 0x09, 0xC5, 0x6E, 0xC6, 0x84,
    0x18, 0xF0, 0x7D, 0xEC, 0x3A, 0xDC, 0x4D, 0x20, 0x79, 0xEE, 0x5F, 0x3E, 0xD7, 0xCB, 0x39, 0x48,
)

# ---------------------------------------------------------------------------
# 系统参数 FK：密钥扩展时 MK ⊕ FK 得到 K0..K3
# ---------------------------------------------------------------------------
FK = (
    0xA3B1BAC6,
    0x56AA3350,
    0x677D9197,
    0xB27022DC,
)

# ---------------------------------------------------------------------------
# 固定参数 CK：密钥扩展 32 轮，每轮一个 32 bit 字
# CK_i 的第 j 字节 ck_{i,j} = (4*i + j) * 7 mod 256，i∈[0,31]，j∈[0,3]
# ---------------------------------------------------------------------------
CK = (
    0x00070E15, 0x1C232A31, 0x383F464D, 0x545B6269,
    0x70777E85, 0x8C939AA1, 0xA8AFB6BD, 0xC4CBD2D9,
    0xE0E7EEF5, 0xFC030A11, 0x181F262D, 0x343B4249,
    0x50575E65, 0x6C737A81, 0x888F969D, 0xA4ABB2B9,
    0xC0C7CED5, 0xDCE3EAF1, 0xF8FF060D, 0x141B2229,
    0x30373E45, 0x4C535A61, 0x686F767D, 0x848B9299,
    0xA0A7AEB5, 0xBCC3CAD1, 0xD8DFE6ED, 0xF4FB0209,
    0x10171E25, 0x2C333A41, 0x484F565D, 0x646B7279,
)


def _gen_ck() -> tuple[int, ...]:
    """按标准公式生成 CK[0..n-1]

    :param n: 轮数，默认 32
    :return:
    """
    ck = []
    for i in range(32):
        word = 0
        for j in range(4):
            word = (word << 8) | ((4 * i + j) * 7 % 256)
        ck.append(word)
    return tuple(ck)


def _tau(a: int) -> int:
    """ S盒代换"""
    # 输入为W的每一个int32 <===>a0,a1,a2,a3
    # 公式 tau(A)=(Sbox(a_0),Sbox(a_1),Sbox(a_2),Sbox(a_3))

    # 获取a0,a1,a2,a3
    a0 = (a >> 24) & 0xFF
    a1 = (a >> 16) & 0xFF
    a2 = (a >> 8) & 0xFF
    a3 = a & 0xFF

    # S盒代换
    s0 = SBOX[a0]
    s1 = SBOX[a1]
    s2 = SBOX[a2]
    s3 = SBOX[a3]

    # 拼接成int32返回
    return (s0 << 24) | (s1 << 16) | (s2 << 8) | s3

    # # 一行
    # return (
    #         SBOX[(a >> 24) & 0xFF] << 24
    #         | SBOX[(a >> 16) & 0xFF] << 16
    #         | SBOX[(a >> 8) & 0xFF] << 8
    #         | SBOX[a & 0xFF]
    # )


def _t0(a: int) -> int:
    """ 合成变化T 数据"""

    def _l0(b: int) -> int:
        """ 线性变化L 数据"""
        return (
                b
                ^ rotl32(b, 2)
                ^ rotl32(b, 10)
                ^ rotl32(b, 18)
                ^ rotl32(b, 24)
        )

    return _l0(_tau(a))


def _t1(a: int) -> int:
    """ 合成变化T' 密钥"""

    def _l1(b: int) -> int:
        """ 线性变化L' 密钥"""
        return (
                b
                ^ rotl32(b, 13)
                ^ rotl32(b, 23)
        )

    return _l1(_tau(a))


def _gen_round_keys(key: bytes) -> list[int]:
    """ 获取轮密钥RK

    :param key:
    :return:
    """
    # 初始化MK0~MK3 迭代生成MK4~MK35
    MK = [0] * 36
    for i in range(0, 16, 4):
        # 将16B 拆分成4个32bit的int 的 (MK0,MK1,MK2,MK2)
        # MKi ^= FKi
        j = i // 4
        MK[j] = int.from_bytes(key[i:i + 4], "big") ^ FK[j]

    # 32轮次迭代
    for i in range(32):
        MK[i + 4] = (MK[i] ^ _t1(MK[i + 1] ^ MK[i + 2] ^ MK[i + 3] ^ CK[i]))

    # rki = MKi+4
    RK = MK[4:]

    return RK


def _round_data(direction: Direction, data: bytes, RK: list[int]) -> bytes:
    """ 32轮次数据迭代

    :param direction:
    :param data:
    :param RK:
    :return:
    """
    # 转4个int32 每一个int为a0,a1,a2,a3
    # 将16B 拆分成4个32bit的int
    W = [0] * 36
    for i in range(0, 16, 4):
        W[i // 4] = int.from_bytes(data[i:i + 4], "big")

    # 32轮次迭代
    # Wi+4 = Wi ^ T0(Wi+1 ^ Wi+2 ^ Wi+3 ^ RKi)
    for i in range(32):
        # 加密使用rk0~rk31 解密使用rk31~rk0
        rki = RK[i] if direction is Direction.ENCRYPT else RK[31 - i]
        W[i + 4] = W[i] ^ _t0(W[i + 1] ^ W[i + 2] ^ W[i + 3] ^ rki)

    # 反序输出W35,W34,W33,W32
    return b"".join(
        W[i].to_bytes(4, "big")
        for i in (35, 34, 33, 32)
    )


def _sm4_block_encrypt(data: bytes, key: bytes | list[int]) -> bytes:
    return _sm4_block_crypt(Direction.ENCRYPT, data, key)


def _sm4_block_decrypt(data: bytes, key: bytes | list[int]) -> bytes:
    return _sm4_block_crypt(Direction.DECRYPT, data, key)


def _sm4_block_crypt(direction: Direction, data: bytes, key: bytes | list[int]) -> bytes:
    # 单16B块长度
    if len(data) != 16:
        raise ValueError("The sm4 data must 128bit")

    # 轮密钥长度32块
    if not isinstance(key, bytes):
        if len(key) != 32:
            raise ValueError("The sm4 RK length must 32")
        RK = key
    # 主密钥长度16B
    else:
        if len(key) != 16:
            raise ValueError("The sm4 mKey length must 128bit")
        RK = _gen_round_keys(key)

    # 迭代结果
    return _round_data(direction, data, RK)


if __name__ == '__main__':
    _key = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")
    _data = bytes.fromhex("0123456789ABCDEFFEDCBA9876543210")
    _cipher = bytes.fromhex("681EDF34D206965E86B3E94F536E4246")

    print(_sm4_block_encrypt(_data, _key).hex().upper())
