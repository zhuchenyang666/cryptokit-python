from cryptokit._shift import UINT32_MAX, rotl32, rotr32

# RC5-32/12/16
# 字长 w=32，轮数 r=12，密钥 b=16B
# 子密钥个数 t = 2(r+1) = 26，即 S[0]~S[25]
P32 = 0xB7E15163  # Odd((e - 2) * 2^32)
Q32 = 0x9E3779B9  # Odd((φ - 1) * 2^32)

R = 12
T = 26  # 2 * (12 + 1)
C = 4  # 16B / 4B，L 的字数


def _gen_round_keys(key: bytes) -> list[int]:
    """RC5-32/12/16 密钥扩展，生成 S[0]~S[25]

    :param key: 16B 密钥
    :return: 26 个 uint32 子密钥
    """
    # 密钥 K 按小端装入 L[0]~L[3]
    #    L[i] = K[4i] | K[4i+1]<<8 | K[4i+2]<<16 | K[4i+3]<<24
    L = [
        int.from_bytes(key[i:i + 4], "little")
        for i in range(0, 16, 4)
    ]

    # 用魔数初始化 S[0]~S[25]
    #    RK[0] = P32，S[i] = S[i-1] + Q32  (mod 2^32)
    RK = [P32] + [0] * (T - 1)
    # 扩展 RK[1]~RK[25]；须 i < T，不可写成 T-1，否则 RK[25] 会停在 0
    for i in range(1, T):
        RK[i] = (RK[i - 1] + Q32) & UINT32_MAX

    # 混洗：S 与 L 交叉迭代 3 * max(t, c) 次
    #    A = S[i] = (S[i] + A + B) <<< 3
    #    B = L[j] = (L[j] + A + B) <<< (A + B)
    A = B = 0
    i = j = 0
    for _ in range(3 * max(T, C)):
        A = RK[i] = rotl32((RK[i] + A + B) & UINT32_MAX, 3)
        B = L[j] = rotl32((L[j] + A + B) & UINT32_MAX, A + B)
        i = (i + 1) % T
        j = (j + 1) % C

    return RK


def _round_data(encrypt: bool, data: bytes, RK: list[int]) -> bytes:
    # 8B 拆成左右 uint32 A,B
    A = int.from_bytes(data[:4], "little")
    B = int.from_bytes(data[4:], "little")

    # 加密
    if encrypt:
        A = (A + RK[0]) & UINT32_MAX
        B = (B + RK[1]) & UINT32_MAX

        for i in range(1, R + 1):
            A = (rotl32(A ^ B, B) + RK[2 * i]) & UINT32_MAX
            B = (rotl32(B ^ A, A) + RK[2 * i + 1]) & UINT32_MAX

    # 解密
    else:
        for i in range(R, 0, -1):
            B = rotr32((B - RK[2 * i + 1]) & UINT32_MAX, A) ^ A
            A = rotr32((A - RK[2 * i]) & UINT32_MAX, B) ^ B

        B = (B - RK[1]) & UINT32_MAX
        A = (A - RK[0]) & UINT32_MAX

    # 拼接返回结果
    return A.to_bytes(4, "little") + B.to_bytes(4, "little")


def _rc5_block_encrypt(data: bytes, key: bytes) -> bytes:
    return _rc5_block_crypt(True, data, key)


def _rc5_block_decrypt(data: bytes, key: bytes) -> bytes:
    return _rc5_block_crypt(False, data, key)


# Rivest Cipher 5 块加密解密
def _rc5_block_crypt(encrypt: bool, data: bytes, key: bytes | list[int]) -> bytes:
    """

    :param data:8B块
    :param key: 16B
    :return:
    """
    if len(data) != 8:
        raise ValueError("rc5_block_crypt data must be 64bit")

    if isinstance(key, bytes):
        if len(key) != 16:
            raise ValueError("rc5_block_crypt key must be 128bit")
        # 密钥扩展生成 RK[0]~RK[25]
        RK = _gen_round_keys(key)
    else:
        if len(key) != 26:
            raise ValueError("rc5_block_crypt RK length must be 26")
        RK = key

    return _round_data(encrypt, data, RK)


if __name__ == '__main__':
    _data = bytes.fromhex("1122334411223344")
    _key = bytes.fromhex("12345678123456781234567812345678")
    _cipher = bytes.fromhex("4C19284A4094C8E4")
    print(_rc5_block_encrypt(_data, _key).hex().upper())
    print(_rc5_block_decrypt(_cipher, _key).hex().upper())
