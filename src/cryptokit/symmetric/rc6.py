from cryptokit._shift import rotl32, rotr32, UINT32_MAX

# RC6-32/20/16
# 字长 w=32，轮数 r=20，密钥 b=16B，分组 16B（A,B,C,D 四个 uint32）
# 子密钥个数 t = 2r + 4 = 44，即 RK[0]~RK[43]
P32 = 0xB7E15163  # Odd((e - 2) * 2^32)，与 RC5 相同
Q32 = 0x9E3779B9  # Odd((φ - 1) * 2^32)

R = 20
T = 44  # (2 * 20 + 4)
# C = 4  # 16B / 4B，L 的字数
LG_W = 5  # lg(32)


def _f(x: int) -> int:
    """f(x) = (x * (2x + 1)) <<< lg w"""
    return rotl32((x * (2 * x + 1)) & UINT32_MAX, 5)


def _gen_round_keys(key: bytes) -> list[int]:
    """RC6-32/20/16 密钥扩展，生成 RK[0]~RK[43]

    流程与 RC5 相同，仅子密钥个数改为 2r+4。
    :param key: 16B 密钥
    :return: 44 个 uint32 子密钥
    """
    # 密钥 K 按小端装入 L[0]~L[3]
    L = [
        int.from_bytes(key[i:i + 4], "little")
        for i in range(0, 16, 4)
    ]

    # 用魔数初始化 RK[0]~RK[43]
    RK = [P32] + [0] * 43
    for i in range(1, 44):
        RK[i] = (RK[i - 1] + Q32) & UINT32_MAX

    # 混洗：RK 与 L 交叉迭代 3 * max(t, c) 次
    A = B = 0
    i = j = 0
    for _ in range(132):
        A = RK[i] = rotl32((RK[i] + A + B) & UINT32_MAX, 3)
        B = L[j] = rotl32((L[j] + A + B) & UINT32_MAX, A + B)
        i = (i + 1) % 44
        j = (j + 1) % 4

    return RK


def _round_data(encrypt: bool, data: bytes, RK: list[int]) -> bytes:
    A = int.from_bytes(data[0:4], "little")
    B = int.from_bytes(data[4:8], "little")
    C = int.from_bytes(data[8:12], "little")
    D = int.from_bytes(data[12:16], "little")

    # 加密
    if encrypt:
        B = (B + RK[0]) & UINT32_MAX
        D = (D + RK[1]) & UINT32_MAX

        for i in range(1, 21):
            t = _f(B)
            u = _f(D)

            A = (rotl32(A ^ t, u) + RK[2 * i]) & UINT32_MAX
            C = (rotl32(C ^ u, t) + RK[2 * i + 1]) & UINT32_MAX

            A, B, C, D = B, C, D, A

        A = (A + RK[42]) & UINT32_MAX
        C = (C + RK[43]) & UINT32_MAX

    # 解密
    else:
        C = (C - RK[43]) & UINT32_MAX
        A = (A - RK[42]) & UINT32_MAX

        for i in range(20, 0, -1):
            A, B, C, D = D, A, B, C

            t = _f(B)
            u = _f(D)

            C = rotr32((C - RK[2 * i + 1]) & UINT32_MAX, t) ^ u
            A = rotr32((A - RK[2 * i]) & UINT32_MAX, u) ^ t

        D = (D - RK[1]) & UINT32_MAX
        B = (B - RK[0]) & UINT32_MAX

    # 拼接返回结果
    return (
            A.to_bytes(4, "little")
            + B.to_bytes(4, "little")
            + C.to_bytes(4, "little")
            + D.to_bytes(4, "little")
    )


def _rc6_block_encrypt(data: bytes, key: bytes) -> bytes:
    return _rc6_block_crypt(True, data, key)


def _rc6_block_decrypt(data: bytes, key: bytes) -> bytes:
    return _rc6_block_crypt(False, data, key)


# Rivest Cipher 6 块加密解密
def _rc6_block_crypt(encrypt: bool, data: bytes, key: bytes | list[int]) -> bytes:
    """

    :param data: 16B 块
    :param key: 16B 或 44 个 uint32 子密钥
    :return:
    """
    if len(data) != 16:
        raise ValueError("rc6_block_crypt data must be 128bit")

    if isinstance(key, bytes):
        if len(key) != 16:
            raise ValueError("rc6_block_crypt key must be 128bit")
        RK = _gen_round_keys(key)
    else:
        if len(key) != 44:
            raise ValueError("rc6_block_crypt RK length must be 44")
        RK = key

    return _round_data(encrypt, data, RK)


if __name__ == "__main__":
    # AES 提案测试向量：全 0 密钥 / 全 0 明文
    _data = bytes(16)
    _key = bytes(16)
    _cipher = bytes.fromhex("8FC3A53656B1F778C129DF4E9848A41E")
    print(_rc6_block_encrypt(_data, _key).hex().upper())
    print(_rc6_block_decrypt(_cipher, _key).hex().upper())

    _data = bytes.fromhex("02132435465768798A9BACBDCEDFE0F1")
    _key = bytes.fromhex("0123456789ABCDEF0112233445566778")
    _cipher = bytes.fromhex("524E192F4715C6231F51F6367EA43F18")
    assert _rc6_block_encrypt(_data, _key) == _cipher
    assert _rc6_block_decrypt(_cipher, _key) == _data
