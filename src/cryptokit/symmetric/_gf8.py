from cryptokit._shift import rotl8


def _gf_add(a: int, b: int) -> int:
    """ 有限域加法 GF(2^8)

    :param a:
    :param b:
    :return:
    """
    return (a & 0xFF) ^ (b & 0xFF)


def _gf_mul(a: int, b: int) -> int:
    """ 有限域乘法 GF(2^8)

    :param a:
    :param b:
    :return:
    """
    # 有限域约束
    a, b = a & 0xFF, b & 0xFF
    res = 0x00
    # # 分两步编写 清晰逻辑
    # left = bytearray(b'\x00' * 8)
    # for i in range(8):
    #     # 依次得到的是低位->高位
    #     left[i] = a
    #     # 最高位1 需要进行修正
    #     if a & 0x80:
    #         a = (a << 1) ^ 0x11B
    #     else:
    #         a <<= 1
    # for i in range(8):
    #     # 取b最低位 依次是低位->高位
    #     if b & 0x01 == 0x01:
    #         res ^= left[i]
    #     b >>= 1

    # 合并
    for i in range(8):
        # b的低位位1 进行xor运算
        if b & 0x01 == 0x01:
            res ^= a
        # b右移获取下一个低位
        b >>= 1
        # a高位1 需要 xor 0x11B 修正 (固定公式)
        a = (a << 1) ^ 0x11B if a & 0x80 else (a << 1)

    return res


def _gf_inv_mul(a: int) -> int:
    """ 快速幂 参考整数的快速幂

    :param a:
    :return:
    """
    a &= 0xFF
    if a == 0:
        return 0
    res, exp = 1, 254
    while exp:
        if exp & 0x01:
            res = _gf_mul(res, a)
        a = _gf_mul(a, a)
        exp >>= 1
    return res

    # # 常规暴力解法
    # a &= 0xFF
    # if a:
    #     for b in range(1, 256):
    #         if _gf_mul(a, b) == 0x01:
    #             return b
    # return a


def _affine_transform(a: int) -> int:
    """ 仿射变化

    比如已知0x53对于的逆元为0xCA,通过放射变化得到0xED
    等价于从SBOX直接查找0x53 ,即SBOX[0x53] = 0xED
    :param a:
    :return:
    """
    a &= 0xFF
    return (
            a
            ^ rotl8(a, 1)
            ^ rotl8(a, 2)
            ^ rotl8(a, 3)
            ^ rotl8(a, 4)
            ^ 0x63
    )


def _inv_affine_transform(b: int) -> int:
    """逆仿射变化

    :param b:
    :return:
    """
    b &= 0xFF
    return (
            rotl8(b, 1)
            ^ rotl8(b, 3)
            ^ rotl8(b, 6)
            ^ 0x05
    )


