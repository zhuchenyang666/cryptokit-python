"""DES 标准常量表（FIPS 46-3 / NIST）。

表中位编号均为 1-based（第 1 位为最高位），使用时需减 1 转为 0-based 下标。
"""

from cryptokit.symmetric._util import Direction

# ---------------------------------------------------------------------------
# 初始置换 IP：64 bit -> 64 bit
# ---------------------------------------------------------------------------
IP = (
    58, 50, 42, 34, 26, 18, 10, 2,
    60, 52, 44, 36, 28, 20, 12, 4,
    62, 54, 46, 38, 30, 22, 14, 6,
    64, 56, 48, 40, 32, 24, 16, 8,
    57, 49, 41, 33, 25, 17, 9, 1,
    59, 51, 43, 35, 27, 19, 11, 3,
    61, 53, 45, 37, 29, 21, 13, 5,
    63, 55, 47, 39, 31, 23, 15, 7,
)

# 末置换 FP（IP 的逆置换）：64 bit -> 64 bit
FP = (
    40, 8, 48, 16, 56, 24, 64, 32,
    39, 7, 47, 15, 55, 23, 63, 31,
    38, 6, 46, 14, 54, 22, 62, 30,
    37, 5, 45, 13, 53, 21, 61, 29,
    36, 4, 44, 12, 52, 20, 60, 28,
    35, 3, 43, 11, 51, 19, 59, 27,
    34, 2, 42, 10, 50, 18, 58, 26,
    33, 1, 41, 9, 49, 17, 57, 25,
)

# ---------------------------------------------------------------------------
# Feistel 轮函数用表
# ---------------------------------------------------------------------------

# 扩展置换 E：32 bit -> 48 bit
E = (
    32, 1, 2, 3, 4, 5,
    4, 5, 6, 7, 8, 9,
    8, 9, 10, 11, 12, 13,
    12, 13, 14, 15, 16, 17,
    16, 17, 18, 19, 20, 21,
    20, 21, 22, 23, 24, 25,
    24, 25, 26, 27, 28, 29,
    28, 29, 30, 31, 32, 1,
)

# P 盒：S 盒输出后的 32 bit 置换
P = (
    16, 7, 20, 21,
    29, 12, 28, 17,
    1, 15, 23, 26,
    5, 18, 31, 10,
    2, 8, 24, 14,
    32, 27, 3, 9,
    19, 13, 30, 6,
    22, 11, 4, 25,
)

# 8 个 S 盒，每个 4 行 × 16 列。
# 6 bit 输入 b1b2b3b4b5b6：行 = b1||b6，列 = b2b3b4b5，输出 4 bit。
S_BOXES = (
    # S1
    (
        (14, 4, 13, 1, 2, 15, 11, 8, 3, 10, 6, 12, 5, 9, 0, 7),
        (0, 15, 7, 4, 14, 2, 13, 1, 10, 6, 12, 11, 9, 5, 3, 8),
        (4, 1, 14, 8, 13, 6, 2, 11, 15, 12, 9, 7, 3, 10, 5, 0),
        (15, 12, 8, 2, 4, 9, 1, 7, 5, 11, 3, 14, 10, 0, 6, 13),
    ),
    # S2
    (
        (15, 1, 8, 14, 6, 11, 3, 4, 9, 7, 2, 13, 12, 0, 5, 10),
        (3, 13, 4, 7, 15, 2, 8, 14, 12, 0, 1, 10, 6, 9, 11, 5),
        (0, 14, 7, 11, 10, 4, 13, 1, 5, 8, 12, 6, 9, 3, 2, 15),
        (13, 8, 10, 1, 3, 15, 4, 2, 11, 6, 7, 12, 0, 5, 14, 9),
    ),
    # S3
    (
        (10, 0, 9, 14, 6, 3, 15, 5, 1, 13, 12, 7, 11, 4, 2, 8),
        (13, 7, 0, 9, 3, 4, 6, 10, 2, 8, 5, 14, 12, 11, 15, 1),
        (13, 6, 4, 9, 8, 15, 3, 0, 11, 1, 2, 12, 5, 10, 14, 7),
        (1, 10, 13, 0, 6, 9, 8, 7, 4, 15, 14, 3, 11, 5, 2, 12),
    ),
    # S4
    (
        (7, 13, 14, 3, 0, 6, 9, 10, 1, 2, 8, 5, 11, 12, 4, 15),
        (13, 8, 11, 5, 6, 15, 0, 3, 4, 7, 2, 12, 1, 10, 14, 9),
        (10, 6, 9, 0, 12, 11, 7, 13, 15, 1, 3, 14, 5, 2, 8, 4),
        (3, 15, 0, 6, 10, 1, 13, 8, 9, 4, 5, 11, 12, 7, 2, 14),
    ),
    # S5
    (
        (2, 12, 4, 1, 7, 10, 11, 6, 8, 5, 3, 15, 13, 0, 14, 9),
        (14, 11, 2, 12, 4, 7, 13, 1, 5, 0, 15, 10, 3, 9, 8, 6),
        (4, 2, 1, 11, 10, 13, 7, 8, 15, 9, 12, 5, 6, 3, 0, 14),
        (11, 8, 12, 7, 1, 14, 2, 13, 6, 15, 0, 9, 10, 4, 5, 3),
    ),
    # S6
    (
        (12, 1, 10, 15, 9, 2, 6, 8, 0, 13, 3, 4, 14, 7, 5, 11),
        (10, 15, 4, 2, 7, 12, 9, 5, 6, 1, 13, 14, 0, 11, 3, 8),
        (9, 14, 15, 5, 2, 8, 12, 3, 7, 0, 4, 10, 1, 13, 11, 6),
        (4, 3, 2, 12, 9, 5, 15, 10, 11, 14, 1, 7, 6, 0, 8, 13),
    ),
    # S7
    (
        (4, 11, 2, 14, 15, 0, 8, 13, 3, 12, 9, 7, 5, 10, 6, 1),
        (13, 0, 11, 7, 4, 9, 1, 10, 14, 3, 5, 12, 2, 15, 8, 6),
        (1, 4, 11, 13, 12, 3, 7, 14, 10, 15, 6, 8, 0, 5, 9, 2),
        (6, 11, 13, 8, 1, 4, 10, 7, 9, 5, 0, 15, 14, 2, 3, 12),
    ),
    # S8
    (
        (13, 2, 8, 4, 6, 15, 11, 1, 10, 9, 3, 14, 5, 0, 12, 7),
        (1, 15, 13, 8, 10, 3, 7, 4, 12, 5, 6, 11, 0, 14, 9, 2),
        (7, 11, 4, 1, 9, 12, 14, 2, 0, 6, 10, 13, 15, 3, 5, 8),
        (2, 1, 14, 7, 4, 10, 8, 13, 15, 12, 9, 0, 3, 5, 6, 11),
    ),
)

# ---------------------------------------------------------------------------
# 密钥扩展
# ---------------------------------------------------------------------------

# 置换选择 1（PC-1）：64 bit 密钥 -> 56 bit（去掉 8 个奇偶校验位）
# 前 28 位为 C0，后 28 位为 D0
PC1 = (
    57, 49, 41, 33, 25, 17, 9,
    1, 58, 50, 42, 34, 26, 18,
    10, 2, 59, 51, 43, 35, 27,
    19, 11, 3, 60, 52, 44, 36,
    63, 55, 47, 39, 31, 23, 15,
    7, 62, 54, 46, 38, 30, 22,
    14, 6, 61, 53, 45, 37, 29,
    21, 13, 5, 28, 20, 12, 4,
)

# 置换选择 2（PC-2）：56 bit (Ci||Di) -> 48 bit 子密钥
PC2 = (
    14, 17, 11, 24, 1, 5,
    3, 28, 15, 6, 21, 10,
    23, 19, 12, 4, 26, 8,
    16, 7, 27, 20, 13, 2,
    41, 52, 31, 37, 47, 55,
    30, 40, 51, 45, 33, 48,
    44, 49, 39, 56, 34, 53,
    46, 42, 50, 36, 29, 32,
)

# 16 轮密钥扩展时，C/D 寄存器每轮的循环左移位数
SHIFT_SCHEDULE = (
    1, 1, 2, 2, 2, 2, 2, 2,
    1, 2, 2, 2, 2, 2, 2, 1,
)


def _get_bit_from_bytes(data: bytes, n: int) -> int:
    """
    从字节串中获取第n个bit位的值，从第1个开始
    :param data:
    :return:
    """
    max_n = len(data) * 8
    if n < 1 or n > max_n:
        raise ValueError("The n bit is out of range!")
    # 计算所在行，列 (这里是索引0开始)
    n_idx = n - 1
    row_idx = n_idx // 8
    col_idx = n_idx % 8
    # 取bit值 ->所在字节->所在比特 (只保留最低位)
    return (data[row_idx] >> (7 - col_idx)) & 0x01


def _to_bits(data: bytes) -> bytes:
    """
    bytes转换为bits
    :param data:
    :return:
    """
    # 逻辑的清晰版本
    # res = bytearray()
    # for i in range(len(data)):
    #     for j in range(8):
    #         res.append(data[i] >> (7 - j) & 0x01)
    # return bytes(res)
    # 简化版本
    return bytes(
        (b >> (7 - j)) & 0x01
        for b in data
        for j in range(8)
    )


def _from_bits(bits: bytes) -> bytes:
    """
    bits转化为bytes（仅仅内部使用，不对外提供）（每个byte只有1bit是1 其余全是0）
    :param bits:
    :return:
    """
    # 逻辑的清晰版本
    # new_data = bytearray()
    # for i in range(0,len(bits),8):
    #     b = 0x00
    #     for j in range(8):
    #         b |= bits[i+j] << (7-j)
    #     new_data.append(b)
    # return bytes(new_data)
    # 简化版本
    return bytes(
        sum(
            bits[i + j] << (7 - j)
            for j in range(8)
        )
        for i in range(0, len(bits), 8)
    )


def _global_permutate(data: bytes, rp: tuple) -> bytes:
    """
    通用置换
    :param data:
    :param rp: 置换数组
    :return: 返回置换后的新数据
    """
    # 必须是8字节倍数
    if len(rp) % 8 != 0:
        raise ValueError("The des replace parameter must be 8Bs!")
    # 先根据rp置换表获取所有的bit（按byte存储）再转（每8个byte合并成1个byte）
    return _from_bits(
        bytes(
            _get_bit_from_bytes(data, b) for b in rp  # 得到所有的bit位
        )  # 转化成bytes
    )  # 封装成最终的结果


def _ip_permutate(data: bytes) -> bytes:
    """
    IP置换 将64位输入数据打乱
    :param data:
    :return:
    """
    if len(data) != 8:
        raise ValueError("The des _ip_permutate  must be 64bit")
    return _global_permutate(data, IP)


def _fp_permutate(data: bytes) -> bytes:
    """
    FP置换 将64位输入数据打乱
    :param data:
    :return:
    """
    if len(data) != 8:
        raise ValueError("The des _fp_permutate  must be 64bit")
    return _global_permutate(data, FP)


def _pc1_permutate(key: bytes) -> bytes:
    """
    pc1置换 将64位主密钥替换成56位密钥
    :param key:
    :return:
    """
    if len(key) != 8:
        raise ValueError("The des _pc1_permutate  must be 64bit")
    return _global_permutate(key, PC1)


def _pc2_permutate(key: bytes) -> bytes:
    """
    PC2置换 将循环左移后的cidi 进行 PC2置换得到子密钥ki
    :param key:
    :return:
    """
    if len(key) != 7:
        raise ValueError("The des _pc1_permutate  must be 56bit")
    return _global_permutate(key, PC2)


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
    return bytes(
        left[i] ^ right[i]
        for i in range(len(left))
    )


def _gen_children_key(key: bytes) -> list[bytes]:
    """
    右64位主密钥 生成k1-k16个子密钥，每个子密钥48位
    加密使用k1~k16 解密使用k16~k1
    :param key:
    :return:
    """

    # PC1 从64位主密钥压缩为Ci,Di各自28位
    CiDi = _pc1_permutate(key)
    children_key = []
    for n in SHIFT_SCHEDULE:
        # 从C0,D0分别循环左移 得到下一轮需要迭代的cidi
        CiDi = _rotl28_56(CiDi, n)
        # 再经过PC2 从56位压缩得到48位Ki子密钥
        Ki = _pc2_permutate(CiDi)
        children_key.append(Ki)

    return children_key


def _round_data(direction: Direction, data: bytes, children_key: list[bytes]) -> bytes:
    """ 16轮次数据迭代

    :param direction:
    :param data:
    :param children_key:
    :return:
    """
    # IP置换得到l0r0 各自 32位
    liri = _ip_permutate(data)
    li, ri = liri[:4], liri[4:8]
    # 16轮 Feistel：
    #   li = ri-1
    #   ri = li-1 xor _f(ri-1, ki)
    for i in range(16):
        child_key = children_key[i] if direction is Direction.ENCRYPT else children_key[15 - i]
        li, ri = ri, _bytes_xor(li, _f(ri, child_key))

    # 第 16 轮后先交换成 R16||L16，再做 FP（加解密都要交换）
    return _fp_permutate(ri + li)


def _gen_triple_children_key(key: bytes) -> list[list[bytes]]:
    """
    由 8/16/24 字节主密钥生成 3 组 DES 子密钥（各 16 个 48bit）。
    8 字节：k1 = k2 = k3（退化为 DES）
    16 字节：k3 = k1
    24 字节：k1、k2、k3 各自独立
    """
    if len(key) != 8 and len(key) != 16 and len(key) != 24:
        raise ValueError("The _tripe_des_block key must be 64bit or 128bit or 192bit")

    children_key1 = _gen_children_key(key[0:8])
    if len(key) == 8:
        # 退化为 des：三组共用同一份子密钥 引用同一个密钥
        return [children_key1, children_key1, children_key1]

    children_key2 = _gen_children_key(key[8:16])
    # 128bit 填充 children_key3 = children_key1
    children_key3 = children_key1 if len(key) == 16 else _gen_children_key(key[16:24])
    return [children_key1, children_key2, children_key3]


def _rotl28_56(data: bytes, n: int) -> bytes:
    """
    循环左移 前28bit 与 后28bit单独处理
    :param data: 
    :param n: 循环左移位数
    :return: 
    """
    # 必须是56bit
    if len(data) != 7:
        raise ValueError("The des shift data must be 56bit")
    # 必须是1或者2
    if n != 1 and n != 2:
        raise ValueError("The des shift n must be 1 or 2")
    # 将byte全部转化为bit更好处理
    bits = _to_bits(data)
    # # 清晰版本
    # left, right = bits[0:28], bits[28:56]
    # return _from_bits(left[n:28] + left[0:n] + right[n:28] + right[0:n])

    # 左28bit处理 0~27 # 右28bit处理 28~55
    return _from_bits(bits[n:28] + bits[0:n] + bits[28 + n:56] + bits[28:n + 28])


def _sbox_permutate(data: bytes) -> bytes:
    """
    输入48位进行SBOX置换成最终的32位结果
    :param data:
    :return:
    """
    if len(data) != 6:
        raise ValueError("The dex _sbox_permutate must be 48bit")
    res = bytearray()
    # 字节转比特处理
    bits = _to_bits(data)
    for i in range(len(S_BOXES)):
        # 每6bit处理一次
        # 对bits的索引
        j = 6 * i
        # 取b0b1b2b3b4b5 <===>j,j+1,j+2,j+3,j+4,j+5
        # b0b5
        row = (bits[j] << 1) | bits[j + 5]
        # b1b2b3b4
        col = (bits[j + 1] << 3) | (bits[j + 2] << 2) | (bits[j + 3] << 1) | bits[j + 4]
        # 高4位
        if i % 2 == 0:
            res.append(S_BOXES[i][row][col] << 4)
        # 高4位 拼接 低4位
        else:
            res[-1] |= S_BOXES[i][row][col]
    return bytes(res)


def _pbox_permutate(data: bytes) -> bytes:
    """
    P盒置换 输入为S盒压缩的32位
    :param data:
    :return:
    """
    if len(data) != 4:
        raise ValueError("The dex _pbox_permutate must be 32bit")
    return _global_permutate(data, P)


def _f(r_32: bytes, child_key: bytes) -> bytes:
    """
    DES核心F轮函数计算
    :param r_32:
    :param child_key:
    :return:
    """
    if len(r_32) != 4 or len(child_key) != 6:
        raise ValueError("The des _f r0_32 must be 32bit and child_key must be 48bit")
    # # 详细过程
    # # r0 扩展 为 48位
    # r_48 = _global_permutate(r0_32, E)
    # # r_48 xor child_key
    # xor_res = _bytes_xor(r_48,child_key)
    # # S盒置换
    # sbox_res = _sbox_permutate(xor_res)
    # # P盒子置换
    # pbox_res = _pbox_permutate(sbox_res)
    # # 返回本轮F轮函数的结果
    # return pbox_res
    # 将r0从32位扩展为48位 => r0_48 xor ki => S盒子置换 => P盒置换
    return (
        _pbox_permutate(
            _sbox_permutate(
                _bytes_xor(_global_permutate(r_32, E), child_key)
            )
        )
    )


def _des_block_encrypt(data: bytes, key: bytes | list[bytes]) -> bytes:
    return _des_block_crypt(Direction.ENCRYPT, data, key)


def _des_block_decrypt(data: bytes, key: bytes | list[bytes]) -> bytes:
    return _des_block_crypt(Direction.DECRYPT, data, key)


def _tripe_des_block_encrypt(data: bytes, key: bytes | list[list[bytes]]) -> bytes:
    return _triple_des_block_crypt(Direction.ENCRYPT, data, key)


def _tripe_des_block_decrypt(data: bytes, key: bytes | list[list[bytes]]) -> bytes:
    return _triple_des_block_crypt(Direction.DECRYPT, data, key)


def _des_block_crypt(direction: Direction, data: bytes, key: bytes | list[bytes]) -> bytes:
    """
    每一块。解密与加密同一套 Feistel，仅子密钥顺序相反（K16..K1）。
    :param direction: Direction.ENCRYPT / Direction.DECRYPT
    :param data:
    :param key:主密钥bytes或者子密钥tuple
    :return:
    """
    # 输入块长度64bit
    if len(data) != 8:
        raise ValueError("The _des_block data must be 64bit")

    # 从主密钥得到k1~k16子密钥
    if isinstance(key, bytes):
        # 主密钥是64bit
        if len(key) != 8:
            raise ValueError("The _des_block mkey must be 64bit")
        children_key = _gen_children_key(key)
    # 已经是k0~k15子密钥
    else:
        # 子密钥16个 每个是56bit 这里简化判断
        if len(key) != 16:
            raise ValueError("The _des_block len(children_key) must be 16")
        children_key = key

    # 数据轮迭代
    return _round_data(direction, data, children_key)


def _triple_des_block_crypt(direction: Direction, data: bytes, key: bytes | list[list[bytes]]) -> bytes:
    """
    每一块。3DES操作
    :param direction: Direction.ENCRYPT / Direction.DECRYPT
    :param data:
    :param key:主密钥bytes，或 _gen_tripe_children_key 得到的 3 组子密钥
    :return:
    """
    # 输入块64bit
    if len(data) != 8:
        raise ValueError("The _tripe_des_block data must be 64bit")

    # 从主密钥展开，或直接复用已生成的 3 组子密钥
    if isinstance(key, bytes):
        triple_children_key = _gen_triple_children_key(key)
    else:
        if len(key) != 3:
            raise ValueError("The _tripe_des_block children_key must be 3")
        if len(key[0]) != 16 or len(key[1]) != 16 or len(key[2]) != 16:
            raise ValueError("The _tripe_des_block len(children_key) must be 16")
        triple_children_key = key

    children_key1, children_key2, children_key3 = triple_children_key

    # 8 字节主密钥三组相同(相同引用)，退化为单次 DES
    if children_key1 is children_key2 is children_key3:
        return _des_block_crypt(direction, data, children_key1)

    if direction is Direction.ENCRYPT:
        children_key1, children_key3 = children_key3, children_key1

    # 执行_des_block 加密解密加密 或者 解密加密解密
    r1 = _des_block_crypt(direction, data, children_key1)
    r2 = _des_block_crypt(direction.inverse(), r1, children_key2)
    r3 = _des_block_crypt(direction, r2, children_key3)

    # 返回最终的结果
    return r3


if __name__ == '__main__':
    # _key = bytes.fromhex("1234567812345678")
    # _data = bytes.fromhex("AABBCCDDAABBCCDD")
    # _ct = _des_block_encrypt(_data, _key)
    # print(_ct.hex().upper())
    # print(_des_block_decrypt(_ct, _key).hex().upper())

    _key = bytes.fromhex("1234567812345678AABBCCDDAABBCCDDABCDABCDABCDABCD")
    _data = bytes.fromhex("AABBCCDDAABBCCDD")
    _ct = _tripe_des_block_encrypt(_data, _key)
    print(_ct.hex().upper())
    print(_tripe_des_block_decrypt(_ct, _key).hex().upper())

    pass
