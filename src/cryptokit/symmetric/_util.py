from enum import Enum


class Padding(str, Enum):
    NONE = "NONE"
    PKCS7 = "PKCS7"
    ZERO = "ZERO"
    ISO7816 = "ISO7816"


class Direction(str, Enum):
    ENCRYPT = "encrypt"
    DECRYPT = "decrypt"

    def inverse(self) -> "Direction":
        return Direction.DECRYPT if self is Direction.ENCRYPT else Direction.ENCRYPT


def _pkcs7_pad(data: bytes, block_size: int) -> bytes:
    """ _pkcs7_pad

    :param data:
    :param block_size:
    :return:
    """
    if not 1 <= block_size <= 255:
        raise ValueError("The _pkcs7_pad block_size must in [1,255]")

    # pkcs7填充 len(data) % block_size 填充 block_size个block_size
    pad_len = block_size - len(data) % block_size

    # 填充pad_len个pad_len
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data: bytes, block_size: int) -> bytes:
    """ _pkcs7_unpad

    :param data:
    :param block_size:
    :return:
    """
    if not 1 <= block_size <= 255:
        raise ValueError("The _pkcs7_unpad block_size must in [1,255]")

    # 必须整除 且不能为0
    data_size = len(data)
    if data_size == 0 or data_size % block_size != 0:
        raise ValueError("The _pkcs7_unpad data_size is invalid")

    # 获取最后一位pad_len
    pad_len = data[-1]

    # pad_len 范围 [1,block_size]
    if not 1 <= pad_len <= block_size:
        raise ValueError("The _pkcs7_unpad pad_len must in [1,block_size]")

    # 末尾必须为pad_len 个 padlen
    if data[-pad_len:] != bytes([pad_len]) * pad_len:
        raise ValueError("The _pkcs7_unpad rear must pad_len's pad_len")

    # 截取
    return data[:-pad_len]


def _zero_pad(data: bytes, block_size: int) -> bytes:
    """ _zero_pad

    :param data:
    :param block_size:
    :return:
    """
    # block_size 范围 > 0
    if block_size <= 0:
        raise ValueError("The _zero_pad block_size must > 0")

    # zero填充 len(data) % block_size == 0 的时候不填充
    r = len(data) % block_size
    pad_len = 0 if r == 0 else block_size - r

    # 等价 pad_len = (block_size - len(data) % block_size) % block_size

    # 填充pad_len个0x00
    return data + bytes([0] * pad_len)


def _zero_unpad(data: bytes, block_size: int) -> bytes:
    """ _zero_uppad

    :param data:
    :param block_size:
    :return:
    """
    # block_size 范围 > 0
    if block_size <= 0:
        raise ValueError("The _zero_unpad block_size must > 0")

    # 必须整除
    data_size = len(data)
    if data_size % block_size != 0:
        raise ValueError("The _zero_unpad data_size is invalid")

    # 截取
    i = data_size - 1
    while i >= 0 and data[i] == 0x00:
        i -= 1
    return data[:i + 1]


def _iso7816_pad(data: bytes, block_size: int) -> bytes:
    """ _iso7816_pad

    :param data:
    :param block_size:
    :return:
    """
    # block_size 范围 > 0
    if block_size <= 0:
        raise ValueError("The _iso7816_pad block_size must > 0")

    # 范围 [1,block_size]
    pad_len = block_size - len(data) % block_size

    # 返回结果
    return data + b'\x80' + bytes([0x00] * (pad_len - 1))


def _iso7816_uppad(data: bytes, block_size: int) -> bytes:
    """ _iso7816_uppad

    :param data:
    :param block_size:
    :return:
    """
    # block_size 范围 > 0
    if block_size <= 0:
        raise ValueError("The _iso7816_uppad block_size must > 0")

    # 必须整除
    data_size = len(data)
    if data_size % block_size != 0:
        raise ValueError("The _iso7816_uppad data_size is invalid")

    # 从后往前找到第一个0x80 且遍历过程中必须全是0x00 统计0x00个数
    i, zero_count = data_size - 1, 0
    while i >= 0 and data[i] != 0x80:
        if data[i] != 0x00:
            raise ValueError("The _iso7816_uppad data is invalid")
        zero_count += 1
        # 0x00 最多是block_size - 1
        if zero_count >= block_size:
            raise ValueError("The _iso7816_unpad data is invalid")
        i -= 1

    # 无0x80 非法
    if i == -1:
        raise ValueError("The _iso7816_uppad data is invalid")

    # 截断
    return data[:i]


def block_pad(data: bytes, block_size: int, padding: Padding) -> bytes:
    """

    :param data:
    :param block_size:
    :param padding:
    :return:
    """
    if padding is Padding.NONE:
        return data
    if padding is Padding.PKCS7:
        return _pkcs7_pad(data, block_size)
    if padding is Padding.ISO7816:
        return _iso7816_pad(data, block_size)
    if padding is Padding.ZERO:
        return _zero_pad(data, block_size)
    raise ValueError("The padding must be a Padding member")


def block_unpad(data: bytes, block_size: int, padding: Padding) -> bytes:
    """

    :param data:
    :param block_size:
    :param padding:
    :return:
    """
    if padding is Padding.NONE:
        return data
    if padding is Padding.PKCS7:
        return _pkcs7_unpad(data, block_size)
    if padding is Padding.ISO7816:
        return _iso7816_uppad(data, block_size)
    if padding is Padding.ZERO:
        return _zero_unpad(data, block_size)
    raise ValueError("The padding must be a Padding member")


