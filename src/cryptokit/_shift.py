UINT8_MAX = 0xFF
UINT16_MAX = 0xFFFF
UINT32_MAX = 0xFFFFFFFF
UINT64_MAX = 0xFFFFFFFFFFFFFFFF


# ------------------------------------------------------------------
# 非循环左移相关 8,16,32,64bit
# ------------------------------------------------------------------
def sl8(x: int, n: int) -> int:
    """ 非循环左移8bit"""
    return (x << n) & UINT8_MAX


def sl16(x: int, n: int) -> int:
    """ 非循环左移16bit"""
    return (x << n) & UINT16_MAX


def sl32(x: int, n: int) -> int:
    """ 非循环左移32bit"""
    return (x << n) & UINT32_MAX


def sl64(x: int, n: int) -> int:
    """ 非循环左移64bit"""
    return (x << n) & UINT64_MAX


# ------------------------------------------------------------------
# 非循环右移相关 8,16,32,64bit
# ------------------------------------------------------------------
def sr8(x: int, n: int) -> int:
    """ 非循环右移8bit"""
    return (x & UINT8_MAX) >> n


def sr16(x: int, n: int) -> int:
    """ 非循环右移16bit"""
    return (x & UINT16_MAX) >> n


def sr32(x: int, n: int) -> int:
    """ 非循环右移32bit"""
    return (x & UINT32_MAX) >> n


def sr64(x: int, n: int) -> int:
    """ 非循环右移64bit"""
    return (x & UINT64_MAX) >> n


# ------------------------------------------------------------------
# 循环左移相关 8,16,32,64bit
# ------------------------------------------------------------------
def rotl8(x: int, n: int) -> int:
    """ 循环左移8bit"""
    n %= 8
    return ((x << n) | (x >> (8 - n))) & UINT8_MAX


def rotl16(x: int, n: int) -> int:
    """ 循环左移16bit"""
    n %= 16
    return ((x << n) | (x >> (16 - n))) & UINT16_MAX


def rotl32(x: int, n: int) -> int:
    """ 循环左移32bit"""
    n %= 32
    return ((x << n) | (x >> (32 - n))) & UINT32_MAX


def rotl64(x: int, n: int) -> int:
    """ 循环左移64bit"""
    n %= 64
    return ((x << n) | (x >> (64 - n))) & UINT64_MAX


# ------------------------------------------------------------------
# 循环右移相关 8,16,32,64bit
# ------------------------------------------------------------------
def rotr8(x: int, n: int) -> int:
    """ 循环右移8bit"""
    n %= 8
    return ((x >> n) | (x << (8 - n))) & UINT8_MAX


def rotr16(x: int, n: int) -> int:
    """ 循环右移16bit"""
    n %= 16
    return ((x >> n) | (x << (16 - n))) & UINT16_MAX


def rotr32(x: int, n: int) -> int:
    """ 循环右移32bit"""
    n %= 32
    return ((x >> n) | (x << (32 - n))) & UINT32_MAX


def rotr64(x: int, n: int) -> int:
    """ 循环右移64bit"""
    n %= 64
    return ((x >> n) | (x << (64 - n))) & UINT64_MAX


if __name__ == '__main__':
    x = 0x12341234AABBCCDDEAAAAAAABBBAADADADADD12341234AABBCCDDEAAAAAAABBBAADADADADD12341234AABBCCDDEAAAAAAABBBAADADADADD12341234AABBCCDDEAAAAAAABBBAADADADADD12341234AABBCCDDEAAAAAAABBBAADADADADD12341234AABBCCDDEAAAAAAABBBAADADADADD12341234AABBCCDDEAAAAAAABBBAADADADADD12341234AABBCCDDEAAAAAAABBBAADADADADD
    y = 0x1234ABCD
    print(f"{x ** 2}")
