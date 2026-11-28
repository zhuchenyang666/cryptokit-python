from abc import ABC, abstractmethod

try:  # Python 3.12+
    from typing import override
except ImportError:  # Python 3.10 / 3.11：仅类型检查用的标记，运行时原样返回
    def override(func):
        return func

from cryptokit.symmetric._util import Direction, Padding, block_pad, block_unpad
from cryptokit.symmetric._des import (
    _gen_children_key as _gen_des_round_keys,
    _gen_triple_children_key as _gen_triple_des_round_key,
    _des_block_crypt,
    _triple_des_block_crypt,
)
from cryptokit.symmetric._aes import (
    _gen_round_keys as _gen_aes_round_keys,
    _aes_block_crypt,
)
from cryptokit.symmetric._sm4 import (
    _gen_round_keys as _gen_sm4_round_keys,
    _sm4_block_crypt,
)


def _bytes_xor(A: bytes, B: bytes) -> bytes:
    return bytes(A[i] ^ B[i] for i in range(len(A)))


class SymCrypto(ABC):

    def __init__(self, block_size: int):
        self.block_size = block_size

    @abstractmethod
    def _block_crypt(self, direction: Direction, data: bytes) -> bytes:
        ...

    def ecb(self, direction: Direction, data: bytes, padding: Padding = Padding.PKCS7) -> bytes:
        """ ebc默认PKCS7填充"""

        # 加密
        if direction is Direction.ENCRYPT:
            # 先填充
            data = block_pad(data, self.block_size, padding)

            # 填充后 加密前 判断 data 长度
            if len(data) % self.block_size != 0:
                raise ValueError(f"The data must be {self.block_size}Bytes")

            # 得到密文
            return b''.join(
                self._block_crypt(Direction.ENCRYPT, data[offset:offset + self.block_size])
                for offset in range(0, len(data), self.block_size)
            )
        # 解密
        else:
            # 解密前 先判断 data 长度
            if len(data) % self.block_size != 0:
                raise ValueError(f"The data must be {self.block_size}Bytes")

            # 得到原文
            plain = b''.join(
                self._block_crypt(Direction.DECRYPT, data[offset:offset + self.block_size])
                for offset in range(0, len(data), self.block_size)
            )

            # 去填充
            return block_unpad(plain, self.block_size, padding)

    def cbc(self, direction: Direction, data: bytes, iv: bytes, padding: Padding = Padding.PKCS7):
        """ cbc默认PKCS7填充"""
        # 加密
        if direction is Direction.ENCRYPT:
            # iv 长度
            if len(iv) != self.block_size:
                raise ValueError(f"The iv must {self.block_size}B")

            # 填充 + 判断
            data = block_pad(data, self.block_size, padding)
            if len(data) % self.block_size != 0:
                raise ValueError(f"The data must be {self.block_size}Bytes")

            # 最终的加密块
            cipher_blocks = []
            cur_iv = iv

            for offset in range(0, len(data), self.block_size):
                # 明文块
                pi = data[offset:offset + self.block_size]
                # 密文块 # plain_block xor cur_iv 作为加密的输入数据
                ci = self._block_crypt(Direction.ENCRYPT, _bytes_xor(pi, cur_iv))
                # 跟新iv为密文块
                cur_iv = ci

                cipher_blocks.append(ci)

            # 返回结果
            return b''.join(cipher_blocks)

        # 解密
        else:
            # iv 长度
            if len(iv) != self.block_size:
                raise ValueError(f"The iv must {self.block_size}B")
            # data 长度
            if len(data) % self.block_size != 0:
                raise ValueError(f"The data must {self.block_size}Bytes")

            # 最终的明文块
            plain_blocks = []
            cur_iv = iv

            for offset in range(0, len(data), self.block_size):
                # 密文块
                ci = data[offset:offset + self.block_size]
                # 明文块
                pi = _bytes_xor(self._block_crypt(Direction.DECRYPT, ci), cur_iv)
                # 跟新iv为密文块
                cur_iv = ci

                plain_blocks.append(pi)

            # 拼接
            plain = b''.join(plain_blocks)

            # 去填充返回
            return block_unpad(plain, self.block_size, padding)

    def ctr(self, direction: Direction, data: bytes, iv: bytes, padding: Padding = Padding.NONE) -> bytes:
        """ CTR计数器模式 理论不区分加解密 默认不填充 但是会涉及到填充顺序"""

        # iv 长度
        if len(iv) != self.block_size:
            raise ValueError(f"The iv must be {self.block_size}B")

        # 加密前先填充
        if direction is Direction.ENCRYPT:
            data = block_pad(data, self.block_size, padding)

        # 加解密一套逻辑
        cipher_blocks = []
        counter = bytearray(iv)

        for offset in range(0, len(data), self.block_size):
            # ctri = counter
            ctri = counter
            # si = Ek(ctri)
            si = self._block_crypt(Direction.ENCRYPT, ctri)
            # pi
            pi = data[offset:offset + self.block_size]
            # ci 只异或剩余部分 前方不补0
            ci = bytes(si[i] ^ pi[i] for i in range(len(pi)))
            # OpenSSL CRYPTO_ctr128_inc：16 字节按大端整数 +1，2^128 处回绕
            for i in range(self.block_size - 1, -1, -1):
                counter[i] = (counter[i] + 1) & 0xFF
                if counter[i] != 0:
                    break

            cipher_blocks.append(ci)

        cipher = b''.join(cipher_blocks)

        # 解密需要去填充
        if direction is Direction.DECRYPT:
            cipher = block_unpad(cipher, self.block_size, padding)

        # 返回结果集
        return cipher

    def ofb(self, direction: Direction, data: bytes, iv: bytes, padding: Padding = Padding.NONE) -> bytes:
        """ OFB输出反馈模式 理论不区分加解密 默认不填充 但是会涉及到填充顺序"""

        # iv长度
        if len(iv) != self.block_size:
            raise ValueError(f"The iv must be {self.block_size}B")

        # 加密前填充
        if direction is Direction.ENCRYPT:
            data = block_pad(data, self.block_size, padding)

        # 初始化oi
        oi = self._block_crypt(Direction.ENCRYPT, iv)
        cipher_blocks = []

        for offset in range(0, len(data), self.block_size):
            # pi
            pi = data[offset:offset + self.block_size]
            # ci = pi ^ oi
            ci = bytes(pi[i] ^ oi[i] for i in range(len(pi)))
            # oi = Ek(oi)
            oi = self._block_crypt(Direction.ENCRYPT, oi)

            cipher_blocks.append(ci)

        cipher = b''.join(cipher_blocks)

        # 解密需要去填充
        if direction is Direction.DECRYPT:
            cipher = block_unpad(cipher, self.block_size, padding)

        # 返回结果集
        return cipher

    def cfb(self, direction: Direction, data: bytes, iv: bytes, padding: Padding = Padding.NONE) -> bytes:
        """ CFB密文反馈模式  默认不填充 但是会涉及到填充顺序"""

        # iv长度
        if len(iv) != self.block_size:
            raise ValueError(f"The iv must be {self.block_size}B")

        # 加密
        if direction is Direction.ENCRYPT:
            data = block_pad(data, self.block_size, padding)

            # 初始化oi
            oi = self._block_crypt(Direction.ENCRYPT, iv)
            cipher_blocks = []

            for offset in range(0, len(data), self.block_size):
                # pi
                pi = data[offset:offset + self.block_size]
                # ci = pi ^ oi
                ci = _bytes_xor(pi, oi)
                # oi = Ek(ci)
                oi = self._block_crypt(Direction.ENCRYPT, ci)

                cipher_blocks.append(ci)

            # 拼接返回
            return b''.join(cipher_blocks)

        # 解密
        else:
            # 初始化oi
            oi = self._block_crypt(Direction.ENCRYPT, iv)
            cipher_blocks = []

            for offset in range(0, len(data), self.block_size):
                # ci
                ci = data[offset:offset + self.block_size]
                # pi = ci ^ oi
                pi = _bytes_xor(ci, oi)
                # oi = Ek(ci)
                oi = self._block_crypt(Direction.ENCRYPT, ci)

                cipher_blocks.append(pi)

            cipher = b"".join(cipher_blocks)

            return block_unpad(cipher, self.block_size, padding)


class AESCrypto(SymCrypto):
    def __init__(self, mKey: bytes):
        super().__init__(16)
        self._round_keys = _gen_aes_round_keys(mKey)

    def update_key(self, mKey: bytes):
        self._round_keys = _gen_aes_round_keys(mKey)

    @override
    def _block_crypt(self, direction: Direction, data: bytes) -> bytes:
        return _aes_block_crypt(direction, data, self._round_keys)


class SM4Crypto(SymCrypto):
    def __init__(self, key: bytes):
        super().__init__(16)
        self._round_keys = _gen_sm4_round_keys(key)

    def update_key(self, key: bytes):
        self._round_keys = _gen_sm4_round_keys(key)

    def _block_crypt(self, direction: Direction, data: bytes) -> bytes:
        return _sm4_block_crypt(direction, data, self._round_keys)


class DESCrypto(SymCrypto):
    def __init__(self, key: bytes):
        super().__init__(8)
        self._round_keys = _gen_des_round_keys(key)

    def update_key(self, key: bytes):
        self._round_keys = _gen_des_round_keys(key)

    def _block_crypt(self, direction: Direction, data: bytes) -> bytes:
        return _des_block_crypt(direction, data, self._round_keys)


class TripleDESCrypto(SymCrypto):
    def __init__(self, key: bytes):
        super().__init__(8)
        self._round_keys = _gen_triple_des_round_key(key)

    def update_key(self, key: bytes):
        self._round_keys = _gen_triple_des_round_key(key)

    def _block_crypt(self, direction: Direction, data: bytes) -> bytes:
        return _triple_des_block_crypt(direction, data, self._round_keys)


def _aes_test():
    # 测试数据
    _data = bytes.fromhex("00112233445566778899AABBCCDDEEFF 00112233445566778899AABBCCDDEEFF")
    _key = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    _iv = bytes.fromhex("11223344 11223344 11223344 11223344")

    # 69C4E0D86A7B0430D8CDB78070B4C55A69C4E0D86A7B0430D8CDB78070B4C55A ecb
    _cipher_ecb = bytes.fromhex("69C4E0D86A7B0430D8CDB78070B4C55A69C4E0D86A7B0430D8CDB78070B4C55A")
    # BDFE8DCDA7ACF18BF34504FF6AABF1593A33C8D133301E23665680C7F4FDDF4C cbc
    _cipher_cbc = bytes.fromhex("BDFE8DCDA7ACF18BF34504FF6AABF1593A33C8D133301E23665680C7F4FDDF4C")
    # 956AAD505AE396BFC668D3A51A4185C4F0351847CA2C29ABF7EC3102D07151AA ctr
    _cipher_ctr = bytes.fromhex("956AAD505AE396BFC668D3A51A4185C4F0351847CA2C29ABF7EC3102D07151AA")
    # 956AAD505AE396BFC668D3A51A4185C48A9DA16C5092AE78FFBEBC6FBE956171 ctr
    _cipher_ofb = bytes.fromhex("956AAD505AE396BFC668D3A51A4185C48A9DA16C5092AE78FFBEBC6FBE956171")
    # 956AAD505AE396BFC668D3A51A4185C49B87B9FC16BC16139FF00F2912365D42 ctr
    _cipher_cfb = bytes.fromhex("956AAD505AE396BFC668D3A51A4185C49B87B9FC16BC16139FF00F2912365D42")

    aes_crypto = AESCrypto(_key)

    print(aes_crypto.ecb(Direction.DECRYPT, _cipher_ecb, Padding.NONE).hex().upper())
    print(aes_crypto.cbc(Direction.DECRYPT, _cipher_cbc, _iv, Padding.NONE).hex().upper())
    print(aes_crypto.ctr(Direction.DECRYPT, _cipher_ctr, _iv).hex().upper())
    print(aes_crypto.ofb(Direction.DECRYPT, _cipher_ofb, _iv).hex().upper())
    print(aes_crypto.cfb(Direction.DECRYPT, _cipher_cfb, _iv).hex().upper())


def _sm4_test():
    # 测试数据
    _data = bytes.fromhex("00112233445566778899AABBCCDDEEFF 00112233445566778899AABBCCDDEEFF")
    _key = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    _iv = bytes.fromhex("11223344 11223344 11223344 11223344")

    sm4_crypto = SM4Crypto(_key)

    # print(sm4_crypto.ecb(Direction.ENCRYPT, _data, Padding.NONE).hex().upper())
    # print(sm4_crypto.cbc(Direction.ENCRYPT, _data, _iv, Padding.NONE).hex().upper())
    # print(sm4_crypto.ctr(Direction.ENCRYPT, _data, _iv).hex().upper())
    # print(sm4_crypto.ofb(Direction.ENCRYPT, _data, _iv).hex().upper())
    # print(sm4_crypto.cfb(Direction.ENCRYPT, _data, _iv).hex().upper())

    # 74C046048161BBF3D4CEFF33D3F429BE74C046048161BBF3D4CEFF33D3F429BE ecb
    _cipher_ecb = bytes.fromhex("74C046048161BBF3D4CEFF33D3F429BE74C046048161BBF3D4CEFF33D3F429BE")
    # 7F1902D48816B0F459B6F1A76B3FF0AB9547896738121957721EC923EFB662AC cbc
    _cipher_cbc = bytes.fromhex("7F1902D48816B0F459B6F1A76B3FF0AB9547896738121957721EC923EFB662AC")
    # 9AFA2D2D9CAD2EE6655D1892D67DFB2987252DC5D70B8100A6F7412FCCBC5FAC ctr
    _cipher_ctr = bytes.fromhex("9AFA2D2D9CAD2EE6655D1892D67DFB2987252DC5D70B8100A6F7412FCCBC5FAC")
    # 9AFA2D2D9CAD2EE6655D1892D67DFB29E835384F6F770518B6CFFBDDB86640D3 ctr
    _cipher_ofb = bytes.fromhex("9AFA2D2D9CAD2EE6655D1892D67DFB29E835384F6F770518B6CFFBDDB86640D3")
    # 9AFA2D2D9CAD2EE6655D1892D67DFB292AE428C2B5B3981A23B30D3BA6E271CB ctr
    _cipher_cfb = bytes.fromhex("9AFA2D2D9CAD2EE6655D1892D67DFB292AE428C2B5B3981A23B30D3BA6E271CB")

    print(sm4_crypto.ecb(Direction.DECRYPT, _cipher_ecb, Padding.NONE).hex().upper())
    print(sm4_crypto.cbc(Direction.DECRYPT, _cipher_cbc, _iv, Padding.NONE).hex().upper())
    print(sm4_crypto.ctr(Direction.DECRYPT, _cipher_ctr, _iv).hex().upper())
    print(sm4_crypto.ofb(Direction.DECRYPT, _cipher_ofb, _iv).hex().upper())
    print(sm4_crypto.cfb(Direction.DECRYPT, _cipher_cfb, _iv).hex().upper())


def _3des_test():
    # 测试数据
    _data = bytes.fromhex("00112233445566778899AABBCCDDEEFF 00112233445566778899AABBCCDDEEFF")
    _key = bytes.fromhex("000102030405060708090A0B0C0D0E0F")
    _iv = bytes.fromhex("11223344 11223344")

    tdes_crypto = TripleDESCrypto(_key)

    # print(tdes_crypto.ecb(Direction.ENCRYPT, _data, Padding.NONE).hex().upper())
    # print(tdes_crypto.cbc(Direction.ENCRYPT, _data, _iv, Padding.NONE).hex().upper())
    # print(tdes_crypto.ctr(Direction.ENCRYPT, _data, _iv).hex().upper())
    # print(tdes_crypto.ofb(Direction.ENCRYPT, _data, _iv).hex().upper())
    # print(tdes_crypto.cfb(Direction.ENCRYPT, _data, _iv).hex().upper())

    # D117BD6373549FAA2CA972DFFA10114DD117BD6373549FAA2CA972DFFA10114D ecb
    _cipher_ecb = bytes.fromhex("D117BD6373549FAA2CA972DFFA10114DD117BD6373549FAA2CA972DFFA10114D")
    # F95520963D588AFD530AC2CA511B91487202B95A77AFE4829BF22267370C8FF9 cbc
    _cipher_cbc = bytes.fromhex("F95520963D588AFD530AC2CA511B91487202B95A77AFE4829BF22267370C8FF9")
    # 847E60BD909934373B6696E11858E4472079B0F801E7ED284C4DD4120D4ACEC3 ctr
    _cipher_ctr = bytes.fromhex("847E60BD909934373B6696E11858E4472079B0F801E7ED284C4DD4120D4ACEC3")
    # 847E60BD90993437EAD6490C557013A233170E6D337EB4149D4D5E3B81EA52EF ctr
    _cipher_ofb = bytes.fromhex("847E60BD90993437EAD6490C557013A233170E6D337EB4149D4D5E3B81EA52EF")
    # 847E60BD90993437FE79504C07921EA30077611808E8CDD5DBB818FC65875FAF ctr
    _cipher_cfb = bytes.fromhex("847E60BD90993437FE79504C07921EA30077611808E8CDD5DBB818FC65875FAF")

    print(tdes_crypto.ecb(Direction.DECRYPT, _cipher_ecb, Padding.NONE).hex().upper())
    print(tdes_crypto.cbc(Direction.DECRYPT, _cipher_cbc, _iv, Padding.NONE).hex().upper())
    print(tdes_crypto.ctr(Direction.DECRYPT, _cipher_ctr, _iv).hex().upper())
    print(tdes_crypto.ofb(Direction.DECRYPT, _cipher_ofb, _iv).hex().upper())
    print(tdes_crypto.cfb(Direction.DECRYPT, _cipher_cfb, _iv).hex().upper())


if __name__ == '__main__':
    _aes_test()
    # _sm4_test()
    # _3des_test()
    pass
