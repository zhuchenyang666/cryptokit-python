from __future__ import annotations
import secrets
from dataclasses import dataclass, field
from cryptokit.hash._sm3 import sm3
from cryptokit.asymmetric._ecc import ECC_PARAMS
class SM2Point:
    # 静态成员变量
    P, A, B, GX, GY, N, H = ECC_PARAMS["sm2"]

    def __init__(self, x: int = 0, y: int = 0, infinity: bool = False):
        self.x = x % self.P
        self.y = y % self.P
        self.infinity = infinity

    def clone(self) -> "SM2Point":
        return SM2Point(self.x, self.y, self.infinity)

    def __repr__(self) -> str:
        if self.infinity:
            return f"SM2Point(∞)"
        return f"SM2Point({self.x:032X},{self.y:032X})"

    def __eq__(self, other: object, /) -> bool:
        """ 仿射点相等：坐标在 F_p 上相同。"""
        # 有效点,x,y坐标全对应相等
        return (
                isinstance(other, SM2Point)
                and self.x == other.x
                and self.y == other.y
                and self.infinity == other.infinity
        )

    def __add__(self, other: object, /) -> "SM2Point":
        """ 点加法，返回新点，不修改 self。O 用 None 表示。 """
        # P + O = P，必须拷贝，否则和 mul 里 double_add 会共用同一对象
        if not isinstance(other, SM2Point):
            raise TypeError("only supported operand type(s) for +: 'ECCPoint' and 'ECCPoint'")

        if self.infinity:
            return other.clone()

        if other.infinity:
            return self.clone()

        x1, y1 = self.x, self.y
        x2, y2 = other.x, other.y

        # P + (-P) = O
        if x1 == x2 and (y1 + y2) % self.P == 0:
            return SM2Point(infinity=True)

        # 两点相等
        if self == other:
            # 斜率 λ = (3x^2 + a) * (2y)^-1 % P
            lam = (3 * self.x * self.x + self.A) * pow(2 * self.y, -1, self.P) % self.P
        else:
            # 斜率 λ = (y2 - y1) * (x2 - x1)^-1 % P
            lam = (y2 - y1) * pow(x2 - x1, -1, self.P) % self.P

        x3 = (lam * lam - x1 - x2) % self.P
        y3 = (lam * (x1 - x3) - y1) % self.P

        return SM2Point(x3, y3)

    def __radd__(self, other: object | None, /) -> "SM2Point":
        """ 点加法 self在右，用于 None + P """
        return self.__add__(other)

    def __mul__(self, k: int, /) -> "SM2Point":
        """ 标量乘法，返回新点，不修改 self。k=0 时为 O。 """
        if not isinstance(k, int):
            raise TypeError("only supported operand type(s) for *: 'ECCPoint' and 'int'")

        if k < 0:
            raise ValueError("k must be non-negative")

        res = SM2_INFINITY.clone()
        point = self.clone()

        while k > 0:
            if k & 1 == 0x01:
                res = res + point
            point.double_add_inplace()
            k >>= 1

        return res

    def __rmul__(self, k: int, /) -> "SM2Point":
        """ 标量乘法 self在右 """
        return self.__mul__(k)

    def double_add_inplace(self):
        """ 原地倍加：P <- 2P """
        if self.infinity:
            return

        # y = 0 时切线竖直，2P = O，不能求 (2y)^-1
        if self.y == 0:
            self.x, self.y, self.infinity = 0, 0, True
            return

        # 斜率 λ = (3x^2 + a) * (2y)^-1 % P
        lam = (3 * self.x * self.x + self.A) * pow(2 * self.y, -1, self.P) % self.P
        x3 = (lam * lam - 2 * self.x) % self.P
        y3 = (lam * (self.x - x3) - self.y) % self.P
        self.x, self.y = x3, y3

    def on_curve(self) -> bool:
        # 无穷远处 视为 有效点
        if self.infinity:
            return True

        # 非无穷远处 恒等式判断
        left = (self.y ** 2) % self.P
        right = (self.x ** 3 + self.A * self.x + self.B) % self.P

        return left == right

    def to_04bytes(self) -> bytes:
        """ 拼接 04||x||y  大端方式"""
        return b'\x04' + self.to_bytes()

    @classmethod
    def from_04bytes(cls, data: bytes) -> "SM2Point":
        """ """
        if len(data) != 65:
            raise ValueError("data length must be 65B")
        if data[0] != 0x04:
            raise ValueError("data must begin with 0x04")
        # 跳过前方的0x04
        return cls.from_bytes(data[1:])

    def to_bytes(self) -> bytes:
        """ 拼接 x||y  大端方式"""
        return self.x.to_bytes(32, "big") + self.y.to_bytes(32, "big")

    @classmethod
    def from_bytes(cls, data: bytes) -> "SM2Point":
        """ """
        if len(data) != 64:
            raise ValueError("data length must be 64B")
        x = int.from_bytes(data[:32], "big")
        y = int.from_bytes(data[32:], "big")
        return SM2Point(x, y)


SM2_G = SM2Point(SM2Point.GX, SM2Point.GY)
SM2_INFINITY = SM2Point(infinity=True)


@dataclass(frozen=True)  # frozen=True 实例字段不可修改
class SM2PairKey:
    # 可传递私钥参数
    private_key: int
    # 公钥参数禁止手动传递
    public_key: SM2Point = field(init=False)

    def __post_init__(self):
        """ 构造参数判断 """
        if not isinstance(self.private_key, int):
            raise TypeError("private_key must be int")
        if not (1 <= self.private_key <= SM2Point.N - 1):
            raise ValueError("private_key must be in [1, N-1]")
        object.__setattr__(self, "public_key", self.private_key * SM2_G)

    @classmethod
    def gen_pair_key(cls) -> SM2PairKey:
        return cls(cls.rand_private_key())

    @classmethod
    def rand_private_key(cls) -> int:
        """ 私钥范围[1,N-1]"""
        return secrets.randbelow(SM2Point.N - 1) + 1


class SM2Crypto:

    def __init__(self, pair_key: SM2PairKey):
        # 能够构造出SM2PairKey 必定 是合法的
        self.pair_key = pair_key

    @classmethod
    def _kdf_sm3(cls, Z: bytes, klen: int) -> bytes:
        if klen < 1:
            raise ValueError("klen must be > 0")

        # 哈希输出字节长度
        v = 32
        # 迭代次数公式n = ⌈klen / v⌉
        n = (klen + v - 1) // v
        # 标准限制：klen_bits < (2^32 - 1) * v_bits
        if klen >= ((1 << 32) - 1) * v:
            raise ValueError("klen too large for 32-bit KDF counter")

        res = bytearray()
        for ct in range(1, n + 1, 1):
            res.extend(sm3(Z + ct.to_bytes(4, "big")))

        # 截断长度 等于 M长度
        return bytes(res[:klen])

    def encrypt(self, M: bytes):
        """公钥加密"""
        if len(M) < 1:
            raise ValueError("plaintext must be non-empty bytes")

        while True:
            # 生成随机数（私钥）
            k = SM2PairKey.rand_private_key()

            # C1 = (k * G)
            C1 = (k * SM2_G).to_bytes()

            # 共享椭圆曲线点 k * PB 为无穷点 换k重试
            shared_point = k * self.pair_key.public_key
            if shared_point.infinity:
                continue
            x2_bytes = shared_point.x.to_bytes(32, "big")
            y2_bytes = shared_point.y.to_bytes(32, "big")

            # Z = x2 || y2；t = KDF(Z, klen)，klen = len(M)
            Z = x2_bytes + y2_bytes
            t = self._kdf_sm3(Z, len(M))
            # t 全 0 时换 k 重试
            if not any(t):
                continue

            # C2 = M ^ t , kdf输出满足 M与t长度相等
            C2 = bytes(M[i] ^ t[i] for i in range(len(M)))

            # C3 = hash(x2||M||y2)
            C3 = sm3(x2_bytes + M + y2_bytes)

            # 拼接 C1 || C3 || C2 或者 C1 || C2 || C3
            return C1 + C3 + C2

        # 理论上语句不会走到这
        return b""

    def decrypt(self, C: bytes):
        """私钥解密"""
        # 与 encrypt 一致：C = C1(64) || C3(32) || C2(>=1)
        if len(C) < 97:
            raise ValueError("ciphertext length must >= 97")
        C1, C3, C2 = C[:64], C[64:96], C[96:]

        # C1在曲线上
        c1_point = SM2Point.from_bytes(C1)
        if not c1_point.on_curve():
            raise RuntimeError("c1_point must in [y² ≡ x³ + a·x + b  (mod p)]")

        # 共享椭圆曲线点
        shared_point = self.pair_key.private_key * c1_point
        if shared_point.infinity:
            raise RuntimeError("shared_point could not be infinity")

        x2_bytes = shared_point.x.to_bytes(32, "big")
        y2_bytes = shared_point.y.to_bytes(32, "big")

        # Z = x2 || y2；t = KDF(Z, klen)，klen = len(C2)
        Z = x2_bytes + y2_bytes
        t = self._kdf_sm3(Z, len(C2))

        # t不能全为0
        if not any(t):
            raise RuntimeError("t count not all be zero")

        # 异或的自反性
        M = bytes(C2[i] ^ t[i] for i in range(len(C2)))

        # 哈希验证防篡改
        if C3 != sm3(x2_bytes + M + y2_bytes):
            raise RuntimeError("hash verified failed")

        # 返回正确的 没有被篡改的 M
        return M

    def sign(self):
        ...

    def verify(self):
        ...


if __name__ == '__main__':
    sm2_util = SM2Crypto(SM2PairKey.gen_pair_key())
    M = b"1"
    C = sm2_util.encrypt(M)
    print(C.hex().upper())
    print(sm2_util.decrypt(C))
