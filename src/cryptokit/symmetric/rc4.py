from cryptokit._shift import UINT8_MAX


# Rivest Cipher 4 流加密解密
def _rc4_crypt(data: bytes, key: bytes) -> bytes:
    """

    :param data:长度无限制
    :param key:密钥不为空
    :return:
    """
    if len(key) == 0:
        raise ValueError("_rc4_crypt key could not be empty")

    # 初始化
    S = list(range(256))

    # KSA密钥调度
    j = 0
    for i in range(256):
        j = (j + S[i] + key[i % len(key)]) & UINT8_MAX
        S[i], S[j] = S[j], S[i]

    # PRGA密钥流生成
    i = j = 0
    res = bytearray()

    for b in data:
        i = (i + 1) & UINT8_MAX
        j = (j + S[i]) & UINT8_MAX

        S[i], S[j] = S[j], S[i]

        z = S[(S[i] + S[j]) & UINT8_MAX]

        res.append(b ^ z)

    return bytes(res)


if __name__ == '__main__':
    key = b"Key"
    data = b"Plaintext"

    cipher = _rc4_crypt(b'', key)
    print(cipher.hex().upper())
    # BBF316E8D940AF0AD3

    plain = _rc4_crypt(cipher, key)
