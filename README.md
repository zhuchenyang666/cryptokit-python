# Cryptokit

对照国家标准 / NIST 的纯 Python 密码学算法库。接口按算法分类导出，内部实现（S 盒、轮函数、移位）不对外暴露，方便继续加算法、加模式。

**不要用于生产环境的密钥保护。** 实现以可读性为主，未做侧信道防护，也未替代经过审计的库（如 `cryptography`）。

## 安装

需要 Python 3.10 及以上（已在 3.10.21 与 3.12.10 上跑通测试）。

```bash
pip install -e .
```

或用 uv（仓库自带 `uv.lock`）：

```bash
uv sync
```

测试用例只在本地维护、不入库。自测时装个 pytest 即可：

```bash
uv pip install pytest
pytest
```

调试单个算法文件（`if __name__ == "__main__"`）时，不要用相对导入。已 `pip install -e .` 之后可以直接运行：

```bash
python src/cryptokit/hash/_sha1.py
```

或：

```bash
python -m cryptokit.hash._sha1
```

## 快速使用

```python
from cryptokit import AESCrypto, Direction, Padding, sha256, SM2Crypto, SM2PairKey

aes = AESCrypto(bytes.fromhex("000102030405060708090A0B0C0D0E0F"))
iv = bytes.fromhex("11223344112233441122334411223344")
ct = aes.cbc(Direction.ENCRYPT, b"hello", iv, Padding.PKCS7)
pt = aes.cbc(Direction.DECRYPT, ct, iv, Padding.PKCS7)

digest = sha256(b"hello")

sm2 = SM2Crypto(SM2PairKey.gen_pair_key())
c = sm2.encrypt(b"hello")
m = sm2.decrypt(c)
```

也可以按子包导入：

```python
from cryptokit.symmetric import AESCrypto, SM4Crypto, Direction, Padding
from cryptokit.hash import sha1, sha256, sm3
from cryptokit.asymmetric import SM2Crypto, SM2PairKey
```

## 公开 API

| 分类 | 名称 | 说明 |
|------|------|------|
| 对称 | `AESCrypto` | AES-128/192/256，分组 16 B |
| 对称 | `SM4Crypto` | 国密 SM4，分组 16 B |
| 对称 | `DESCrypto` | DES，分组 8 B |
| 对称 | `TripleDESCrypto` | 3DES（8/16/24 B 密钥）；`TripleDESCrypto` 为旧名别名 |
| 对称 | `Direction` | `ENCRYPT` / `DECRYPT` |
| 对称 | `Padding` | `NONE` / `PKCS7` / `ZERO` / `ISO7816` |
| 哈希 | `sha1` `sha256` `sha384` `sha512` `sm3` | 一次性摘要，`bytes -> bytes` |
| 非对称 | `SM2Crypto` / `SM2PairKey` | 国密 SM2 加解密（签名接口待补） |

对称算法共用工作模式，签名为：

```text
.ecb(direction, data, padding=PKCS7)
.cbc(direction, data, iv, padding=PKCS7)
.ctr(direction, data, iv, padding=NONE)
.ofb(direction, data, iv, padding=NONE)
.cfb(direction, data, iv, padding=NONE)
```

`direction=Direction.ENCRYPT` 加密，`Direction.DECRYPT` 解密。ECB/CBC 默认 PKCS7；CTR/OFB/CFB 是流模式，默认不填充。

## 目录结构

```text
cryptokit/
  pyproject.toml
  README.md
  src/cryptokit/
    __init__.py              # 对外总入口（只 re-export 公开名）
    _shift.py                # 内部：循环/逻辑移位
    symmetric/
      __init__.py
      crypto.py              # SymCrypto 基类 + 各算法薄封装
      _util.py               # Direction / Padding 与填充实现
      _aes.py / _sm4.py / _des.py / _gf8.py
      _chacha20.py           # 内部实现，暂未导出
    hash/
      __init__.py
      _sha1.py / _sha256.py / _sha384.py / _sha512.py / _sm3.py
      _sha3_256.py / _sha3_384.py / _sha3_512.py   # 内部实现，暂未导出
    asymmetric/
      __init__.py
      _ecc.py                # 曲线域参数
      _sm2.py
  tests/
```

约定：

- 以下划线开头的模块是 **内部实现**，不保证稳定，调用方不要直接 import。
- 对外稳定名只出现在各层 `__init__.py` 的 `__all__` 里。
- 算法文件只负责「密钥扩展 + 单块加解密」；工作模式集中在 `symmetric/crypto.py`。

## 后续怎么扩展

### 新的分组密码（如 IDEA）

1. 新增 `src/cryptokit/symmetric/_idea.py`，提供 `_gen_round_keys` 和 `_idea_block_crypt(direction, data, round_keys)`。
2. 在 `crypto.py` 里仿照 `AESCrypto` 写子类：设置 `block_size`，实现 `_block_crypt(direction, data)`。
3. 在 `symmetric/__init__.py` 和顶层 `__init__.py` 的 `__all__` 里导出。

ECB/CBC/CTR/OFB/CFB 不用再写一遍。

### 新的哈希（如 SHA3）

1. 新增 `src/cryptokit/hash/_sha3.py`，实现 `sha3_256_digest(data: bytes) -> bytes`。
2. 在 `hash/__init__.py` 里 `from ._sha3 import sha3_256_digest as sha3_256`，并加入 `__all__`。
3. 顶层 `__init__.py` 同样 re-export。

### 新的非对称算法（如 RSA）

1. 新增 `src/cryptokit/asymmetric/_rsa.py`。
2. 在 `asymmetric/__init__.py` 导出 `RSA` / `RSAKey`。
3. 需要哈希时用 `from ..hash import sha256`，不要反向依赖对称模块。

### 新的工作模式（如 GCM）

只改 `symmetric/crypto.py` 的 `SymCrypto`，所有子类自动获得。AEAD 需要额外的 nonce / tag 参数时，建议单独方法（如 `gcm`），不要塞进现有 `cbc` 签名。

## 版本与兼容

当前 `0.1.0`。公开类名、模式方法和摘要函数视为稳定；`_aes_block_crypt` 等内部函数随时会改。

支持 Python 3.10 及以上。`symmetric/crypto.py` 里的 `@override` 在 3.10 / 3.11 上退化为原样返回的空装饰器（它只是给类型检查器看的标记，不影响运行）。
