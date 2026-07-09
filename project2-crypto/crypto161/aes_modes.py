"""
Block-cipher modes built by hand on top of the AES *block* primitive.

We use pycryptodome only for the raw 16-byte AES permutation (ECB of a single block);
ECB-over-data, CBC, PKCS#7 padding, and CTR are implemented here so the mode behaviour
(and its weaknesses) is explicit and inspectable.
"""
from Crypto.Cipher import AES

BLOCK = 16


# --------------------------------------------------------------------------- #
# PKCS#7 padding
# --------------------------------------------------------------------------- #
def pkcs7_pad(data: bytes, block: int = BLOCK) -> bytes:
    n = block - (len(data) % block)
    return data + bytes([n]) * n


def pkcs7_unpad(data: bytes, block: int = BLOCK) -> bytes:
    if len(data) == 0 or len(data) % block != 0:
        raise ValueError("bad ciphertext length")
    n = data[-1]
    if n < 1 or n > block:
        raise ValueError("bad padding")
    if data[-n:] != bytes([n]) * n:
        raise ValueError("bad padding")
    return data[:-n]


# --------------------------------------------------------------------------- #
# Raw single-block AES permutation
# --------------------------------------------------------------------------- #
def _aes_encrypt_block(key: bytes, block: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).encrypt(block)


def _aes_decrypt_block(key: bytes, block: bytes) -> bytes:
    return AES.new(key, AES.MODE_ECB).decrypt(block)


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def blocks(data: bytes, block: int = BLOCK):
    for i in range(0, len(data), block):
        yield data[i:i + block]


# --------------------------------------------------------------------------- #
# ECB (insecure: identical plaintext blocks -> identical ciphertext blocks)
# --------------------------------------------------------------------------- #
def ecb_encrypt(key: bytes, plaintext: bytes) -> bytes:
    return b"".join(_aes_encrypt_block(key, b) for b in blocks(pkcs7_pad(plaintext)))


def ecb_decrypt(key: bytes, ciphertext: bytes) -> bytes:
    return pkcs7_unpad(b"".join(_aes_decrypt_block(key, b) for b in blocks(ciphertext)))


# --------------------------------------------------------------------------- #
# CBC
# --------------------------------------------------------------------------- #
def cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    out = b""
    prev = iv
    for block in blocks(pkcs7_pad(plaintext)):
        ct = _aes_encrypt_block(key, _xor(block, prev))
        out += ct
        prev = ct
    return out


def cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes, unpad: bool = True) -> bytes:
    out = b""
    prev = iv
    for ct in blocks(ciphertext):
        out += _xor(_aes_decrypt_block(key, ct), prev)
        prev = ct
    return pkcs7_unpad(out) if unpad else out


# --------------------------------------------------------------------------- #
# CTR (a stream mode; nonce||counter -> keystream)
# --------------------------------------------------------------------------- #
def ctr_crypt(key: bytes, nonce: bytes, data: bytes) -> bytes:
    assert len(nonce) == 8
    out = bytearray()
    counter = 0
    for i, block in enumerate(blocks(data)):
        ks = _aes_encrypt_block(key, nonce + counter.to_bytes(8, "little"))
        out += _xor(block, ks[:len(block)])
        counter += 1
    return bytes(out)
