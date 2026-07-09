"""
CBC padding-oracle attack.

The server holds a secret AES-CBC key. It exposes only a *padding oracle*: given a
ciphertext it returns True iff the decrypted plaintext has valid PKCS#7 padding. That one
bit of leakage is enough to recover the *entire plaintext* without the key, one byte at a
time, by abusing how CBC XORs the previous ciphertext block into the plaintext.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from crypto161.aes_modes import BLOCK, cbc_decrypt, cbc_encrypt, pkcs7_unpad  # noqa: E402


class PaddingOracleServer:
    """Secret-key server. The attacker may only call `.has_valid_padding()`."""

    def __init__(self, secret: bytes):
        self._key = os.urandom(16)
        self._iv = os.urandom(16)
        self._ct = cbc_encrypt(self._key, self._iv, secret)
        self.queries = 0

    @property
    def public_ciphertext(self):
        return self._iv, self._ct

    def has_valid_padding(self, iv: bytes, ciphertext: bytes) -> bool:
        self.queries += 1
        try:
            cbc_decrypt(self._key, iv, ciphertext, unpad=True)
            return True
        except ValueError:
            return False


def _xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b))


def recover_block(oracle, prev: bytes, target: bytes) -> bytes:
    """Recover one plaintext block using the oracle and the real previous block."""
    inter = bytearray(BLOCK)  # D_K(target): the block-cipher decryption before the XOR
    for pad in range(1, BLOCK + 1):
        idx = BLOCK - pad
        cprime = bytearray(BLOCK)
        for k in range(pad - 1):                       # fix already-known tail to `pad`
            cprime[BLOCK - 1 - k] = inter[BLOCK - 1 - k] ^ pad
        for guess in range(256):
            cprime[idx] = guess
            if not oracle.has_valid_padding(bytes(cprime), target):
                continue
            if pad == 1:  # guard against a false 0x01 hit that was really longer padding
                probe = bytearray(cprime)
                probe[idx - 1] ^= 0xFF
                if not oracle.has_valid_padding(bytes(probe), target):
                    continue
            inter[idx] = guess ^ pad
            break
        else:
            raise RuntimeError(f"no valid byte found at pad={pad}")
    return _xor(inter, prev)


def attack(oracle) -> bytes:
    iv, ct = oracle.public_ciphertext
    chunks = [iv] + [ct[i:i + BLOCK] for i in range(0, len(ct), BLOCK)]
    plaintext = b""
    for i in range(1, len(chunks)):
        plaintext += recover_block(oracle, chunks[i - 1], chunks[i])
    return pkcs7_unpad(plaintext)


if __name__ == "__main__":
    secret = b"CS161 padding-oracle secret: the key is never needed. flag{cbc_is_not_authenticated}"
    server = PaddingOracleServer(secret)
    print(f"[*] attacker sees only IV+ciphertext ({len(server.public_ciphertext[1])} bytes) "
          f"and a yes/no padding oracle")
    recovered = attack(server)
    print(f"[*] oracle queries used: {server.queries}")
    print(f"[*] recovered plaintext: {recovered!r}")
    assert recovered == secret, "recovery mismatch"
    print("[PASS] full plaintext recovered from the padding oracle, no key")
