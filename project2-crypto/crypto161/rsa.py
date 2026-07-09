"""
Textbook RSA: key generation, encrypt/decrypt, sign/verify. "Textbook" = deterministic,
no OAEP/PSS padding, so it is deliberately malleable and attackable — exactly what the
crypto module studies (see attacks/rsa_attacks.py for small-e and common-modulus breaks).
"""
import secrets
from math import gcd


def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    for p in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _gen_prime(bits: int) -> int:
    while True:
        cand = secrets.randbits(bits) | (1 << (bits - 1)) | 1
        if _is_probable_prime(cand):
            return cand


def generate_keypair(bits: int = 1024, e: int = 65537):
    """Return (public=(n, e), private=(n, d))."""
    half = bits // 2
    while True:
        p, q = _gen_prime(half), _gen_prime(half)
        if p == q:
            continue
        n = p * q
        phi = (p - 1) * (q - 1)
        if gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            return (n, e), (n, d)


def encrypt_int(pub, m: int) -> int:
    n, e = pub
    return pow(m, e, n)


def decrypt_int(priv, c: int) -> int:
    n, d = priv
    return pow(c, d, n)


def _i2b(x: int) -> bytes:
    return x.to_bytes((x.bit_length() + 7) // 8 or 1, "big")


def encrypt_bytes(pub, m: bytes) -> int:
    return encrypt_int(pub, int.from_bytes(m, "big"))


def decrypt_bytes(priv, c: int) -> bytes:
    return _i2b(decrypt_int(priv, c))


def sign_int(priv, m: int) -> int:
    """Textbook signature s = m^d mod n (no hashing/padding => existentially forgeable)."""
    return decrypt_int(priv, m)


def verify_int(pub, m: int, s: int) -> bool:
    return encrypt_int(pub, s) == m % pub[0]
