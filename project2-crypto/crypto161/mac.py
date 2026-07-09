"""
Message authentication codes.

  * hmac_sha256      -- the correct construction (nested keyed hash).
  * insecure_prefix_mac -- MAC = SHA256(key || msg). Looks reasonable, but is forgeable
                           by a length-extension attack (see attacks/length_extension.py)
                           because SHA-256 leaks its full internal state as the digest.
"""
import hashlib

from .sha256 import sha256

_BLOCK = 64


def insecure_prefix_mac(key: bytes, msg: bytes) -> bytes:
    """BROKEN keyed MAC: t = H(key || msg). Do not use — vulnerable to length extension."""
    return sha256(key + msg)


def hmac_sha256(key: bytes, msg: bytes) -> bytes:
    """Correct HMAC (RFC 2104): H((k^opad) || H((k^ipad) || msg))."""
    if len(key) > _BLOCK:
        key = sha256(key)
    key = key.ljust(_BLOCK, b"\x00")
    ipad = bytes(b ^ 0x36 for b in key)
    opad = bytes(b ^ 0x5c for b in key)
    return sha256(opad + sha256(ipad + msg))


def _constant_time_eq(a: bytes, b: bytes) -> bool:
    if len(a) != len(b):
        return False
    r = 0
    for x, y in zip(a, b):
        r |= x ^ y
    return r == 0


def verify_hmac(key: bytes, msg: bytes, tag: bytes) -> bool:
    return _constant_time_eq(hmac_sha256(key, msg), tag)


# Sanity: our from-scratch HMAC matches the stdlib.
def _selfcheck():
    import hmac as _h
    k, m = b"key", b"The quick brown fox"
    assert hmac_sha256(k, m) == _h.new(k, m, hashlib.sha256).digest()


_selfcheck()
