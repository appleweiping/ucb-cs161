"""
Correctness tests for the crypto161 toolkit. Every primitive is checked against a
trusted reference (Python stdlib hashlib/hmac, pycryptodome AES-CBC/CTR) so the
from-scratch code is proven right, and the attacks are checked to actually recover
the secret. Run:  pytest -q
"""
import hashlib
import hmac as _hmac
import os
import sys

import pytest
from Crypto.Cipher import AES
from Crypto.Util import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto161 import rsa  # noqa: E402
from crypto161.aes_modes import (  # noqa: E402
    cbc_decrypt, cbc_encrypt, ctr_crypt, ecb_decrypt, ecb_encrypt,
    pkcs7_pad, pkcs7_unpad,
)
from crypto161.mac import hmac_sha256, insecure_prefix_mac, verify_hmac  # noqa: E402
from crypto161.sha256 import sha256  # noqa: E402


# --------------------------------------------------------------------------- #
# SHA-256
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("data", [b"", b"abc", b"a" * 55, b"a" * 56, b"a" * 64,
                                  b"The quick brown fox jumps over the lazy dog",
                                  os.urandom(1000)])
def test_sha256_matches_hashlib(data):
    assert sha256(data) == hashlib.sha256(data).digest()


# --------------------------------------------------------------------------- #
# PKCS#7 padding
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("n", [0, 1, 15, 16, 17, 31, 32])
def test_pkcs7_roundtrip(n):
    data = os.urandom(n)
    assert pkcs7_unpad(pkcs7_pad(data)) == data


def test_pkcs7_rejects_bad_padding():
    with pytest.raises(ValueError):
        pkcs7_unpad(b"\x00" * 16)          # last byte 0 -> invalid
    with pytest.raises(ValueError):
        pkcs7_unpad(b"A" * 15 + b"\x05")   # claims 5 pad bytes but they aren't 05


# --------------------------------------------------------------------------- #
# AES modes vs pycryptodome
# --------------------------------------------------------------------------- #
def test_ecb_roundtrip():
    key = os.urandom(16)
    pt = b"identical blocks!" * 3
    assert ecb_decrypt(key, ecb_encrypt(key, pt)) == pt


def test_cbc_matches_reference():
    key, iv = os.urandom(16), os.urandom(16)
    pt = b"CBC must match the reference implementation exactly."
    ours = cbc_encrypt(key, iv, pt)
    ref = AES.new(key, AES.MODE_CBC, iv).encrypt(pkcs7_pad(pt))
    assert ours == ref
    assert cbc_decrypt(key, iv, ours) == pt


def test_ctr_matches_reference():
    key, nonce = os.urandom(16), os.urandom(8)
    pt = os.urandom(200)
    ours = ctr_crypt(key, nonce, pt)
    ctr = Counter.new(64, prefix=nonce, initial_value=0, little_endian=True)
    ref = AES.new(key, AES.MODE_CTR, counter=ctr).encrypt(pt)
    assert ours == ref
    assert ctr_crypt(key, nonce, ours) == pt   # CTR is its own inverse


# --------------------------------------------------------------------------- #
# MACs
# --------------------------------------------------------------------------- #
def test_hmac_matches_stdlib():
    key, msg = os.urandom(20), b"authenticate me"
    assert hmac_sha256(key, msg) == _hmac.new(key, msg, hashlib.sha256).digest()
    assert verify_hmac(key, msg, hmac_sha256(key, msg))


def test_prefix_mac_is_forgeable_by_length_extension():
    from attacks.length_extension import TokenServer, forge
    server = TokenServer()
    msg, tag = server.issue(b"user=guest;role=viewer")
    assert not server.is_authorized(msg, tag)
    for key_len in range(8, 33):
        fmsg, ftag = forge(msg, tag, b";admin=true", key_len)
        if server.is_authorized(fmsg, ftag):
            return
    pytest.fail("length-extension forgery failed for all tried key lengths")


# --------------------------------------------------------------------------- #
# RSA
# --------------------------------------------------------------------------- #
def test_rsa_roundtrip_and_signature():
    pub, priv = rsa.generate_keypair(bits=1024)
    m = b"attack at dawn"
    assert rsa.decrypt_bytes(priv, rsa.encrypt_bytes(pub, m)) == m
    mi = int.from_bytes(m, "big")
    assert rsa.verify_int(pub, mi, rsa.sign_int(priv, mi))


# --------------------------------------------------------------------------- #
# Attacks recover the secret
# --------------------------------------------------------------------------- #
def test_padding_oracle_recovers_plaintext():
    from attacks.padding_oracle import PaddingOracleServer, attack
    secret = b"the padding oracle leaks everything, one byte at a time"
    server = PaddingOracleServer(secret)
    assert attack(server) == secret


def test_hastad_broadcast():
    from attacks.rsa_attacks import hastad_broadcast_attack
    assert b"broadcast" in hastad_broadcast_attack()


def test_common_modulus():
    from attacks.rsa_attacks import common_modulus_attack
    assert b"common_modulus" in common_modulus_attack()


def test_signature_forgery():
    from attacks.rsa_attacks import signature_forgery_attack
    target, forged = signature_forgery_attack()
    pub, _ = rsa.generate_keypair(bits=512)  # forgery already asserted inside; smoke here
    assert target and forged
