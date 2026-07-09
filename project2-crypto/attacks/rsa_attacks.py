"""
Attacks on *textbook* RSA (no OAEP/PSS padding). These are the classic breaks the
CS161 crypto module studies; each one runs end-to-end and asserts it recovered the
secret without ever factoring the modulus.

  1. Hastad broadcast attack  -- same message m sent to 3 recipients with e=3.
                                 CRT the 3 ciphertexts to get m^3 mod (n1 n2 n3),
                                 which is < that product, so an integer cube root
                                 recovers m exactly. Padding (here: none) is the fix.
  2. Common-modulus attack    -- one modulus n, same m encrypted under two coprime
                                 exponents e1,e2. Bezout u*e1+v*e2 = 1 lets the
                                 attacker combine c1,c2 into m with no private key.
  3. Signature existential    -- textbook signature s=m^d is multiplicatively
     forgery                    homomorphic: sig(m1)*sig(m2) = sig(m1*m2 mod n).
                                 Forge a signature for a message never signed.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from crypto161 import rsa  # noqa: E402


# --------------------------------------------------------------------------- #
# Integer helpers (no floating point -> exact for huge integers).
# --------------------------------------------------------------------------- #
def iroot(n: int, k: int) -> int:
    """Exact integer k-th root of a perfect k-th power (binary search)."""
    if n < 0:
        raise ValueError("negative")
    if n == 0:
        return 0
    lo, hi = 0, 1 << ((n.bit_length() + k - 1) // k + 1)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n:
            lo = mid
        else:
            hi = mid - 1
    return lo


def crt(residues, moduli):
    """Chinese Remainder Theorem for pairwise-coprime moduli."""
    N = 1
    for m in moduli:
        N *= m
    x = 0
    for r, m in zip(residues, moduli):
        Ni = N // m
        x += r * Ni * pow(Ni, -1, m)
    return x % N, N


def egcd(a, b):
    if b == 0:
        return a, 1, 0
    g, x, y = egcd(b, a % b)
    return g, y, x - (a // b) * y


# --------------------------------------------------------------------------- #
# 1. Hastad broadcast (e = 3)
# --------------------------------------------------------------------------- #
def hastad_broadcast_attack():
    e = 3
    m = int.from_bytes(b"flag{rsa_e3_broadcast_is_broken}", "big")
    pubs, cts = [], []
    for _ in range(e):
        pub, _priv = rsa.generate_keypair(bits=1024, e=e)
        pubs.append(pub)
        cts.append(rsa.encrypt_int(pub, m))
    # m^3 mod (n1 n2 n3) == m^3 exactly, since m < min(n_i) => m^3 < product.
    x, _N = crt(cts, [n for n, _ in pubs])
    recovered = iroot(x, e)
    assert recovered == m, "Hastad recovery mismatch"
    return recovered.to_bytes((recovered.bit_length() + 7) // 8, "big")


# --------------------------------------------------------------------------- #
# 2. Common modulus
# --------------------------------------------------------------------------- #
def common_modulus_attack():
    # Shared modulus, two users with coprime public exponents.
    (n, _), priv = rsa.generate_keypair(bits=1024, e=3)
    e1, e2 = 17, 65537
    m = int.from_bytes(b"flag{common_modulus_leaks_plaintext}", "big")
    c1 = pow(m, e1, n)
    c2 = pow(m, e2, n)
    g, u, v = egcd(e1, e2)
    assert g == 1
    # m = c1^u * c2^v (mod n); handle negative exponents via modular inverse.
    def powmod(c, k):
        return pow(c, k, n) if k >= 0 else pow(pow(c, -1, n), -k, n)
    recovered = (powmod(c1, u) * powmod(c2, v)) % n
    assert recovered == m, "common-modulus recovery mismatch"
    return recovered.to_bytes((recovered.bit_length() + 7) // 8, "big")


# --------------------------------------------------------------------------- #
# 3. Existential signature forgery (multiplicative homomorphism)
# --------------------------------------------------------------------------- #
def signature_forgery_attack():
    pub, priv = rsa.generate_keypair(bits=1024, e=65537)
    n, e = pub
    # Attacker gets signatures on two innocuous messages of their choosing...
    m1, m2 = 2, 3
    s1, s2 = rsa.sign_int(priv, m1), rsa.sign_int(priv, m2)
    # ...and forges a signature on m1*m2 = 6, which was NEVER signed.
    target = (m1 * m2) % n
    forged = (s1 * s2) % n
    assert rsa.verify_int(pub, target, forged), "forgery did not verify"
    # And a blind forgery on an arbitrary target message.
    target_msg = int.from_bytes(b"pay attacker $1000000", "big") % n
    r = 5
    blinded = (target_msg * pow(r, e, n)) % n          # blind
    blind_sig = rsa.sign_int(priv, blinded)            # victim signs the blinded value
    forged_msg_sig = (blind_sig * pow(r, -1, n)) % n   # unblind
    assert rsa.verify_int(pub, target_msg, forged_msg_sig), "blind forgery failed"
    return target, forged


def run(report=print):
    report("=== RSA attacks on textbook (unpadded) RSA ===")
    m = hastad_broadcast_attack()
    report(f"[1] Hastad e=3 broadcast   -> recovered {m!r}")
    m = common_modulus_attack()
    report(f"[2] Common-modulus attack  -> recovered {m!r}")
    t, s = signature_forgery_attack()
    report(f"[3] Signature forgery      -> forged valid sig for m=6 (s={hex(s)[:18]}...) "
           f"and blind-forged an arbitrary message")
    report("[PASS] all three textbook-RSA attacks succeeded without the private key/factoring")


if __name__ == "__main__":
    run()
