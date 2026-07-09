#!/usr/bin/env python3
"""
Computational checks backing the quantitative homework answers, so the written
solutions are grounded in a real run rather than hand-waving. Output is captured to
results/homeworks/verify.txt.

    python verify_hw.py
"""
import hashlib
import os
import secrets
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
# reuse the from-scratch primitives from Project 2
sys.path.insert(0, os.path.join(HERE, "..", "project2-crypto"))
from crypto161.aes_modes import cbc_encrypt, ecb_encrypt  # noqa: E402

OUT = []


def log(s=""):
    OUT.append(s)
    print(s)


# --------------------------------------------------------------------------- #
# HW: Diffie-Hellman key exchange (both parties agree; passive attacker cannot)
# --------------------------------------------------------------------------- #
def dh_check():
    # 1536-bit MODP group 5 prime (RFC 3526), generator 2.
    p = int("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
            "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
            "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
            "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
            "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
            "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
            "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
            "670C354E4ABC9804F1746C08CA237327FFFFFFFFFFFFFFFF", 16)
    g = 2
    a = secrets.randbelow(p - 2) + 1
    b = secrets.randbelow(p - 2) + 1
    A, B = pow(g, a, p), pow(g, b, p)          # sent in the clear
    alice = pow(B, a, p)
    bob = pow(A, b, p)
    log("[DH] 1536-bit group; Alice and Bob derive equal shared secret: "
        f"{alice == bob}")
    # A passive attacker sees only p, g, A, B — computing the secret is the DLP.
    log(f"[DH] eavesdropper has (A,B) but recovering g^ab needs a discrete log (hard). "
        f"shared secret has {alice.bit_length()} bits")
    return alice == bob


# --------------------------------------------------------------------------- #
# HW: block cipher modes — ECB leaks structure, CBC/randomized-IV does not
# --------------------------------------------------------------------------- #
def ecb_vs_cbc_check():
    key = os.urandom(16)
    plaintext = b"YELLOW SUBMARINE" * 8   # 8 identical 16-byte blocks
    ecb = ecb_encrypt(key, plaintext)
    cbc = cbc_encrypt(key, os.urandom(16), plaintext)
    ecb_blocks = [ecb[i:i + 16] for i in range(0, len(ecb), 16)]
    cbc_blocks = [cbc[i:i + 16] for i in range(0, len(cbc), 16)]
    ecb_unique = len(set(ecb_blocks))
    cbc_unique = len(set(cbc_blocks))
    log(f"[MODES] 8 identical plaintext blocks -> ECB distinct ciphertext blocks: "
        f"{ecb_unique} (leaks equality!), CBC distinct: {cbc_unique}")
    return ecb_unique < cbc_unique


# --------------------------------------------------------------------------- #
# HW: one-time-pad key reuse (two-time pad) leaks plaintext XOR
# --------------------------------------------------------------------------- #
def otp_reuse_check():
    key = os.urandom(32)
    p1 = b"attack at dawn tomorrow at six!!"
    p2 = b"retreat now, the plan is blown..".ljust(len(p1), b" ")[:len(p1)]
    c1 = bytes(x ^ y for x, y in zip(p1, key))
    c2 = bytes(x ^ y for x, y in zip(p2, key))
    # Attacker XORs the two ciphertexts; key cancels, leaving p1 XOR p2.
    leaked = bytes(x ^ y for x, y in zip(c1, c2))
    expected = bytes(x ^ y for x, y in zip(p1, p2))
    log(f"[OTP] c1 XOR c2 == p1 XOR p2 (key cancels): {leaked == expected}")
    return leaked == expected


# --------------------------------------------------------------------------- #
# HW: birthday bound — a collision in an n-bit hash appears around 2^(n/2) draws
# --------------------------------------------------------------------------- #
def birthday_check(nbits=32):
    seen = {}
    i = 0
    while True:
        i += 1
        d = hashlib.sha256(i.to_bytes(8, "big")).digest()
        h = int.from_bytes(d, "big") & ((1 << nbits) - 1)   # truncate to n bits
        if h in seen:
            break
        seen[h] = i
    import math
    expected = math.sqrt(math.pi / 2) * (2 ** (nbits / 2))
    ratio = i / expected
    log(f"[BIRTHDAY] {nbits}-bit truncated hash: collision after {i} draws; "
        f"theory ~{expected:.0f} (ratio {ratio:.2f}, within a small factor)")
    return 0.2 < ratio < 5.0


# --------------------------------------------------------------------------- #
# HW: TCP sequence-number guessing / off-path injection difficulty
# --------------------------------------------------------------------------- #
def tcp_seq_check():
    # An off-path attacker must guess a 32-bit ISN to inject into a connection.
    space = 2 ** 32
    # If the attacker can send P spoofed packets, success prob ~ P / 2^32.
    for pkts in (1, 1_000_000, 100_000_000):
        prob = pkts / space
        log(f"[TCP] {pkts:>12,} spoofed pkts -> P(correct 32-bit seq) = {prob:.2e}")
    log("[TCP] => off-path blind injection is infeasible with random ISNs; "
        "on-path (sees the seq) trivially injects.")
    return True


def main():
    log("=" * 64)
    log("CS161 homework quantitative checks")
    log("=" * 64)
    results = {
        "diffie-hellman agreement": dh_check(),
        "ECB leaks / CBC hides block structure": ecb_vs_cbc_check(),
        "OTP key-reuse leaks plaintext XOR": otp_reuse_check(),
        "birthday bound ~2^(n/2)": birthday_check(),
        "TCP ISN guessing infeasible": tcp_seq_check(),
    }
    log("")
    log("-" * 64)
    for name, ok in results.items():
        log(f"  [{'PASS' if ok else 'FAIL'}] {name}")
    allok = all(results.values())
    log("")
    log("[ALL PASS] homework checks verified" if allok else "[FAIL] see above")

    rdir = os.path.join(HERE, "..", "results", "homeworks")
    os.makedirs(rdir, exist_ok=True)
    with open(os.path.join(rdir, "verify.txt"), "w") as f:
        f.write("\n".join(OUT) + "\n")
    sys.exit(0 if allok else 1)


if __name__ == "__main__":
    main()
