# Project 2 — Cryptography (implement + break)

A small, readable, **from-scratch** cryptography toolkit (`crypto161/`) plus the classic
attacks that break the insecure constructions (`attacks/`). Every primitive is checked
against a trusted reference and every attack actually recovers the secret.

> Educational security coursework — authorized self-study. The attacks run only against
> the lab's own local servers/keys in this repository.

## What's implemented (`crypto161/`)

| Module | Contents | Checked against |
|--------|----------|-----------------|
| `sha256.py` | SHA-256 from scratch + **resume-from-state** hook | Python `hashlib` (bit-exact) |
| `aes_modes.py` | PKCS#7, ECB, **CBC**, **CTR** on the AES block | pycryptodome CBC/CTR (bit-exact) |
| `mac.py` | `hmac_sha256` (correct) + `insecure_prefix_mac` = `H(k‖m)` | Python `hmac` (bit-exact) |
| `rsa.py` | Miller–Rabin keygen, encrypt/decrypt, textbook sign/verify | round-trip tests |

## What's broken (`attacks/`)

| Attack | Target | Recovers |
|--------|--------|----------|
| `padding_oracle.py` | AES-CBC + a valid/invalid-padding oracle | **entire plaintext, no key** |
| `length_extension.py` | MAC = `SHA256(key ‖ msg)` | forges a valid `;admin=true` token, no key |
| `rsa_attacks.py` | textbook RSA | Håstad `e=3` broadcast, common-modulus, signature forgery |

## Measured results (this run)

```
CBC padding oracle : recovered all 84 secret bytes in 12,754 oracle queries (key never used)
length extension   : viewer token forged to ;admin=true, server accepted (assumed key_len=16)
Håstad broadcast   : recovered  flag{rsa_e3_broadcast_is_broken}
common modulus     : recovered  flag{common_modulus_leaks_plaintext}
signature forgery  : valid signature for m=6 (never signed) + blind-forged an arbitrary message
pytest             : 25 passed
```

Captured evidence: [`../results/project2/`](../results/project2).

## Run it

```bash
# uses the shared csdiy venv (has pycryptodome, pytest)
D:\Project\_csdiy\.venv-ml\Scripts\python.exe -m pytest -q      # 25 passed
D:\Project\_csdiy\.venv-ml\Scripts\python.exe run_all.py        # runs every attack, writes results/
```

## Key ideas

- **Unauthenticated encryption is not integrity.** One padding bit of leakage → full
  plaintext recovery. Fix: encrypt-then-MAC / AEAD.
- **Merkle–Damgård leaks its state.** `H(k‖m)` is length-extendable; **HMAC** isn't.
- **Textbook RSA is malleable.** Small `e`, shared modulus, and the multiplicative
  homomorphism each break it. Fix: OAEP/PSS padding, `e = 65537`, unique moduli.
