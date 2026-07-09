# HW4 — Asymmetric Cryptography

## Q1. Diffie–Hellman key exchange

Public `p` (large prime), `g` (generator). Alice picks secret `a`, sends `A = g^a mod p`;
Bob picks `b`, sends `B = g^b mod p`. Both compute `g^{ab} mod p`. A passive eavesdropper
sees `p, g, A, B` and must solve the **discrete-log problem** to recover the secret.
`verify_hw.py` runs a 1536-bit MODP group: Alice and Bob agree on the same ~1533-bit
secret, while the eavesdropper is left with the DLP.

**Unauthenticated DH is MITM-able:** Mallory does DH separately with each side and relays.
The fix is to authenticate the transcript — signatures (TLS) or a pre-shared value.

## Q2. RSA correctness

`n = pq`, `φ(n) = (p-1)(q-1)`, `ed ≡ 1 (mod φ)`. Encryption `c = m^e mod n`, decryption
`m = c^d mod n`, correct by Euler's theorem. Project 2's `crypto161.rsa` generates
Miller–Rabin primes, does 1024-bit keygen, and round-trips encrypt/decrypt and
sign/verify (tested).

## Q3. Textbook-RSA attacks (all verified in Project 2)

Textbook = no OAEP/PSS padding ⇒ deterministic and homomorphic ⇒ attackable:

1. **Håstad broadcast (small e).** Same `m` sent to 3 people with `e = 3`. CRT the three
   `c_i = m^3 mod n_i` to get `m^3 mod n1n2n3`; since `m^3 <` that product, an integer
   cube root gives `m` exactly. Recovered `flag{rsa_e3_broadcast_is_broken}`.
2. **Common modulus.** Same `n`, two coprime exponents `e1, e2`. Bézout `u·e1 + v·e2 = 1`
   ⇒ `m = c1^u · c2^v mod n`. Recovered the plaintext with no private key.
3. **Existential signature forgery.** `sig(m) = m^d` is multiplicative:
   `sig(m1)·sig(m2) = sig(m1·m2)`. Forged a valid signature for a message never signed,
   and blind-forged an arbitrary message via `m·r^e`.

**Fixes:** randomized padding (OAEP for encryption, PSS for signatures), `e = 65537`,
never share a modulus, hash-then-sign.

## Q4. Digital signatures vs MACs

Both give integrity/authentication, but signatures are **asymmetric**: anyone with the
public key can verify, only the private-key holder can sign ⇒ **non-repudiation** and
public verifiability. MACs are symmetric (verifier could have forged it) but faster. Use
signatures for certificates/software; MACs for authenticated sessions.

## Q5. Certificates and PKI

A CA signs `(subject, public key, validity)`. A client trusts a leaf cert by verifying
the chain up to a trusted root. This bootstraps **authenticated** key exchange, closing
the DH MITM in Q1. Failure modes: a compromised CA (DigiNotar), weak hash in the
signature (MD5-collision rogue CA), or unchecked hostname/expiry.

## Q6. Hybrid encryption

Public-key ops are slow and size-limited, so real systems use asymmetric crypto to
establish/transport a symmetric key, then AES(-GCM) for the bulk data. TLS = certificate
auth + (EC)DHE for forward secrecy + AEAD for the record layer — combining every HW3/HW4
primitive.
