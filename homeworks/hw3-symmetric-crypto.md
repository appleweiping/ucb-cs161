# HW3 — Symmetric Cryptography

## Q1. One-time pad and key reuse

OTP `c = m ⊕ k` is perfectly secret **iff** `k` is uniform, as long as `m`, and used
once. Reuse (`c1 = m1⊕k`, `c2 = m2⊕k`) gives `c1 ⊕ c2 = m1 ⊕ m2`, leaking the XOR of the
plaintexts — enough to unravel English via crib-dragging. Verified in `verify_hw.py`:
`c1 ⊕ c2 == m1 ⊕ m2` holds exactly (the key cancels).

## Q2. Block-cipher modes

Let `E_k` be AES.

- **ECB:** `c_i = E_k(m_i)`. Deterministic and stateless ⇒ **equal plaintext blocks
  produce equal ciphertext blocks**, leaking structure (the "ECB penguin"). `verify_hw.py`
  encrypts 8 identical blocks: ECB yields **2** distinct ciphertext blocks (the repeated
  block + the padding block), CBC yields **9**.
- **CBC:** `c_i = E_k(m_i ⊕ c_{i-1})`, `c_0` seeded by a random IV ⇒ IND-CPA if the IV is
  unpredictable. A **predictable IV** breaks CPA security (BEAST). Not authenticated →
  malleable, enabling the **padding-oracle** attack (Project 2).
- **CTR:** `c_i = m_i ⊕ E_k(nonce‖i)`. A stream mode; parallelizable. **Nonce reuse is
  catastrophic** — it degenerates to two-time pad (Q1).

## Q3. Why encryption ≠ integrity

CBC/CTR provide confidentiality only. An attacker who flips a ciphertext bit flips a
predictable plaintext bit (CTR) or garbles one block while flipping the next (CBC). The
padding-oracle attack in Project 2 recovers **the entire plaintext** from just a
valid/invalid-padding bit — with no key — precisely because CBC is unauthenticated.
**Fix:** authenticated encryption (encrypt-then-MAC, or AES-GCM).

## Q4. MACs and the length-extension trap

A secure MAC is existentially unforgeable under chosen message attack.

- `MAC(k,m) = H(k ‖ m)` with a Merkle–Damgård hash (SHA-256) is **insecure**: the digest
  *is* the internal state, so an attacker who has one `(m, t)` pair can compute a valid
  tag for `m ‖ glue ‖ extra` **without the key** (length extension). Demonstrated in
  Project 2: a `role=viewer` token is extended to `;admin=true` and accepted.
- **HMAC** `H((k⊕opad) ‖ H((k⊕ipad) ‖ m))` is not length-extendable and is the correct
  construction; this repo's from-scratch HMAC matches Python's `hmac` stdlib bit-for-bit.

## Q5. Pseudorandomness and password storage

- A CSPRNG (not `rand()`) is required for keys/IVs/nonces; predictable randomness has
  broken TLS and DSA in practice.
- Passwords: never store plaintext or a bare hash. Use a **salted, slow** KDF
  (bcrypt/scrypt/Argon2). Salt defeats rainbow tables and makes each hash unique; the
  work factor slows brute force. Constant-time comparison prevents timing leaks (see
  `crypto161.mac._constant_time_eq`).

## Q6. Kerckhoffs's principle

Security must rest on the **secrecy of the key**, not the algorithm. Public review of the
algorithm (AES, SHA-2) builds confidence; "secret" ciphers repeatedly fail. This is why
every primitive in Project 2 is a public, standard construction with a secret key only.
