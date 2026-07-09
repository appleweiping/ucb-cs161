# UC Berkeley CS161 — Computer Security

> Working, verified solutions for the three CS161 projects (memory safety, cryptography,
> web security) plus written homework solutions — an independent, from-scratch
> implementation of **CS161 — Computer Security** (UC Berkeley), part of a
> [csdiy.wiki](https://csdiy.wiki/) full-catalog build.

![status](https://img.shields.io/badge/status-complete-brightgreen)
![language](https://img.shields.io/badge/C%20%7C%20Python-informational)
![license](https://img.shields.io/badge/license-MIT-blue)

## Educational scope (read this first)

This repository is **educational security coursework for authorized self-study** of the
public UC Berkeley CS161 course. Everything here targets **only the course's own kind of
intentionally-vulnerable programs and local lab targets contained in this repo**:

- the memory-safety exploits run against *our own* vulnerable C programs inside a local
  **WSL2 Ubuntu sandbox** built with the course flags;
- the crypto attacks run against *our own* in-process oracle/keys;
- the web attacks run against *our own* local Flask app on `127.0.0.1`.

There is nothing here that targets real third-party systems, and no malware, C2, botnet,
DoS, or detection-evasion tooling. The goal is to *learn and document the techniques and
their defenses*.

## Overview

CS161 covers memory safety, cryptography, and network/web security. This repo delivers the
three signature projects and the homework arc, organized around the course's three pillars.
Every exploit/attack **actually runs** and its real output is captured under `results/`.

## Results (measured on this machine — Windows host + WSL2 Ubuntu 24.04, CPU-only)

| Project | What it does | Result (measured) |
|---|---|---|
| **P1 Memory safety** | 4 vulnerable C programs + working exploits (course flags, WSL) | 4/4 exploits PASS: auth-bypass, ret2win (offset 76, `win`@`0x080491e6`), **ret2shellcode → real /bin/sh (uid=0)**, **ret2libc → `system("/bin/sh")` on an NX stack** |
| **P2 Cryptography** | from-scratch SHA-256/AES-modes/HMAC/RSA + attacks | **25 pytest passed**; CBC **padding oracle recovers all 84 plaintext bytes in 12,754 queries, no key**; SHA-256 **length-extension** forges `;admin=true`; **3 textbook-RSA breaks** (Håstad e=3, common-modulus, signature forgery) |
| **P3 Web security** | one Flask app, vuln vs secure; 5 exploits | **5/5 land in vuln mode, 5/5 blocked in secure mode**: SQLi login-bypass, SQLi UNION cred dump (`flag{web_sqli}`), reflected XSS, stored XSS, CSRF transfer (balance 5000→0 vuln, →403 secure) |
| **Homeworks** | 7 written solution write-ups + quantitative checks | **5/5 checks PASS**: DH agreement (1536-bit), ECB-leaks-vs-CBC, OTP key-reuse, birthday bound ~2^(n/2), TCP ISN infeasibility |

Primitives are verified **bit-for-bit** against trusted references: SHA-256 vs `hashlib`,
HMAC vs `hmac`, AES-CBC/CTR vs pycryptodome.

## Implemented deliverables

- [x] **Project 1 — Memory safety** — adjacent-var overwrite, ret2win, ret2shellcode,
  ret2libc; De Bruijn offset finding, gdb/nm address resolution (no hardcoded magic).
- [x] **Project 2 — Cryptography** — implement (SHA-256, AES ECB/CBC/CTR, HMAC, RSA) and
  break (padding oracle, length extension, RSA attacks); 25-test suite.
- [x] **Project 3 — Web security** — SQLi/XSS/CSRF vulnerable app **and** the fixes,
  proven by a driver that runs each exploit against both builds.
- [x] **Homeworks** — HW1–HW7 write-ups (memory safety → software defenses → symmetric →
  asymmetric crypto → network → web → detection/anonymity) + `verify_hw.py`.

## Project structure

```
ucb-cs161/
├── project1-memory-safety/   # C targets, exploits, build.sh, run_all.sh
│   ├── src/  vuln1_auth.c vuln2_ret2win.c vuln3_shellcode.c vuln4_ret2libc.c
│   └── exploits/  exploit_common.py + exploit1..4
├── project2-crypto/
│   ├── crypto161/  sha256.py aes_modes.py mac.py rsa.py
│   ├── attacks/    padding_oracle.py length_extension.py rsa_attacks.py
│   ├── tests/test_crypto161.py     run_all.py
├── project3-web-security/    # app.py (vuln|secure), exploits.py, run_all.py, csrf_poc.html
├── homeworks/                # hw1..hw7 write-ups + verify_hw.py
└── results/                  # captured real output for every project
```

## How to run

```bash
# Project 1 — inside WSL2 Ubuntu, as root (for the ASLR toggle). Needs gcc-multilib.
cd project1-memory-safety && bash run_all.sh

# Projects 2 & 3 + homeworks — Windows, shared csdiy venv (has pycryptodome/flask/requests/pytest):
PY=D:\Project\_csdiy\.venv-ml\Scripts\python.exe
cd project2-crypto      && $PY -m pytest -q && $PY run_all.py
cd project3-web-security && $PY run_all.py
cd homeworks             && $PY verify_hw.py
```

## Verification

Each project has a `run_all` driver that executes the real exploits and writes evidence to
`results/`:

- `results/project1/level{1..4}_*.txt` — the captured shells/flags (e.g. `uid=0(root)` +
  `flag{cs161-memory-safety-pwned}` from the injected shellcode).
- `results/project2/*.txt` — padding-oracle/length-extension/RSA output + `pytest` summary.
- `results/project3/exploit_run.txt` — the vuln-vs-secure verdict table (all PASS).
- `results/homeworks/verify.txt` — the quantitative homework checks.

## Tech stack

- **C / x86 (32-bit)**, `gcc -m32 -fno-stack-protector -z execstack -no-pie`, gdb, WSL2
  Ubuntu 24.04 for Project 1.
- **Python 3.11** (pycryptodome for the raw AES block only; Flask + requests for the web
  lab; pytest) for Projects 2–3 and the homework checks.

## Key ideas / what I learned

- Memory-safety defenses are complementary: canary → NX → ASLR each turn one technique
  into the whole exploit; ret2libc exists precisely because NX stops shellcode.
- Encryption without integrity is not security: a single padding bit recovers full
  plaintext; Merkle–Damgård hashes leak their state (use HMAC/AEAD).
- Textbook RSA's determinism and homomorphism are fatal without OAEP/PSS padding.
- The web trinity has one theme — *escape on output, parameterize on query, tokenize state
  changes* — and XSS, by running inside the origin, trumps the others.

## Credits & license

Based on the projects and homeworks of **CS161 — Computer Security** (UC Berkeley;
[su20.cs161.org](https://su20.cs161.org/)). This repository is an independent educational
reimplementation for self-study; all course materials and specifications belong to their
original authors. Original code here is released under the [MIT License](LICENSE) and
covers only our own implementation.
