#!/usr/bin/env python3
"""
CS161 Project 2 driver: implement + break. Runs every attack against the from-scratch
crypto161 toolkit and writes the captured evidence to results/project2/.

    python run_all.py
"""
import io
import os
import sys
from contextlib import redirect_stdout

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
RESULTS = os.path.join(HERE, "..", "results", "project2")
os.makedirs(RESULTS, exist_ok=True)


def _capture(fn, *a, **k):
    buf = io.StringIO()
    with redirect_stdout(buf):
        fn(*a, **k)
    text = buf.getvalue()
    sys.stdout.write(text)
    return text


def main():
    from attacks import padding_oracle, length_extension, rsa_attacks

    print("=" * 70)
    print("== CBC padding-oracle attack")
    print("=" * 70)
    secret = (b"CS161 padding-oracle secret: the key is never needed. "
              b"flag{cbc_is_not_authenticated}")
    server = padding_oracle.PaddingOracleServer(secret)
    recovered = padding_oracle.attack(server)
    po = (f"secret bytes         : {len(secret)}\n"
          f"oracle queries used  : {server.queries}\n"
          f"recovered == secret  : {recovered == secret}\n"
          f"recovered plaintext  : {recovered!r}\n")
    print(po)
    with open(os.path.join(RESULTS, "padding_oracle.txt"), "w") as f:
        f.write(po)

    print("=" * 70)
    print("== SHA-256 length-extension forgery on MAC = H(key || msg)")
    print("=" * 70)
    le = _capture(length_extension_demo, length_extension)
    with open(os.path.join(RESULTS, "length_extension.txt"), "w") as f:
        f.write(le)

    print("=" * 70)
    print("== Textbook-RSA attacks")
    print("=" * 70)
    ra = _capture(rsa_attacks.run)
    with open(os.path.join(RESULTS, "rsa_attacks.txt"), "w") as f:
        f.write(ra)

    print("[*] Evidence written to results/project2/")


def length_extension_demo(length_extension):
    server = length_extension.TokenServer()
    original = b"user=guest;role=viewer"
    msg, tag = server.issue(original)
    print(f"captured message : {msg!r}")
    print(f"captured tag     : {tag.hex()}")
    print(f"guest is admin?  : {server.is_authorized(msg, tag)}")
    for key_len in range(8, 33):
        fmsg, ftag = length_extension.forge(msg, tag, b";admin=true", key_len)
        if server.is_authorized(fmsg, ftag):
            print(f"forged key_len   : {key_len}")
            print(f"forged message   : {fmsg!r}")
            print(f"forged tag       : {ftag.hex()}")
            print("server accepted forged admin token (no key knowledge): True")
            return
    print("FAILED")


if __name__ == "__main__":
    main()
