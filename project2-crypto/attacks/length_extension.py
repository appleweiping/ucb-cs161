"""
SHA-256 length-extension attack against MAC = SHA256(key || message).

The attacker knows a valid (message, tag) pair and the key length, but NOT the key.
Because SHA-256's output *is* its full internal state, the attacker can resume hashing
from `tag` and append arbitrary data, producing a valid tag for
    message || glue_padding || extra
without ever learning the key.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from crypto161.mac import insecure_prefix_mac  # noqa: E402
from crypto161.sha256 import md_pad, sha256_from_state  # noqa: E402


class TokenServer:
    """Issues MACs over request strings and verifies them. Key stays secret."""

    def __init__(self):
        self._key = os.urandom(16)  # unknown length to the attacker in general

    def issue(self, message: bytes):
        return message, insecure_prefix_mac(self._key, message)

    def is_authorized(self, message: bytes, tag: bytes) -> bool:
        return insecure_prefix_mac(self._key, message) == tag and b";admin=true" in message


def forge(message: bytes, tag: bytes, extra: bytes, key_len: int):
    """Return (forged_message, forged_tag) valid under H(key || .)."""
    glue = md_pad(key_len + len(message))
    forged_message = message + glue + extra
    forged_tag = sha256_from_state(tag, key_len + len(message) + len(glue), extra)
    return forged_message, forged_tag


if __name__ == "__main__":
    server = TokenServer()
    original = b"user=guest;role=viewer"
    msg, tag = server.issue(original)
    print(f"[*] captured message: {msg!r}")
    print(f"[*] captured tag:     {tag.hex()}")
    assert not server.is_authorized(msg, tag), "guest should not be admin"

    # The attacker does not know the key; try plausible key lengths until one verifies.
    extra = b";admin=true"
    for key_len in range(8, 33):
        fmsg, ftag = forge(msg, tag, extra, key_len)
        if server.is_authorized(fmsg, ftag):
            print(f"[*] forged with assumed key_len={key_len}")
            print(f"[*] forged message: {fmsg!r}")
            print(f"[*] forged tag:     {ftag.hex()}")
            print("[PASS] server accepted a forged admin token with no key knowledge")
            break
    else:
        raise SystemExit("[FAIL] forgery did not verify")
