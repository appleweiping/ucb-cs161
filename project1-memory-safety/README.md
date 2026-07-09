# Project 1 — Memory Safety (stack buffer overflows)

Four intentionally-vulnerable C programs and working exploits for each, in the style of
the CS161 Project 1 memory-safety module. Everything runs inside the **WSL2 Ubuntu
sandbox** built with the course flags (`-m32 -fno-stack-protector -z execstack -no-pie`,
ASLR disabled). Each exploit **actually runs** and either prints the target secret or
**spawns a real `/bin/sh`**.

> Educational security coursework — authorized self-study. These exploits target *our own*
> intentionally-vulnerable programs inside a local sandbox only.

## The four levels

| # | Program | Vulnerability | Technique | Verified result |
|---|---------|---------------|-----------|-----------------|
| 1 | `vuln1_auth.c` | `read()` overflows `password[16]` into an adjacent `authenticated` flag | **Adjacent local-variable overwrite** (auth bypass) | prints `Access granted` + flag, no password |
| 2 | `vuln2_ret2win.c` | overflow of `buf[64]` clobbers saved EIP | **ret2win** control-flow hijack | jumps to `win()` @ `0x080491e6`, prints flag |
| 3 | `vuln3_shellcode.c` | overflow with executable stack | **ret2shellcode** (Aleph One execve `/bin/sh`) | spawns real `/bin/sh`; runs `id`→`uid=0`, `cat flag.txt` |
| 4 | `vuln4_ret2libc.c` | overflow with a **non-executable** stack | **ret2libc** `system("/bin/sh")` | spawns real `/bin/sh` on an NX stack |

Measured offsets (this build): L2/L4 saved-EIP at **76** bytes, L3 at **212** bytes.

## How the exploits stay reproducible (no magic constants)

- `exploits/exploit_common.py` generates a **De Bruijn cyclic pattern** and finds the
  saved-EIP offset by crashing the target under gdb and reading `$eip` — the same idea as
  pwntools `cyclic`/`cyclic_find`, implemented dependency-free.
- `win()` and libc `system`/`exit`/`"/bin/sh"` addresses are resolved from `nm` and gdb at
  run time (stable because ASLR is off and the binaries are `-no-pie`).
- Level 3 leaks its buffer address (the program prints it, as gdb would give you) so the
  shellcode return is deterministic.

## Run it

```bash
# inside WSL Ubuntu, as root (for the ASLR toggle)
cd project1-memory-safety
bash run_all.sh      # disables ASLR, builds all 4 with course flags, runs every exploit
```

Captured output for each level is in [`../results/project1/`](../results/project1).

## A subtle real bug found & fixed while building

The first shellcode attempt segfaulted mid-shellcode: with a small buffer, `esp` sits on
top of the injected code, so the execve shellcode's own `push` instructions overwrote the
not-yet-executed shellcode bytes (fault IP landed on `push ebx`). Fix: place the shellcode
**after** the saved-return slot (above `esp`) so the stack grows downward away from it.
See `exploits/exploit3_shellcode.py`.

## Defenses (what each level teaches)

- **Stack canary** (`-fstack-protector`) detects the L1/L2 overflows before `ret`.
- **Non-executable stack** (NX / `-z noexecstack`) stops L3 — which is exactly why L4
  (ret2libc) exists: it hijacks control flow *without* injecting code.
- **ASLR** randomizes the stack and libc base, breaking the hard-coded addresses; real
  attacks then need an info leak. **PIE** randomizes the binary too, breaking L2's `win`.
