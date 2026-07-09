# HW1 — Memory Safety & x86

## Q1. Stack layout of a 32-bit call

For `void f(int a, int b) { char buf[8]; ... }` called from `main`, after the prologue
`push ebp; mov ebp, esp; sub esp, N`, the stack (high → low address) is:

```
higher addresses
  ...            arg b            [ebp+12]
  ...            arg a            [ebp+8]
  saved return address (EIP)      [ebp+4]   <-- overwrite target for control-flow hijack
  saved EBP                       [ebp+0]
  buf[8]                          [ebp-8 .. ebp-1]
lower addresses  (esp)
```

Because the stack grows **down** but `strcpy`/`read` write **up**, an overflow of `buf`
runs toward higher addresses and reaches saved EBP, then the saved return address. The
distance from the start of `buf` to the saved EIP is the *offset* the exploit needs. In
this repo that offset is discovered automatically with a De Bruijn cyclic pattern
(`project1/exploits/exploit_common.py`), and measured as **76 bytes** for the 64-byte
buffer in `vuln2_ret2win.c` (extra bytes are alignment + saved EBP).

## Q2. Which of these are exploitable?

| Code | Vulnerable? | Why |
|------|-------------|-----|
| `char b[16]; gets(b);` | **Yes** | `gets` has no bound; classic overflow. |
| `char b[16]; fgets(b,16,stdin);` | No | reads at most 15 bytes + NUL. |
| `char b[16]; strcpy(b, argv[1]);` | **Yes** | `argv[1]` length unbounded. |
| `char b[16]; strncpy(b, s, 16);` | Partly | no overflow, but result may be **non-terminated** → later over-read. |
| `read(0, b, sizeof(b));` | No | `sizeof` bounds the copy. |

The unifying rule: a write is safe **iff** the number of bytes written is provably ≤ the
destination size for all inputs. `sizeof(dst)` is safe; `strlen(src)` is attacker-controlled.

## Q3. Off-by-one / null-byte overflow

`char b[16]; for (i=0;i<=16;i++) b[i]=input[i];` writes `b[16]`, one byte past the array.
On many layouts `b[16]` is the low byte of saved EBP. Overwriting it (a "frame-pointer
overwrite") can shift the caller's `ebp` so that on the *second* return the program uses
an attacker-influenced frame — a real, if fiddly, hijack primitive. Fix: use `< 16`.

## Q4. Integer issues that become memory-safety bugs

`char *p = malloc(n * sizeof(elem));` with attacker-controlled `n` overflows the
multiplication (e.g. `n = 0x20000001` on 32-bit) → a tiny allocation followed by a large
loop → heap overflow. Use `calloc(n, size)` (checked) or reject large `n`.

## Q5. Exploit demonstrations (verified in this repo)

All four are built with the course flags `gcc -m32 -fno-stack-protector -z execstack
-no-pie` (Level 4 keeps NX on) and ASLR disabled, then run in the WSL sandbox:

1. **Adjacent-variable overwrite** — overflow `password[16]` into an `authenticated`
   flag → auth bypass with no password.
2. **ret2win** — overwrite saved EIP with `win()`'s fixed (`-no-pie`) address, offset 76.
3. **ret2shellcode** — inject Aleph One `execve("/bin/sh")` + NOP sled; return into the
   sled. Requires the executable stack. Spawns a real shell (`uid=0`, reads the flag).
4. **ret2libc** — with NX on, no injected code: chain `system` → `exit` → `"/bin/sh"`
   from libc (addresses stable under ASLR-off). Proves NX alone is insufficient.

See `../results/project1/` for the captured shells.
