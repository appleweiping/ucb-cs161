# HW2 — Software-Security Defenses

## Q1. Stack canaries

A random canary word is placed between local buffers and the saved EIP; the epilogue
aborts if it changed. It stops a **contiguous** overflow that must cross the canary to
reach the return address.

- **Defeated by:** a leak of the canary (e.g. a format-string or over-read) followed by
  writing it back; overflows that skip the canary (writing via a controlled index / a
  pointer); data-only attacks that never touch the return address.
- The terminator canary `\x00 0d 0a ff` also blocks `strcpy`/`gets` (they stop at `\0`,
  `\n`) but not `read`/`memcpy`.

## Q2. Non-executable stack (NX / W^X / DEP)

Marks the stack `RW` but not `X`, so injected shellcode on the stack cannot run.
- **Defeated by:** code-reuse — **ret2libc** and **ROP**, which execute code already
  marked executable (libc, the binary). Project 1 Level 4 demonstrates ret2libc calling
  `system("/bin/sh")` with the stack non-executable.

## Q3. ASLR

Randomizes the base of the stack, heap, libraries (and the binary, with PIE) so absolute
addresses are unknown to the attacker.
- **Defeated by:** an address leak (defeats it outright); low entropy bits on 32-bit
  (~2^8–2^16 for libc → brute-forceable, especially with `fork` servers that don't
  re-randomize children); partial-overwrite of the low bytes that are page-aligned-known.
- The course labs disable ASLR (`randomize_va_space=0`) so the *technique* is isolated
  from the *entropy*; a real target would additionally require an info leak.

## Q4. Defense combinations

Stack-smashing a modern binary usually needs to defeat **all three**: e.g. leak a stack
address (beats ASLR) + leak/replay the canary + ROP (beats NX). Removing any single
defense (as the course does per-lab) makes the corresponding technique the whole exploit.

| Defense | Stops | Bypass |
|---------|-------|--------|
| Canary | contiguous EIP overwrite | leak+replay, index write, data-only |
| NX | shellcode on stack/heap | ret2libc / ROP |
| ASLR | hardcoded addresses | info leak, brute force, partial overwrite |
| CFI | arbitrary indirect targets | valid-target gadgets, data-only |

## Q5. Format-string vulnerability

`printf(user)` (no format string) lets `%x`/`%s` read the stack and `%n` **write** an
attacker-chosen value to an attacker-chosen address — a full read/write primitive that
can leak a canary/ASLR base *and* overwrite a GOT entry or return address. Fix:
`printf("%s", user)`.

## Q6. Memory-safe languages

Bounds-checked languages (Rust, Go, Java, Python) eliminate the *class*: no unchecked
buffer writes, no dangling pointers (GC / borrow checker). Residual risks: `unsafe`
blocks, FFI to C, logic bugs, and non-memory vulns (injection, auth). The right fix for
the whole class is language/tooling, not per-bug patches — the lesson of the module.
