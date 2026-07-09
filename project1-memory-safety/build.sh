#!/usr/bin/env bash
# Reference build commands (the exact course memory-safety flags). run_all.sh calls
# these; this file documents them standalone. Run inside the WSL Ubuntu sandbox.
set -e
echo 0 > /proc/sys/kernel/randomize_va_space   # disable ASLR (root in WSL)

# Levels 1-3 need an executable stack for the shellcode level; no canary; no PIE; 32-bit.
gcc -m32 -fno-stack-protector -z execstack -no-pie -g -w src/vuln1_auth.c      -o vuln1_auth
gcc -m32 -fno-stack-protector -z execstack -no-pie -g -w src/vuln2_ret2win.c   -o vuln2_ret2win
gcc -m32 -fno-stack-protector -z execstack -no-pie -g -w src/vuln3_shellcode.c -o vuln3_shellcode

# Level 4 (ret2libc) deliberately keeps a NON-executable stack to prove NX is bypassable.
gcc -m32 -fno-stack-protector -no-pie -g -w src/vuln4_ret2libc.c -o vuln4_ret2libc
