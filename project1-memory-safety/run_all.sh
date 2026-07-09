#!/usr/bin/env bash
# CS161 Project 1 driver. Run from WSL Ubuntu:
#     bash run_all.sh
# Builds every vulnerable target with the course memory-safety flags in a WSL-native
# working dir (drvfs can't exec/execstack reliably), disables ASLR, runs each exploit,
# and copies the captured evidence to results/project1/ on the Windows side.
set -u

SRC_DIR="$(cd "$(dirname "$0")" && pwd)"
WORK="${HOME}/cs161_p1_build"
RESULTS="${SRC_DIR}/../results/project1"
mkdir -p "$WORK" "$RESULTS"

echo "[*] Disabling ASLR (course requirement for the shellcode/ret2libc levels)"
echo 0 > /proc/sys/kernel/randomize_va_space 2>/dev/null || \
    echo "    (could not write randomize_va_space; are you root in WSL?)"
echo "    randomize_va_space = $(cat /proc/sys/kernel/randomize_va_space)"

cp "$SRC_DIR"/src/*.c "$WORK"/
cp "$SRC_DIR"/exploits/*.py "$WORK"/
cd "$WORK" || exit 1
echo "flag{cs161-memory-safety-pwned}" > flag.txt

echo
echo "[*] Building targets with course flags"
# Levels 1-3: executable stack (shellcode needs it), no canary, no PIE, 32-bit.
CFLAGS_EXEC="-m32 -fno-stack-protector -z execstack -no-pie -g -w"
# Level 4: NON-executable stack on purpose, to prove ret2libc bypasses NX.
CFLAGS_NX="-m32 -fno-stack-protector -no-pie -g -w"
gcc $CFLAGS_EXEC vuln1_auth.c      -o vuln1_auth      || exit 1
gcc $CFLAGS_EXEC vuln2_ret2win.c   -o vuln2_ret2win   || exit 1
gcc $CFLAGS_EXEC vuln3_shellcode.c -o vuln3_shellcode || exit 1
gcc $CFLAGS_NX   vuln4_ret2libc.c  -o vuln4_ret2libc  || exit 1
echo "    stack of vuln4 (should be RW, not RWE):"
readelf -l vuln4_ret2libc | grep -A1 GNU_STACK | sed 's/^/      /'

run_level () {  # $1=title  $2=script  $3=binary  $4=logfile
    echo
    echo "==================================================================="
    echo "== $1"
    echo "==================================================================="
    python3 "$2" "./$3" 2>&1 | tee "$RESULTS/$4"
    echo "exit_status=${PIPESTATUS[0]}" | tee -a "$RESULTS/$4"
}

run_level "Level 1 - Authentication bypass (adjacent-variable overwrite)" \
          exploit1_auth.py vuln1_auth level1_auth.txt
run_level "Level 2 - Control-flow hijack (ret2win)" \
          exploit2_ret2win.py vuln2_ret2win level2_ret2win.txt
run_level "Level 3 - Shellcode injection (ret2shellcode -> real /bin/sh)" \
          exploit3_shellcode.py vuln3_shellcode level3_shellcode.txt
run_level "Level 4 - Return-to-libc (system(\"/bin/sh\"), NX stack)" \
          exploit4_ret2libc.py vuln4_ret2libc level4_ret2libc.txt

echo
echo "[*] Environment recorded to results"
{ echo "== uname =="; uname -a
  echo "== gcc =="; gcc --version | head -1
  echo "== randomize_va_space =="; cat /proc/sys/kernel/randomize_va_space
  echo "== file(vuln3) =="; file vuln3_shellcode
} > "$RESULTS/environment.txt"
echo "[*] Done. Evidence in $RESULTS"
