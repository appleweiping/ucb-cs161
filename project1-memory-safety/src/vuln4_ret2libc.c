/*
 * CS161 Project 1 - Level 4: Return-to-libc (ret2libc)
 *
 * Demonstrates that making the stack non-executable is NOT sufficient to stop control-flow
 * hijacking. Instead of injecting code, the exploit overwrites the saved return address with
 * the address of libc's system(), lays down a fake return address, and points the argument
 * at libc's embedded "/bin/sh" string. Result: system("/bin/sh") with no attacker code on
 * the stack at all. With ASLR off + -no-pie, the libc addresses are stable and are resolved
 * reproducibly from gdb at run time.
 *
 *   gcc -m32 -fno-stack-protector -no-pie -g vuln4_ret2libc.c -o vuln4_ret2libc
 */
#include <stdio.h>
#include <unistd.h>

void vuln(void) {
    char buf[64];
    printf("data> ");
    fflush(stdout);
    read(0, buf, 256);   /* BUG: overflow saved EIP */
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
