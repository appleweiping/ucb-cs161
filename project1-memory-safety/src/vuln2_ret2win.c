/*
 * CS161 Project 1 - Level 2: Return-address overwrite (ret2win / control-flow hijack)
 *
 * `read()` overflows `buf` and overwrites the saved return address (saved EIP).
 * There is a `win()` function that is never called on any normal path; the exploit
 * redirects the saved return address to it. Because the binary is compiled -no-pie,
 * win()'s address is fixed and known from the symbol table.
 *
 *   gcc -m32 -fno-stack-protector -z execstack -no-pie -g vuln2_ret2win.c -o vuln2_ret2win
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>

void win(void) {
    FILE *f = fopen("flag.txt", "r");
    char flag[128] = {0};
    printf("[+] win() executed -- control flow hijacked!\n");
    if (f) { if (fgets(flag, sizeof(flag), f)) printf("[+] Secret flag: %s\n", flag); fclose(f); }
    fflush(stdout);
    _exit(0);
}

void vuln(void) {
    char buf[64];
    printf("Say something: ");
    fflush(stdout);
    /* BUG: up to 256 bytes into a 64-byte buffer -> clobbers saved EIP */
    read(0, buf, 256);
    printf("You said: %s\n", buf);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    printf("[-] returned normally, win() was not called\n");
    return 0;
}
