/*
 * CS161 Project 1 - Level 1: Adjacent local-variable overwrite (authentication bypass)
 *
 * Educational, intentionally vulnerable program. `read()` copies more bytes than
 * `password` can hold; the overflow spills into the adjacent `authenticated` flag
 * on the stack, so an attacker can flip a 0 to non-zero WITHOUT knowing any password.
 *
 * Build (course flags, inside the WSL sandbox):
 *   gcc -m32 -fno-stack-protector -z execstack -no-pie -g vuln1_auth.c -o vuln1_auth
 */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <stdlib.h>

void grant_access(void) {
    FILE *f = fopen("flag.txt", "r");
    char flag[128] = {0};
    printf("[+] Access granted. Welcome, administrator.\n");
    if (f) { if (fgets(flag, sizeof(flag), f)) printf("[+] Secret flag: %s\n", flag); fclose(f); }
    fflush(stdout);
}

void login(void) {
    volatile int authenticated = 0;   /* must stay 0 unless the real password is given */
    char password[16];

    printf("Enter password: ");
    fflush(stdout);
    /* BUG: reads up to 64 bytes into a 16-byte buffer -> overflows into `authenticated` */
    int n = read(0, password, 64);
    if (n > 0 && password[n - 1] == '\n') password[n - 1] = '\0';

    if (strcmp(password, "hunter2-correct-horse") == 0) authenticated = 1;

    if (authenticated) {
        grant_access();
    } else {
        printf("[-] Access denied.\n");
        fflush(stdout);
    }
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    login();
    return 0;
}
