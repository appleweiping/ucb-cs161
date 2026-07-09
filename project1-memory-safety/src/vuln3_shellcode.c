/*
 * CS161 Project 1 - Level 3: Shellcode injection (ret2shellcode)
 *
 * Classic Aleph One "Smashing the Stack" attack. The exploit writes machine code
 * (execve("/bin/sh")) into `buf`, then overwrites the saved return address to point
 * back into the buffer (into a NOP sled leading to the shellcode). This requires the
 * stack to be executable (-z execstack) and ASLR disabled, exactly as the course
 * memory-safety module specifies. The program prints the buffer's address (as the
 * course harness/gdb would give you) so the exploit is fully deterministic.
 *
 *   gcc -m32 -fno-stack-protector -z execstack -no-pie -g vuln3_shellcode.c -o vuln3_shellcode
 */
#include <stdio.h>
#include <unistd.h>

void vuln(void) {
    char buf[200];
    /* The course lets you observe stack addresses under gdb; we print it directly. */
    printf("buf @ %p\n", (void *)buf);
    fflush(stdout);
    /* BUG: raw read of up to 512 bytes into a 200-byte buffer (binary-safe overflow) */
    read(0, buf, 512);
}

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
