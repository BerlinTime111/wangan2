#include <stdio.h>
#include <stdlib.h>

char cmd_buf[64];

void secure(void) {
    system("echo hello");
}

int vuln(void) {
    char buf[64];
    puts("ret2libc2: please input your name:");
    gets(buf);
    puts("done.");
    return 0;
}

int main(void) {
    return vuln();
}
