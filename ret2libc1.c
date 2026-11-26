#include <stdio.h>
#include <stdlib.h>

const char binsh[] __attribute__((used)) = "/bin/sh";

void secure(void) {
    system("/bin/ls");
}

int vuln(void) {
    char buf[64];
    puts("ret2libc1: please input your name:");
    gets(buf);
    puts("done.");
    return 0;
}

int main(void) {
    return vuln();
}
