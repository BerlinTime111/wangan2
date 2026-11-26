#include <stdio.h>
#include <stdlib.h>

char binsh[] = "/bin/sh";

int vuln(void) {
    char buf[64];
    puts("ret2syscall: please input your name:");
    gets(buf);
    puts("done.");
    return 0;
}

int main(void) {
    return vuln();
}
