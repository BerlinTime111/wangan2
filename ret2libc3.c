#include <stdio.h>
#include <stdlib.h>

int vuln(void) {
    char buf[64];
    puts("ret2libc3: please input your name:");
    gets(buf);
    puts("bye.");
    return 0;
}

int main(void) {
    return vuln();
}
