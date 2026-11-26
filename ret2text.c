#include <stdio.h>
#include <stdlib.h>

void secure(void) {
    system("/bin/sh");
}

int vuln(void) {
    char buf[64];
    puts("ret2text: please input your name:");
    gets(buf);
    puts("done.");
    return 0;
}

int main(void) {
    return vuln();
}
