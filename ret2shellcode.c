#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

#define BUF2_ADDR 0x09000000

char *g_buf2;   /* 全局保存，避免栈上局部变量被缓冲区溢出覆盖 */

int vuln(void) {
    char buf[64];

    g_buf2 = mmap((void *)BUF2_ADDR, 0x1000,
                  PROT_READ | PROT_WRITE | PROT_EXEC,
                  MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (g_buf2 == MAP_FAILED) {
        perror("mmap");
        return 1;
    }

    puts("ret2shellcode: please input your data:");
    gets(buf);
    strncpy(g_buf2, buf, 200);
    puts("data copied to buf2.");
    return 0;
}

int main(void) {
    return vuln();
}
