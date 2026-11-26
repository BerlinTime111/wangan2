CC      := gcc
CFLAGS  := -m32 -O0 -fno-stack-protector -fno-pie -no-pie -z noexecstack -fno-builtin -mno-stackrealign
LDFLAGS :=
BIN     := ../bin

TARGETS := $(BIN)/ret2text $(BIN)/ret2shellcode $(BIN)/ret2syscall \
           $(BIN)/ret2libc1 $(BIN)/ret2libc2 $(BIN)/ret2libc3

all: $(TARGETS)

$(BIN):
	mkdir -p $(BIN)

$(BIN)/ret2text: ret2text.c | $(BIN)
	$(CC) $(CFLAGS) $< -o $@

$(BIN)/ret2shellcode: ret2shellcode.c | $(BIN)
	$(CC) $(CFLAGS) $< -o $@

$(BIN)/ret2syscall: ret2syscall.c | $(BIN)
	$(CC) $(CFLAGS) -static $< -o $@

$(BIN)/ret2libc1: ret2libc1.c | $(BIN)
	$(CC) $(CFLAGS) $< -o $@

$(BIN)/ret2libc2: ret2libc2.c | $(BIN)
	$(CC) $(CFLAGS) $< -o $@

$(BIN)/ret2libc3: ret2libc3.c | $(BIN)
	$(CC) $(CFLAGS) $< -o $@

clean:
	rm -f $(TARGETS)

.PHONY: all clean
