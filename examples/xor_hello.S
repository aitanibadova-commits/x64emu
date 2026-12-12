# A benign demonstration of a self-decoding payload, the pattern used by packed shellcode.
# The stub XOR-decodes the bytes after it and jumps into them; the decoded payload prints
# "hello from the decoded payload" with write(2) and exits with exit(0).
#
# Build:  as xor_hello.S -o xor_hello.o && objcopy -O binary -j .text xor_hello.o xor_hello.bin
        .intel_syntax noprefix
        .text
        .globl _start
_start:
        lea     rsi, [rip + payload]
        mov     ecx, payload_end - payload
        mov     al, 0x5a                    # key
decode:
        xor     byte ptr [rsi], al
        inc     rsi
        loop    decode
        jmp     payload

# Encoded with key 0x5a by tools/xor_encode.py (the plaintext is in xor_hello_payload.S).
payload:
        .include "xor_hello_payload.inc"
payload_end:
