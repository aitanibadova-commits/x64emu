#!/bin/sh
# Rebuilds the example payloads from source. Requires GNU binutils, Python 3 and GCC.
set -e
cd "$(dirname "$0")"
T=$(mktemp -d)
asm() { as "$1" -o "$T/o" && objcopy -O binary -j .text "$T/o" "$2"; }

asm xor_hello_payload.S "$T/p.bin"
python3 ../tools/xor_encode.py "$T/p.bin" 0x5a > xor_hello_payload.inc
asm xor_hello.S xor_hello.bin

asm two_stage_final.S "$T/f.bin"
python3 ../tools/add_encode.py "$T/f.bin" 7 > two_stage_final.inc
asm two_stage_inner.S "$T/i.bin"
python3 ../tools/xor_encode.py "$T/i.bin" 0x21 > two_stage_payload.inc
asm two_stage.S two_stage.bin

gcc -O2 -static -nostdlib -fno-pie -no-pie -mgeneral-regs-only -fno-stack-protector -fcf-protection=none -o primes primes.c
rm -rf "$T"
