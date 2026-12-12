# Two decoding stages: stage 1 (XOR 0x21) decodes stage 2, which (ADD 7 / rolling) decodes the
# final payload in place. The emulator reports each stage as its own code layer.
        .intel_syntax noprefix
        .text
        .globl _start
_start:
        lea     rdi, [rip + stage2]
        mov     ecx, end - stage2
1:      xor     byte ptr [rdi], 0x21
        inc     rdi
        dec     ecx
        jnz     1b
        jmp     stage2

stage2: # encoded twice: XOR 0x21 over (this code, plus the SUB 7-encoded final payload)
        .include "two_stage_payload.inc"
end:
