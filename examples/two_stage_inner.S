        .intel_syntax noprefix
        .text
        lea     rdi, [rip + final]
        mov     ecx, final_end - final
1:      sub     byte ptr [rdi], 7
        inc     rdi
        loop    1b
        jmp     final
final:
        .include "two_stage_final.inc"
final_end:
