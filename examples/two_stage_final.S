        .intel_syntax noprefix
        .text
        mov     eax, 1
        mov     edi, 1
        lea     rsi, [rip + m]
        mov     edx, 6
        syscall
        mov     eax, 60
        mov     edi, 7
        syscall
m:      .ascii  "stage3"
