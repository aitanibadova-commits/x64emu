        .intel_syntax noprefix
        .text
        mov     eax, 1                      # write(1, msg, len)
        mov     edi, 1
        lea     rsi, [rip + msg]
        mov     edx, msg_end - msg
        syscall
        mov     eax, 60                     # exit(0)
        xor     edi, edi
        syscall
msg:    .ascii  "hello from the decoded payload\n"
msg_end:
