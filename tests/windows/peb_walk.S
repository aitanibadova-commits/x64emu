# Position-independent test shellcode in the classic style: finds kernel32 through the PEB
# loader list, walks its export table for WinExec by name, runs "calc.exe" and exits through
# ExitProcess found the same way. Used by the test suite to check the emulated TEB/PEB/loader
# structures and the fake DLL export tables.
        .intel_syntax noprefix
        .text
        .globl _start
_start:
        sub     rsp, 0x28
        mov     rax, gs:[0x60]          # PEB
        mov     rax, [rax + 0x18]       # PEB_LDR_DATA
        mov     rax, [rax + 0x20]       # InMemoryOrderModuleList.Flink: the executable
        mov     rax, [rax]              # ntdll
        mov     rax, [rax]              # kernel32
        mov     rbx, [rax + 0x20]       # DllBase (entry + 0x30, list link at + 0x10)

        lea     rdx, [rip + name_winexec]
        call    find_export
        lea     rcx, [rip + command]
        xor     edx, edx
        call    rax                     # WinExec("calc.exe", SW_HIDE)

        lea     rdx, [rip + name_exit]
        call    find_export
        mov     ecx, 0x2a
        call    rax                     # ExitProcess(42)
        int3

# rbx = module base, rdx = NUL-terminated name; returns the export's address in rax
find_export:
        mov     r8d, [rbx + 0x3c]
        mov     r8d, [rbx + r8 + 0x88]  # export directory RVA
        add     r8, rbx
        mov     r9d, [r8 + 0x18]        # NumberOfNames
        mov     r10d, [r8 + 0x20]       # AddressOfNames
        add     r10, rbx
        xor     ecx, ecx
1:      cmp     ecx, r9d
        jae     4f
        mov     esi, [r10 + rcx*4]
        add     rsi, rbx
        mov     rdi, rdx
2:      mov     al, [rsi]
        cmp     al, [rdi]
        jne     3f
        test    al, al
        jz      5f
        inc     rsi
        inc     rdi
        jmp     2b
3:      inc     ecx
        jmp     1b
4:      xor     eax, eax
        ret
5:      mov     r11d, [r8 + 0x24]       # AddressOfNameOrdinals
        add     r11, rbx
        movzx   ecx, word ptr [r11 + rcx*2]
        mov     r11d, [r8 + 0x1c]       # AddressOfFunctions
        add     r11, rbx
        mov     eax, [r11 + rcx*4]
        add     rax, rbx
        ret

name_winexec: .asciz "WinExec"
name_exit:    .asciz "ExitProcess"
command:      .asciz "calc.exe"
