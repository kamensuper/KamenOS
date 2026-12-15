/* Private KamenOS diagnostic ABI; not a Windows or Linux program. */
.intel_syntax noprefix
.text
entry:
    mov eax, 1
    mov ebx, 0x4b57494e
    int 0x80
    test eax, eax
    jne unexpected
    mov eax, 2
    mov ebx, 42
    int 0x80
unexpected:
    ud2
