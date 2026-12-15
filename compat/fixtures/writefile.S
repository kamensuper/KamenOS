/* Console PE. All calls use the Win64 ABI, not KamenOS interrupts.
   The generator locates the IAT and the message in the read-only section. */
.intel_syntax noprefix
.text
entry:
    /* Entry RSP mod 16 = 8. Reserve 32B shadow, 8B fifth argument,
       4B written count, and padding to align each call. */
    sub rsp, 56
    mov ecx, -11                       /* STD_OUTPUT_HANDLE */
    call QWORD PTR [rip + entry + iat_delta]
    mov rcx, rax
    lea rdx, [rip + entry + message_delta]
    mov r8d, message_length
    lea r9, [rsp + 40]
    mov DWORD PTR [rsp + 40], 0
    mov QWORD PTR [rsp + 32], 0        /* lpOverlapped = NULL */
    call QWORD PTR [rip + entry + iat_delta + 8]
    test eax, eax
    jz failed
    cmp DWORD PTR [rsp + 40], message_length
    jne failed
    mov ecx, 42                        /* success must include bytes written */
    jmp finish
failed:
    mov ecx, 1
finish:
    call QWORD PTR [rip + entry + iat_delta + 16]
    ud2                                /* ExitProcess must not return */
