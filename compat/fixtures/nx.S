/* A writable stack must not be executable. No system calls, no payload:
   the only instruction at the test address is UD2 (a failing fallback). */
.intel_syntax noprefix
.text
entry:
    mov WORD PTR [rsp], 0x0b0f
    jmp rsp          /* expected: user instruction-fetch #PF, RIP = CR2 = RSP */
