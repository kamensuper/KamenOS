/* Original Win64 console bridge, copied (not aliased) to a user RX page.
 * Keep this data section self-contained: no relocations or kernel addresses.
 * KamenOS's int 0x80 saves all GPRs except the result in RAX. The asm never
 * dereferences a guest pointer at kernel privilege. Unused bytes trap.
 *
 * Microsoft x64: integer args RCX, RDX, R8, R9, then [RSP+40]. The caller
 * reserves 32 bytes of home space after its return address. RBX is nonvolatile.
 */
#include "kwin_bind.h"
.section .rodata.kwin_bridge,"a",@progbits
.balign 16
.globl kwin_bridge_page
.type kwin_bridge_page,@object
kwin_bridge_page:
.org kwin_bridge_page + KWIN_GETSTD_OFF, 0xcc
    /* GetStdHandle(DWORD): opaque console tokens; no stdin is connected. */
    movl $0x40, %eax
    cmpl $-11, %ecx
    je .Lhandle
    movl $0x44, %eax
    cmpl $-12, %ecx
    je .Lhandle
    xorl %eax, %eax
    cmpl $-10, %ecx
    je .Lhandle
    movq $-1, %rax                   /* INVALID_HANDLE_VALUE */
.Lhandle:
    ret

.org kwin_bridge_page + KWIN_WRITEFILE_OFF, 0xcc
    /* WriteFile(HANDLE, buffer, DWORD count, DWORD *written, OVERLAPPED *).
     * Synchronous only. Like Win32, clear *written before checking arguments.
     * Any invalid output pointer faults in CPL3, not in the host callback. */
    testq %r9, %r9
    jz .Lfail
    movl $0, (%r9)
    cmpq $0, 40(%rsp)
    jne .Lfail
    cmpq $0x40, %rcx
    je .Lconsole
    cmpq $0x44, %rcx
    jne .Lfail
.Lconsole:
    cmpl $4096, %r8d
    ja .Lfail
    testl %r8d, %r8d
    jz .Lok                          /* zero-length synchronous write */
    testq %rdx, %rdx
    jz .Lfail
    movq %rbx, %r10
    movq %rdx, %rbx
    movl %r8d, %ecx
    movl $3, %eax
    int $0x80                        /* checked console write: RBX, RCX */
    movq %r10, %rbx
    cmpq %rcx, %rax
    jne .Lfail                       /* diagnostic transport is all-or-error */
    movl %eax, (%r9)
.Lok:
    movl $1, %eax
    ret
.Lfail:
    xorl %eax, %eax
    ret

.org kwin_bridge_page + KWIN_EXITPROCESS_OFF, 0xcc
    /* ExitProcess(UINT): the diagnostic context has a single thread. */
    movl %ecx, %ebx
    movl $2, %eax
    int $0x80
    ud2                              /* nonreturning */
.org kwin_bridge_page + KWIN_BRIDGE_BYTES, 0xcc
.size kwin_bridge_page, .-kwin_bridge_page
.section .note.GNU-stack,"",@progbits
