/* Win64 user driver. Immutable, fixed callsites: no targets, flags, stack
 * or CPU state accepted from a PE. The next RO/NX page has two addresses. */
.section .rodata.kwin_ff_duo,"a",@progbits
.balign 16
.globl kwin_ff_duo_driver
.type kwin_ff_duo_driver,@object
kwin_ff_duo_driver:
    movl $1,%edx
    jmp .Lfirst
.org kwin_ff_duo_driver+0x10,0xcc
    xorl %edx,%edx
    jmp .Lfirst
.org kwin_ff_duo_driver+0x20,0xcc
.Lfirst:
    subq $40,%rsp
    movabsq $0x182000000,%rcx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    jmp .Lentry0
.org kwin_ff_duo_driver+0x3a,0xcc
.Lentry0:
    call *.Lentry_address(%rip)
.globl kwin_ff_duo_return0
kwin_ff_duo_return0:
    movl %eax,%ebx
    addq $40,%rsp
    movl $2,%eax
    int $0x80
.globl kwin_ff_duo_exit0
kwin_ff_duo_exit0:
    ud2
.org kwin_ff_duo_driver+0x50,0xcc
    movl $1,%edx
    jmp .Lsecond
.org kwin_ff_duo_driver+0x60,0xcc
    xorl %edx,%edx
    jmp .Lsecond
.org kwin_ff_duo_driver+0x70,0xcc
.Lsecond:
    subq $40,%rsp
    movabsq $0x183000000,%rcx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    jmp .Lentry1
.org kwin_ff_duo_driver+0x8a,0xcc
.Lentry1:
    call *.Lentry_address+8(%rip)
.globl kwin_ff_duo_return1
kwin_ff_duo_return1:
    movl %eax,%ebx
    addq $40,%rsp
    movl $2,%eax
    int $0x80
.globl kwin_ff_duo_exit1
kwin_ff_duo_exit1:
    ud2
#if defined(KWIN_FF_CRT_WORKER)
#include "kwin_ff_spawnproof.inc"
#elif defined(KWIN_FF_DUO_WORKER)
#include "kwin_ff_worker.inc"
#endif
#ifdef KWIN_FF_CHILD_SCHEDULER
#include "kwin_ff_childproof.inc"
#endif
.org kwin_ff_duo_driver+4096,0xcc
.Lentry_address:
.size kwin_ff_duo_driver,.-kwin_ff_duo_driver
.section .note.GNU-stack,"",@progbits
