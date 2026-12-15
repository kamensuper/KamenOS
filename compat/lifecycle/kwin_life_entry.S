/* Relocation-free CPL3 wrapper for a Win64 DLL entry point. This is native
 * KamenOS platform glue, NOT part of the unmodified PE clients or DLLs.
 * Caller verifies the process mapping, entry page, frame and return site. */
.section .rodata.kwin_life,"a",@progbits
.balign 16
.globl kwin_life_page
.type kwin_life_page,@object
kwin_life_page:
    /* Entry RSP mod 16 = 8. Four guest-only values in the home area. */
    movq 8(%rsp),%rax
    movq 16(%rsp),%rcx
    movl 24(%rsp),%edx
    movq 32(%rsp),%r8
    subq $40,%rsp
    call *%rax
    addq $40,%rsp
    movl %eax,%ebx
    movl $2,%eax
    int $0x80
.globl kwin_life_return
kwin_life_return:
    ud2
.org kwin_life_page+4096,0xcc
.size kwin_life_page,.-kwin_life_page
.section .note.GNU-stack,"",@progbits
