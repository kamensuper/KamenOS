/* User-mode fixed loader. Each immutable CALL names one verified DllMain.
 * Inputs [module, attach|detach, NULL]. Only DllMain's BOOL crosses back. */
.section .rodata.kwin_ff_trio,"a",@progbits
.balign 16
.globl kwin_ff_trio_driver
.type kwin_ff_trio_driver,@object
kwin_ff_trio_driver:
.macro CRT_ENTRY idx,base
.org kwin_ff_trio_driver+80*\idx,0xcc
    movl $1,%edx
    jmp .Lsetup\idx
.org kwin_ff_trio_driver+80*\idx+0x10,0xcc
    xorl %edx,%edx
    jmp .Lsetup\idx
.org kwin_ff_trio_driver+80*\idx+0x20,0xcc
.Lsetup\idx:
    subq $40,%rsp
    movabsq $\base,%rcx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    jmp .Lcall\idx
.org kwin_ff_trio_driver+80*\idx+0x3a,0xcc
.Lcall\idx:
    call *.Lentry_addresses+8*\idx(%rip)
.globl kwin_ff_trio_return\idx
kwin_ff_trio_return\idx:
    movl %eax,%ebx
    addq $40,%rsp
    movl $2,%eax
    int $0x80
.globl kwin_ff_trio_exit\idx
kwin_ff_trio_exit\idx:
    ud2
.endm
CRT_ENTRY 0,0x182000000
CRT_ENTRY 1,0x183000000
CRT_ENTRY 2,0x181000000
.org kwin_ff_trio_driver+4096,0xcc
.Lentry_addresses:
.size kwin_ff_trio_driver,.-kwin_ff_trio_driver
.section .note.GNU-stack,"",@progbits
