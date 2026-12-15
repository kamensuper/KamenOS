/* KamenOS user-mode loader for four exact authenticated DLLs.
 * Index 3 is the void mozglue TLS callback; its EAX is ignored.
 * All other indices invoke DllMain. No Firefox executable entry. */
.section .rodata.kwin_ff_quad,"a",@progbits
.balign 16
.globl kwin_ff_quad_driver
.type kwin_ff_quad_driver,@object
kwin_ff_quad_driver:
.macro CRT_ENTRY idx,base
.org kwin_ff_quad_driver+80*\idx,0xcc
    movl $1,%edx
    jmp .Lsetup\idx
.org kwin_ff_quad_driver+80*\idx+0x10,0xcc
    xorl %edx,%edx
    jmp .Lsetup\idx
.org kwin_ff_quad_driver+80*\idx+0x20,0xcc
.Lsetup\idx:
    subq $40,%rsp
    movabsq $\base,%rcx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    jmp .Lcall\idx
.org kwin_ff_quad_driver+80*\idx+0x3a,0xcc
.Lcall\idx:
    call *.Lentry_addresses+8*\idx(%rip)
.globl kwin_ff_quad_return\idx
kwin_ff_quad_return\idx:
    movl %eax,%ebx
    addq $40,%rsp
    movl $2,%eax
    int $0x80
.globl kwin_ff_quad_exit\idx
kwin_ff_quad_exit\idx:
    ud2
.endm
CRT_ENTRY 0,0x182000000
CRT_ENTRY 1,0x183000000
CRT_ENTRY 2,0x181000000
CRT_ENTRY 3,0x180000000
CRT_ENTRY 4,0x180000000
.org kwin_ff_quad_driver+4096,0xcc
.Lentry_addresses:
.size kwin_ff_quad_driver,.-kwin_ff_quad_driver
.section .note.GNU-stack,"",@progbits
