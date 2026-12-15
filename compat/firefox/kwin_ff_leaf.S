/* KamenOS user diagnostic caller. The only indirect call is immutable, from
 * the same loader site for both PROCESS_ATTACH and PROCESS_DETACH. The next
 * RO/NX page contains exactly the verified entry address of the signed DLL. */
.section .rodata.kwin_ff_leaf,"a",@progbits
.balign 16
.globl kwin_ff_leaf_driver
.type kwin_ff_leaf_driver,@object
kwin_ff_leaf_driver:
    movl $1,%edx
    jmp .Lcall
.org kwin_ff_leaf_driver+0x10,0xcc
    xorl %edx,%edx
    jmp .Lcall
.org kwin_ff_leaf_driver+0x20,0xcc
.Lcall:
    subq $40,%rsp
    movabsq $0x182000000,%rcx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    jmp .Lentry
.org kwin_ff_leaf_driver+0x3a,0xcc
.Lentry:
    call *.Lentry_address(%rip)
.globl kwin_ff_leaf_return
kwin_ff_leaf_return:
    movl %eax,%ebx
    addq $40,%rsp
    movl $2,%eax
    int $0x80
.globl kwin_ff_leaf_exit
kwin_ff_leaf_exit:
    ud2
.org kwin_ff_leaf_driver+4096,0xcc
.Lentry_address:
.size kwin_ff_leaf_driver,.-kwin_ff_leaf_driver
.section .note.GNU-stack,"",@progbits
