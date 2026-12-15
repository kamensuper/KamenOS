/* Private CPL3 calls, supervisor chooses only the fixed signed TLS and
 * address-of-entry-point cells at +4096. Never use a writable guest slot.
 * Conventional Win64 home space; no arguments to the main CRT startup. */
.section .rodata.kwin_ff_exe,"a",@progbits
.balign 16
.globl kwin_ff_exe_driver
.type kwin_ff_exe_driver,@object
kwin_ff_exe_driver:
.macro START id,off
.org kwin_ff_exe_driver+\off,0xcc
    movl $1,%edx
    jmp .Lsetup\id
.org kwin_ff_exe_driver+\off+0x10,0xcc
    xorl %edx,%edx
    jmp .Lsetup\id
.org kwin_ff_exe_driver+\off+0x20,0xcc
.Lsetup\id:
    subq $40,%rsp
.if \id==0
    xorl %ecx,%ecx
    xorl %edx,%edx
.else
    movabsq $0x140000000,%rcx
.endif
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    jmp .Lcall\id
.org kwin_ff_exe_driver+\off+0x3a,0xcc
.Lcall\id:
    call *.Lentry_addresses+8*\id(%rip)
.globl kwin_ff_exe_return\id
kwin_ff_exe_return\id:
    movl %eax,%ebx
    addq $40,%rsp
    movl $2,%eax
    int $0x80
.globl kwin_ff_exe_exit\id
kwin_ff_exe_exit\id:
    ud2
.endm
START 0,0
START 1,0x100
START 2,0x150
.org kwin_ff_exe_driver+4096,0xcc
.Lentry_addresses:
.size kwin_ff_exe_driver,.-kwin_ff_exe_driver
.section .note.GNU-stack,"",@progbits
