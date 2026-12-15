/* A KamenOS user-side CFG calibration client, NOT a part of Firefox.
 * The next separately mapped R/NX page holds check, dispatch and targets.
 * No writable data, synthetic kernel frames or guest PE instructions. */
.section .rodata.kwin_ff_control,"a",@progbits
.balign 16
.globl kwin_ff_control_page
.type kwin_ff_control_page,@object
kwin_ff_control_page:
    subq $40,%rsp
    movq .Larguments+16(%rip),%rcx
    movl $0x46584b4f,%eax
    movl $0x2468,%edx
    movl $0x1357,%r8d
    movl $0x5317,%r9d
    call *.Larguments(%rip)
.globl kwin_ff_control_check
kwin_ff_control_check:
    cmpl $0x46584b4f,%eax
    jne .Lbad
    cmpq .Larguments+16(%rip),%rcx
    jne .Lbad
    movq .Larguments+24(%rip),%rax
    movl $0x6172,%ecx
    call *.Larguments+8(%rip)
.globl kwin_ff_control_dispatch
kwin_ff_control_dispatch:
    movq %rax,%rbx
    addq $40,%rsp
    movl $2,%eax
    int $0x80
.globl kwin_ff_control_return
kwin_ff_control_return:
.Lbad:
    ud2
.org kwin_ff_control_page+4096,0xcc
.Larguments:
.size kwin_ff_control_page,.-kwin_ff_control_page
.section .note.GNU-stack,"",@progbits
