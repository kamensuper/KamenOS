/* Same immutable RX page as the authenticated two-image process driver.
 * The only thread entry is .Lworker, not a guest-selected callback.
 * Every additional service return PC is independently checked in C. */
.macro gate op,name
    movl $(0x60001000+(\op-0x100)*8),%eax
    call *%rax
.globl kwin_ff_w_\name
kwin_ff_w_\name:
.endm
.org kwin_ff_duo_driver+0x100,0xcc
.globl kwin_ff_w_start
kwin_ff_w_start:
    subq $88,%rsp
    xor %ecx,%ecx
    xor %edx,%edx
    leaq .Lworker(%rip),%r8
    movl $0x7124,%r9d
    movq $0,32(%rsp)
    leaq 56(%rsp),%rax
    movq %rax,40(%rsp)
    gate 0x340,spawn
    testq %rax,%rax
    jz .Lfail_main
    movq %rax,%rbx
    cmpl $2003,56(%rsp)
    jne .Lfail_main
    movq %rbx,%rcx
    movl $1500,%edx
    gate 0x345,wait
    testl %eax,%eax
    jnz .Lfail_main
    movq %rbx,%rcx
    leaq 60(%rsp),%rdx
    gate 0x346,query
    testl %eax,%eax
    jz .Lfail_main
    cmpl $0x40027124,60(%rsp)
    jne .Lfail_main
    movq %rbx,%rcx
    gate 0x364,close
    testl %eax,%eax
    jz .Lfail_main
    movl 60(%rsp),%ebx
    addq $88,%rsp
    movl $2,%eax
    int $0x80
.globl kwin_ff_w_return
kwin_ff_w_return:
.Lfail_main:
    ud2

/* Paired modules have no static TLS directories. Notify in load order
 * on THREAD_ATTACH and reverse order on THREAD_DETACH. No process attach
 * or process detach is issued here. Only the RO entry cells are used. */
.macro notify base,index,reason,name,mark
    movabsq $\base,%rcx
    movl $\reason,%edx
    xor %r8d,%r8d
    xor %r9d,%r9d
    call *.Lentry_address+8*\index(%rip)
.globl kwin_ff_w_notify_\name
kwin_ff_w_notify_\name:
    movl %eax,%r11d
    movl $\mark,%r10d
    movl $0x412,%eax
    int $0x80
.globl kwin_ff_w_check_\name
kwin_ff_w_check_\name:
.endm
.org kwin_ff_duo_driver+0x200,0xcc
.globl kwin_ff_w_entry
kwin_ff_w_entry:
.Lworker:
    cmpl $0x7124,%ecx
    jne .Lfail_worker
    subq $40,%rsp
    notify 0x182000000,0,2,a,1
    notify 0x183000000,1,2,b,2
    gate 0x201,tid
    cmpl $2003,%eax
    jne .Lfail_worker
    cmpq %rax,%gs:0x48
    jne .Lfail_worker
    cmpq $0x4a000000,%gs:0x30
    jne .Lfail_worker
    notify 0x183000000,1,3,c,3
    notify 0x182000000,0,3,d,4
    addq $40,%rsp
    movl $0x40027124,%eax
    ret
.Lfail_worker:
    ud2
