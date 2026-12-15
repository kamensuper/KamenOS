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
    movq $4,32(%rsp)
    leaq 56(%rsp),%rax
    movq %rax,40(%rsp)
    gate 0x2de,spawn
    testq %rax,%rax
    jz .Lfail_main
    movq %rax,%rbx
    cmpl $2003,56(%rsp)
    jne .Lfail_main
    movq %rbx,%rcx
    call .Lread_ctx
    gate 0x2ed,resume
    cmpl $1,%eax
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

.org kwin_ff_duo_driver+0x200,0xcc
.globl kwin_ff_w_entry
kwin_ff_w_entry:
.Lworker:
    cmpl $0x7124,%ecx
    jne .Lfail_worker
    subq $40,%rsp
    gate 0x201,tid
    cmpl $2003,%eax
    jne .Lfail_worker
    cmpq %rax,%gs:0x48
    jne .Lfail_worker
    cmpq $0x4a000000,%gs:0x30
    jne .Lfail_worker
    movl $0x40027124,%ecx
    gate 0x2df,end
.Lfail_worker:
    ud2

.org kwin_ff_duo_driver+0x300,0xcc
.Lread_ctx:
    /* Win64 home + aligned 1232-byte CONTEXT + 8-byte pad. Query
       before ResumeThread, using the flags observed in MOZGLUE. */
    subq $0x4f8,%rsp
    leaq 32(%rsp),%rdx
    movl $0x10000b,48(%rdx)
    gate 0x32d,context
    cmpl $1,%eax
    jne .Lbad_ctx
    leaq 32(%rsp),%rdx
    cmpl $0x10000b,48(%rdx)
    jne .Lbad_ctx
    cmpl $0x1f80,52(%rdx)
    jne .Lbad_ctx
    cmpw $0x23,56(%rdx)
    jne .Lbad_ctx
    cmpw $0x1b,66(%rdx)
    jne .Lbad_ctx
    cmpl $0x202,68(%rdx)
    jne .Lbad_ctx
    cmpq $0x6effffd8,152(%rdx)
    jne .Lbad_ctx
    cmpq $0x4e230000,248(%rdx)
    jne .Lbad_ctx
    movq %rbx,%rcx
    addq $0x4f8,%rsp
    ret
.Lbad_ctx:
    ud2
