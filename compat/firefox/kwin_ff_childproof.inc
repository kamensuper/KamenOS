/* KamenOS' own two immutable Win64 test routines; no copied PE code.
 * The child has a separate RX page and a distinct CR3. */
.macro child_service op,name
    movl $(0x60001000+(\op-0x100)*8),%eax
    call *%rax
.globl kwin_fc_\name
kwin_fc_\name:
.endm
.org kwin_ff_duo_driver+0x400,0xcc
.globl kwin_fc_parent
kwin_fc_parent:
    subq $344,%rsp
    movl $0x152467,0x6fffdb00
    leaq 80(%rsp),%rdi
    movl $33,%ecx
    xorl %eax,%eax
    rep stosq
    movl $104,80(%rsp)
    leaq .Lchild_name(%rip),%rsi
    leaq 224(%rsp),%rdi
    movl $(.Lchild_after-.Lchild_name),%ecx
    rep movsb
    leaq 224(%rsp),%rdx
    xorl %r8d,%r8d
    xorl %r9d,%r9d
    movq $0,32(%rsp)
    movq $0x404,40(%rsp)
    movq $0,48(%rsp)
    movq $0,56(%rsp)
    leaq 80(%rsp),%rax
    movq %rax,64(%rsp)
    leaq 192(%rsp),%rax
    movq %rax,72(%rsp)
    leaq .Lchild_path(%rip),%rcx
    child_service 0x352,create
    cmpl $1,%eax
    jne .Lbad_parent
    cmpl $1002,208(%rsp)
    jne .Lbad_parent
    cmpl $2004,212(%rsp)
    jne .Lbad_parent
    movq 192(%rsp),%rcx
    xorl %edx,%edx
    child_service 0x345,peek
    cmpl $258,%eax
    jne .Lbad_parent
    movq 200(%rsp),%rcx
    child_service 0x2ed,resume
    cmpl $1,%eax
    jne .Lbad_parent
    movq 192(%rsp),%rcx
    movl $1500,%edx
    child_service 0x345,wait
    testl %eax,%eax
    jne .Lbad_parent
    movq 192(%rsp),%rcx
    leaq 216(%rsp),%rdx
    child_service 0x2d9,status
    cmpl $1,%eax
    jne .Lbad_parent
    cmpl $0x00c41234,216(%rsp)
    jne .Lbad_parent
    cmpl $0x152467,0x6fffdb00
    jne .Lbad_parent
    cmpq $1001,%gs:0x40
    jne .Lbad_parent
    cmpq $2002,%gs:0x48
    jne .Lbad_parent
    movq 200(%rsp),%rcx
    child_service 0x364,close_thread
    testl %eax,%eax
    jz .Lbad_parent
    movq 192(%rsp),%rcx
    child_service 0x364,close_process
    testl %eax,%eax
    jz .Lbad_parent
    movl 216(%rsp),%ebx
    addq $344,%rsp
    movl $2,%eax
    int $0x80
.globl kwin_fc_return
kwin_fc_return:
.Lbad_parent:
    ud2
.Lchild_name:
    .short 34
    .short 67,58,92,75,97,109,101,110,79,83,92,99,104,105,108,100,99,104,101,99,107,46,101,120,101
    .short 34,0
.Lchild_after:
.Lchild_path:
    .short 67,58,92,75,97,109,101,110,79,83,92,99,104,105,108,100,99,104,101,99,107,46,101,120,101,0

.pushsection .rodata.kwin_ff_child,"a",@progbits
.balign 16
.globl kwin_fc_page
.type kwin_fc_page,@object
kwin_fc_page:
.org kwin_fc_page+0x800,0xcc
.globl kwin_fc_child
kwin_fc_child:
    subq $40,%rsp
    cmpl $0,0x6fffdb00
    jne .Lbad_child
    cmpq $1002,%gs:0x40
    jne .Lbad_child
    cmpq $2004,%gs:0x48
    jne .Lbad_child
    child_service 0x200,pid
    cmpl $1002,%eax
    jne .Lbad_child
    child_service 0x201,tid
    cmpl $2004,%eax
    jne .Lbad_child
    movl $0x216574,0x6fffdb00
    movl $0x00c41234,%ecx
    child_service 0x354,exit
.Lbad_child:
    ud2
.org kwin_fc_page+4096,0xcc
.size kwin_fc_page,.-kwin_fc_page
.popsection
