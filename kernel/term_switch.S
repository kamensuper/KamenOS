/* Cooperative switch at a normal SysV call boundary. The kernel uses no
   floating point/SIMD registers. No switch occurs in an interrupt handler. */
.text
.global term_switch
.type term_switch,@function
term_switch:
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rsp, (%rdi)
    movq %rsi, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size term_switch, .-term_switch
.section .note.GNU-stack,"",@progbits
