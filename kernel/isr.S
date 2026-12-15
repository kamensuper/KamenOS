/* KamenOS kernel - interrupt entry stubs and embedded binary assets */
.altmacro
.section .text

.macro ISR_NOERR n
isr\n:
    pushq $0
    pushq $\n
    jmp isr_common
.endm
.macro ISR_ERR n
isr\n:
    pushq $\n
    jmp isr_common
.endm
.macro MKISR n
  .if (\n == 8) || (\n == 10) || (\n == 11) || (\n == 12) || (\n == 13) || (\n == 14) || (\n == 17) || (\n == 21) || (\n == 29) || (\n == 30)
    ISR_ERR \n
  .else
    ISR_NOERR \n
  .endif
.endm

.set i, 0
.rept 48
  MKISR %i
  .set i, i + 1
.endr

/* One diagnostic software interrupt, no hardware error code. This gate
   is only callable by CPL3 while a KWin test process is running. */
.global kwin_isr80
.type kwin_isr80,@function
kwin_isr80:
    pushq $0
    pushq $0x80
    jmp isr_common
.size kwin_isr80, .-kwin_isr80

isr_common:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %rbp
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    cld
    /* 15 saved GPRs + vector, error and RIP precede the hardware CS.
       For a CPL3 frame, install the trusted GS base before invoking C.
       No kernel-origin interrupt changes GS. Terminal Win64 traps resume
       via kwin_arch_leave, which restores the suspended kernel's MSRs. */
    testb $3, 144(%rsp)
    jz .Lkernel_gs
    swapgs
.Lkernel_gs:
    lfence
    movq %rsp, %rdi
    call isr_handler
    testb $3, 144(%rsp)
    jz .Lrestore
    swapgs
.Lrestore:
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rbp
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    addq $16, %rsp
    iretq

.global isr_ignore
isr_ignore:
    iretq

.section .data
.balign 8
.global isr_table
isr_table:
.macro ISRENT n
    .quad isr\n
.endm
.set i, 0
.rept 48
  ISRENT %i
  .set i, i + 1
.endr

.section .rodata
.balign 16
.global fonts_bin
fonts_bin:
    .incbin "build/fonts.bin"
.balign 16
.global icons_bin
icons_bin:
    .incbin "build/icons.bin"
.balign 16

.section .note.GNU-stack,"",@progbits
