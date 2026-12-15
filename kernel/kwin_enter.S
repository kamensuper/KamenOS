/* KamenOS: one synchronous x86-64 CPL3 invocation. This file owns neither
   an address space nor user bytes; only a sealed VM from the kernel caller
   may supply a CR3. Interrupts are masked on both kernel-side edges. */
.section .bss
.balign 16
kwin_saved_rsp:
    .quad 0
.balign 16
kwin_saved_fx:
    .zero 512

/* FXSAVE image: reset x87 state and MXCSR, empty tags, zero SIMD data. */
.section .rodata
.balign 16
kwin_clean_fx:
    .word 0x037f
    .zero 22
    .long 0x1f80
    .zero 484

.section .text

/* Preserve the kernel's own bases on the suspended supervisor stack. The
   user frame never contains them. RDMSR/WRMSR clobber eax:edx and ecx. */
.macro kwin_save_msr index
    movl $\index, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    pushq %rax
.endm
.macro kwin_write_msr index
    movq %rax, %rdx
    shrq $32, %rdx
    movl $\index, %ecx
    wrmsr
.endm

.global kwin_arch_enter
.type kwin_arch_enter,@function
kwin_arch_enter:
    /* SysV rdi=private CR3, rsi=entry, rdx=initial user RSP,
       rcx=validated user TEB (zero for the original console probes). */
    pushq %rbp
    pushq %rbx
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    movq %rdx, %r9
    movq %rcx, %r8
    kwin_save_msr 0xc0000102          /* IA32_KERNEL_GS_BASE */
    kwin_save_msr 0xc0000100          /* IA32_FS_BASE */
    kwin_save_msr 0xc0000101          /* IA32_GS_BASE */
    movq %rax, %r10
    movq %cr2, %rax
    pushq %rax
    movq %cr3, %rax
    pushq %rax
    movq %rsp, kwin_saved_rsp(%rip)
    fxsave64 kwin_saved_fx(%rip)
    fxrstor64 kwin_clean_fx(%rip)

    /* No kernel frame, register contents or borrowed flags enter user mode.
       IOPL=0, IF=1, TF/DF/AC/NT/VM clear. No I/O bitmap privileges. */
    pushq $0x1b
    pushq %r9
    pushq $0x202
    pushq $0x23
    pushq %rsi
    movq %rdi, %cr3
    movw $0x1b, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    /* Segment loads can clear the hidden base. Set bases only afterwards.
       On each user interrupt isr_common swaps back to the trusted base
       before entering any kernel C code. The inverse swap happens only
       when actually returning to CPL3; terminal exits restore all MSRs. */
    xorl %eax, %eax
    kwin_write_msr 0xc0000100
    movq %r10, %rax
    kwin_write_msr 0xc0000102
    movq %r8, %rax
    kwin_write_msr 0xc0000101
    xorl %eax, %eax
    xorl %ebx, %ebx
    xorl %ecx, %ecx
    xorl %edx, %edx
    xorl %edi, %edi
    xorl %esi, %esi
    xorl %ebp, %ebp
    xorl %r8d, %r8d
    xorl %r9d, %r9d
    xorl %r10d, %r10d
    xorl %r11d, %r11d
    xorl %r12d, %r12d
    xorl %r13d, %r13d
    xorl %r14d, %r14d
    xorl %r15d, %r15d
    iretq
.size kwin_arch_enter, .-kwin_arch_enter

/* Called only on a terminal trap on TSS.RSP0. Do NOT IRET through a
   user-provided stack on exit. Resume the suspended trusted SysV caller
   with the original high-half stack, CR3 (including PWT/PCD) and FPU. */
.global kwin_arch_leave
.type kwin_arch_leave,@function
kwin_arch_leave:
    cli
    cld
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %fs
    movw %ax, %gs
    movw %ax, %ss
    movq kwin_saved_rsp(%rip), %rsp
    movq $0, kwin_saved_rsp(%rip)
    popq %rax
    movq %rax, %cr3
    popq %rax
    movq %rax, %cr2
    popq %rax
    kwin_write_msr 0xc0000101
    popq %rax
    kwin_write_msr 0xc0000100
    popq %rax
    kwin_write_msr 0xc0000102
    fxrstor64 kwin_saved_fx(%rip)
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rbx
    popq %rbp
    ret
.size kwin_arch_leave, .-kwin_arch_leave
.section .note.GNU-stack,"",@progbits
