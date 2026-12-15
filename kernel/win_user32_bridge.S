/*
 * Copied to a private, read-only executable *user* page at KWU_GATE_VA.
 * A completed synchronous WNDPROC has returned normally using its own
 * Win64 shadow area. Keep the LRESULT in RCX while selecting the private
 * service; the kernel matches RIP, RSP and VM against its continuation.
 * No imports, host addresses, writable data, or cross-page relocations.
 */
#include "win_user32.h"
.section .rodata.kwu_bridge,"a",@progbits
.balign 16
.globl kwu_guest_gate
.type kwu_guest_gate,@object
kwu_guest_gate:
    movq %rax, %rcx
    movl $KWU_COMPLETE, %eax
    int $0x80
    .if (. - kwu_guest_gate) != KWU_GATE_AFTER
        .error "callback return offset disagrees with USER32 gate"
    .endif
    ud2
.org kwu_guest_gate + 4096, 0xcc
.size kwu_guest_gate, .-kwu_guest_gate
.section .note.GNU-stack,"",@progbits
