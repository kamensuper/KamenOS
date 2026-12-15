#include "kwin_invoke.h"

u64 kwin_invoke_address(u32 op) {
    return op >= KWIN_OP_LOW && op < KWIN_OP_END ?
           KWIN_THUNK_VA + (op - KWIN_OP_LOW) * KWIN_THUNK_LEN : 0;
}
bool kwin_invoke_map(kwin_vm *vm) {
    u8 *bytes = kmalloc_try(KWIN_THUNK_BYTES);
    if (!bytes) return false;
    for (u32 op = KWIN_OP_LOW; op < KWIN_OP_END; ++op) {
        u8 *t = bytes + (op - KWIN_OP_LOW) * KWIN_THUNK_LEN;
        t[0] = 0xb8; /* mov eax,imm32; int 0x80; ret */
        t[1] = (u8)op; t[2] = (u8)(op >> 8); t[3] = 0; t[4] = 0;
        t[5] = 0xcd; t[6] = 0x80; t[7] = 0xc3;
    }
    bool ok = kwin_vm_map(vm, KWIN_THUNK_VA, KWIN_THUNK_BYTES,
                         KWIN_VM_R | KWIN_VM_X, bytes, KWIN_THUNK_BYTES);
    kfree(bytes);
    return ok;
}
bool kwin_invoke_args(const kwin_vm *vm, const struct regs *r, u32 count, u64 args[12]) {
    if (!r || !args || count > 12 || r->rax >= KWIN_OP_END) return false;
    u64 thunk = kwin_invoke_address((u32)r->rax);
    if (!thunk || r->rip != thunk + 7 || (r->rsp & 15) != 8 ||
        r->rsp >= KWIN_VM_END - 104 ||
        !kwin_vm_check(vm, r->rsp, 40, KWIN_VM_R | KWIN_VM_W))
        return false;
    args[0] = r->rcx; args[1] = r->rdx; args[2] = r->r8; args[3] = r->r9;
    for (u32 i = 4; i < 12; ++i) args[i] = 0;
    return count <= 4 || kwin_vm_read(vm, &args[4], r->rsp + 40, 8 * (count - 4));
}
bool kwin_invoke_args13(const kwin_vm *vm, const struct regs *r, u32 count, u64 args[13]) {
    if (count > 13 || !kwin_invoke_args(vm, r, count > 12 ? 12 : count, args)) return false;
    args[12] = 0;
    return count < 13 || kwin_vm_read(vm, &args[12], r->rsp + 104, sizeof args[12]);
}
bool kwin_invoke_callback(const kwin_vm *vm, struct regs *r, u64 fn, u64 a, u64 b, u64 c, u64 d) {
    u64 back;
    if (!r || !kwin_vm_check(vm, fn, 1, KWIN_VM_R | KWIN_VM_X) ||
        !kwin_vm_read(vm, &back, r->rsp, 8) ||
        !kwin_vm_check(vm, back, 1, KWIN_VM_R | KWIN_VM_X))
        return false;
    r->rip = fn; r->rcx = a; r->rdx = b; r->r8 = c; r->r9 = d;
    return true;
}
