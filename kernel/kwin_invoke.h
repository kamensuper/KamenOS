/* Extended trusted Win64 RX thunk service. */
#pragma once
#include "kwin_vm.h"
#define KWIN_OP_LOW  0x100u
#define KWIN_OP_END  0x400u
#define KWIN_THUNK_VA 0x60001000ULL
#define KWIN_THUNK_LEN 8u
#define KWIN_THUNK_BYTES ((KWIN_OP_END - KWIN_OP_LOW) * KWIN_THUNK_LEN)

bool kwin_invoke_map(kwin_vm *vm);
u64 kwin_invoke_address(u32 op);
/* Validate the thunk origin and supply at most twelve checked ABI args. */
bool kwin_invoke_args(const kwin_vm *vm, const struct regs *r, u32 count, u64 args[12]);
/* StretchDIBits has thirteen integer arguments. Preserve the old twelve
 * argument ABI for all other callers, including the independent DLL lab. */
bool kwin_invoke_args13(const kwin_vm *vm, const struct regs *r, u32 count, u64 args[13]);
/* Tailcall a checked Win64 four-argument callback with the original user return slot. */
bool kwin_invoke_callback(const kwin_vm *vm, struct regs *r, u64 fn, u64 a, u64 b, u64 c, u64 d);
