/* Signed mozglue.dll: optional process-private dynamic services. The compiler
 * helper (not this backend) owns every guest module-handle and IAT store. */
#pragma once
#include "kwin_ff_pair.h"
#include "../dll/kwin_dll.h"
#define KFD_WINMM UINT64_C(0x4e130000)
#define KFD_BEGIN 0x1ebu
#define KFD_END 0x1ecu
#define KFD_TIME 0x1edu /* Firefox.exe only. Not granted by the DLL policy. */
struct kwin_ff_delay_clock;
struct kwin_process;
struct kwin_ff_delay {
    kwin_vm *owner;
    struct kwin_dll_registry *registry;
    struct kwin_ff_delay_clock *clock;
    const u8 *immutable;
    u32 grants,calls[2];
};
/* Before registry link and VM seal, after authenticating the ordinary chain.
 * Registry indices 5=mozglue, 6=ntdll; append WINMM at 7. A failed prepare
 * requires discarding the candidate VM/registry. Keep immutable stage alive. */
bool kwin_ff_delay_prepare(struct kwin_ff_delay *s,kwin_vm *vm,
    struct kwin_dll_registry *reg,const struct kwin_ff_pair_input *moz);
void kwin_ff_delay_release(struct kwin_ff_delay *s);
/* Query after ordinary builtin resolution. Only typed WINMM by name. */
u64 kwin_ff_delay_service(void *ctx,const char *dll,const char *name,u16 ordinal);
/* After successful kwin_dll_call, pass the saved op, RCX, RDX and returned RAX.
 * Ignore unrelated calls. False means stop the candidate, never grant. */
bool kwin_ff_delay_observe(struct kwin_ff_delay *s,u64 op,u64 module,u64 symbol,u64 result);
/* Check pre-entry and each checkpoint. The helper loads/sets a handle before
 * resolving a procedure. No missing module/procedure may be substituted. */
bool kwin_ff_delay_validate(const struct kwin_ff_delay *s);
bool kwin_ff_delay_permits(const struct kwin_ff_delay *s,u64 op);
bool kwin_ff_delay_call(struct kwin_ff_delay *s,struct kwin_process *p,struct regs *r);
