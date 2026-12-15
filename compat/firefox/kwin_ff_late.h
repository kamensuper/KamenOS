/* Five-image EXE + Mozilla dynamic resolution. Alternative to, not layered
 * on top of, the four-image loader's kwin_ff_delay_prepare(). */
#pragma once
#include "kwin_ff_delay.h"
#include "kwin_ff_folders.h"
#include "kwin_ff_token.h"
#include "kwin_ff_registry.h"
#include "kwin_userobjects.h"
#include "kwin_winrt.h"
struct kwin_ff_ui;
struct kwin_ff_late_providers {
    struct kwin_ff_token *token;
    struct kwin_ff_registry *keys;
    struct kwin_userobjects *objects;
    struct kwin_winrt *com;
    struct kwin_ff_identity *files;
    struct kwin_ff_ui *ui; /* optional; already bound by post-WM GUI startup */
};
struct kwin_ff_late_bank;
struct kwin_ff_late {
    kwin_vm *owner;
    struct kwin_dll_registry *graph;
    struct kwin_ff_late_bank *bank;
    u32 available[2],granted[2],calls[2];
};
/* After authenticated ordinary proof + services + private scratch, before
 * linking, mapping or sealing. Main at 0, kernel32 at 1, runtime trio 2..4,
 * Mozilla at 5, ntdll at 6. Appends available builtins at 7..11.
 * Inputs in EXE then mozglue order, preferred, pristine and retained.
 * Discard the entire private candidate on any construction failure. */
bool kwin_ff_late_prepare(struct kwin_ff_late *s,kwin_vm *vm,
    struct kwin_dll_registry *graph,const struct kwin_ff_pair_input inputs[2],
    const struct kwin_ff_late_providers *providers);
void kwin_ff_late_release(struct kwin_ff_late *s);
bool kwin_ff_late_validate(const struct kwin_ff_late *s);
u64 kwin_ff_late_service(void *ctx,const char *dll,const char *name,u16 ordinal);
/* Call only after a genuine trusted kwin_dll_call. Pass the original trap
 * frame and returned RAX, not a reconstruction from post-call contents.
 * Any false observation or validation is terminal, not a fallback. */
bool kwin_ff_late_observe(struct kwin_ff_late *s,const struct regs *request,u64 result);
/* Additional gate, never replaces the live CFG, stack, process, caller and
 * selector checks. caller is an already validated return PC in the PE. */
bool kwin_ff_late_permits(const struct kwin_ff_late *s,u64 op,u64 caller);
bool kwin_ff_late_call(struct kwin_ff_late *s,struct kwin_process *p,
                       struct kwin_profile *profile,struct regs *r);
