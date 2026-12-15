/* Optional post-wm_init Win64 desktop. It is not a headless fallback. */
#pragma once
#include "kwin_process.h"
#include "kwin_invoke.h"
#include "win_user32.h"

struct kwin_ff_ui {
    kwin_vm *owner;
    const struct kwin_process *process;
    kwu_target_fn approved;
    void *guard;
    u64 cr3;
    u32 calls,peeks,defaults,completions;
    bool failed;
};
/* Prepare after the thunk map, before delay lookup or sealing. A failure
 * invalidates that candidate VM. Bind with the same live target authority
 * used by the signed loader after sealing and before executing user code.
 * Release on every path before destroying the process or VM. */
bool kwin_ff_ui_prepare(struct kwin_ff_ui *,kwin_vm *vm);
bool kwin_ff_ui_bind(struct kwin_ff_ui *,const struct kwin_process *,
                     kwu_target_fn approved,void *guard);
void kwin_ff_ui_release(struct kwin_ff_ui *);
bool kwin_ff_ui_bound(const struct kwin_ff_ui *);
bool kwin_ff_ui_idle(const struct kwin_ff_ui *);
/* Exactly two eligible USER32 calls in mozglue's private late-load route.
 * The upper dispatcher is responsible for a valid module and import grant. */
u64 kwin_ff_ui_startup_import(void *ctx,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_ui_startup_call(void *ctx,struct kwin_process *,struct regs *);
/* General GUI only: not a grant for the signed two-entry startup route.
 * Completion is a separate internal gate, never resolvable by name. */
u64 kwin_ff_ui_import(const struct kwin_ff_ui *,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_ui_op(u64 op);
bool kwin_ff_ui_call(struct kwin_ff_ui *,struct kwin_process *,struct regs *);
