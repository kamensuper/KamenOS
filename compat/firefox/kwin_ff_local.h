/* Fiber-local and one-time initialization services for a private launch.
 * One default fiber per trusted thread; no untrusted fiber conversion. */
#pragma once
#include "kwin_process.h"
#include "kwin_invoke.h"
#define KWIN_LOCAL_RETURN UINT64_C(0x4e220000)
#define KWIN_LOCAL_FLS 128u
#define KWIN_LOCAL_ONCE 256u
#define KWIN_LOCAL_DEPTH 8u
enum kwin_ff_local_op {
    KFLO_FlsAlloc = 0x2c1,
    KFLO_FlsFree,
    KFLO_FlsGetValue,
    KFLO_FlsSetValue,
    KFLO_InitOnceExecuteOnce,
    KFLO_RtlRunOnceExecuteOnce,
    KFLO_RtlRunOnceInitialize,
    KFLO_RETURN
};
typedef bool (*kwin_ff_local_target)(void *ctx,const kwin_vm *owner,u64 dest);
struct kwin_ff_local_bank;
struct kwin_ff_local {
    kwin_vm *owner;
    struct kwin_ff_local_bank *bank;
    kwin_ff_local_target approved;
    void *policy;
};
bool kwin_ff_local_enable(struct kwin_ff_local *s,kwin_vm *vm);
/* Bind once after seal. A predicate must check the actual owner, live guard,
 * current context and allowed callback address, NOT just RX permissions. */
bool kwin_ff_local_guard(struct kwin_ff_local *s,void *ctx,kwin_ff_local_target approved);
void kwin_ff_local_release(struct kwin_ff_local *s);
bool kwin_ff_local_op(u64 op);
u64 kwin_ff_local_import(const struct kwin_ff_local *s,const char *dll,
                         const char *name,u16 ordinal);
bool kwin_ff_local_call(struct kwin_ff_local *s,struct kwin_process *p,struct regs *r);
/* No process success may be reported while a callback is pending. */
bool kwin_ff_local_pending(const struct kwin_ff_local *s);
/* Retirement drain: one actual active worker value at a time; the
 * caller must run nonzero approved callbacks in the worker's context. */
bool kwin_ff_local_worker_pop(struct kwin_ff_local *,const struct kwin_process *,u64 *fn,u64 *value);
bool kwin_ff_local_worker_empty(const struct kwin_ff_local *s,const struct kwin_process *p);
bool kwin_ff_local_drained(const struct kwin_ff_local *s);
