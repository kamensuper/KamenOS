/* Supervisor-only CPU accounting, for one synchronous Win64 process. */
#pragma once
#include "kwin_invoke.h"
#include "kwin_process.h"

enum { KUS_GetProcessTimes=0x2f2 };
enum kwin_usage_phase { KUS_STOPPED=0,KUS_USER,KUS_KERNEL,KUS_WAIT };
struct kwin_usage {
    const kwin_vm *owner;
    /* Only while an explicitly same-process scheduled entry is active. */
    const struct kwin_process *scheduled;
    u64 teb,created,kernel_us,user_us,last_us;
    enum kwin_usage_phase phase;
    bool fault;
};
bool kwin_usage_enable(struct kwin_usage *,const kwin_vm *);
void kwin_usage_release(struct kwin_usage *);
u64 kwin_usage_import(const struct kwin_usage *,const char *dll,const char *name,u16 ordinal);
bool kwin_usage_op(u64 op);
/* The handle broker supplies access_error for the exact interrupted caller;
 * never pass guest-provided authorization. */
bool kwin_usage_call(struct kwin_usage *,struct kwin_process *,struct regs *,u32 access_error);

/* Called only by a single-owner entry gate. Neither counters nor clocks
 * are mapped in the guest. The caller retains the bank between invocations. */
bool kwin_usage_admits(const struct kwin_usage *,u64 cr3_pa,u64 teb);
void kwin_usage_transition(struct kwin_usage *,enum kwin_usage_phase next);
