/* Only a supervisor-admitted, already built, independently sealed child.
 * An ordinary namespace without this paired scheduler has no such route. */
#pragma once
#include "kwin_ff_job.h"
#include "kwin_enter.h"
#define KFC_CreateProcessW 0x352u
#define KFC_ExitProcess 0x354u
struct kwin_ff_child;
/* Non-NULL terminal is the exact child ExitProcess trap. The supervisor
 * must additionally require its own normal guest teardown authority. */
typedef bool (*kwin_ff_child_permit)(void *ctx,const struct kwin_process *child,
                                      u64 entry,const struct regs *terminal);
struct kwin_ff_child_stats {
    u32 launches,resumes,waits,wakes,switches,observed,status;
    bool started,retired;
};
struct kwin_ff_child *kwin_ff_child_open(struct kwin_ff_job *job,
    struct kwin_process *parent,struct kwin_process *sealed_child,u64 entry,
    kwin_ff_child_permit permit,void *guard);
u64 kwin_ff_child_import(const struct kwin_ff_child *,const char *dll,
                           const char *name,u16 ordinal);
bool kwin_ff_child_bind(struct kwin_ff_child *);
struct kwin_process *kwin_ff_child_current(struct kwin_ff_child *);
/* After the normal origin/role checks. When unclaimed, the caller must
 * resolve only against the CURRENT process' own already-authorized set. */
bool kwin_ff_child_call(struct kwin_ff_child *,struct kwin_process *,struct regs *,bool *claimed);
bool kwin_ff_child_schedule(void *ctx,struct regs *,u8 *fx,struct kwin_resume *next);
bool kwin_ff_child_drained(const struct kwin_ff_child *);
void kwin_ff_child_close(struct kwin_ff_child *,struct kwin_ff_child_stats *);
