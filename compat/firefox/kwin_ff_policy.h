/* Only protections that the current sealed VM actually enforces. */
#pragma once
#include "kwin_ff_handles.h"
#include "kwin_memory.h"

enum kwin_ff_policy_op {
    KFPL_GetProcessMitigationPolicy=0x2e9,
    KFPL_SetProcessMitigationPolicy,
    KFPL_HeapSetInformation,
    KFPL_SetThreadInformation=0x2f7
};
struct kwin_ff_policy { kwin_vm *owner; struct kwin_ff_handles *handles; };
bool kwin_ff_policy_enable(struct kwin_ff_policy *s,struct kwin_ff_handles *h);
bool kwin_ff_policy_op(u64 op);
u64 kwin_ff_policy_import(const struct kwin_ff_policy *s,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_policy_call(struct kwin_ff_policy *s,struct kwin_process *p,
                          struct kwin_memory *memory,struct regs *r);
