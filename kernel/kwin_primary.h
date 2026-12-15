/* A synchronous process has no active scheduler view. A scheduled primary
 * has one exact supervisor-owned view. Never mistake a secondary UI, NLS
 * or apartment context for the primary merely because it shares a VM. */
#pragma once
#include "kwin_process.h"
static inline bool kwin_primary_lane(const struct kwin_process *p,const struct regs *r) {
    if (!p || !r) return false;
    const struct kwin_thread_view *t=p->active;
    if (!t) return true;
    return t->tid==p->tid && p->tid && t->teb==p->layout.teb &&
        t->stack_limit==p->stack_limit && t->stack_top==p->stack_top &&
        r->rsp>=t->stack_limit && r->rsp<t->stack_top &&
        r->ss==0x1b && r->cs==0x23 && r->vec==0x80 && !r->err;
}
