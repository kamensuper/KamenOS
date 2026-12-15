/* Two narrowly scoped NT queries for the standalone signed image. No host
 * introspection, arbitrary process handles, security state, parent discovery
 * or kernel object enumeration. Current process = GetCurrentProcess() only. */
#pragma once
#include "kwin_ff_identity.h"

enum { KFQ_NtQueryInformationProcess=0x3d7, KFQ_NtQueryObject=0x3d8 };
struct kwin_ff_query {
    const kwin_vm *owner;
    const struct kwin_ff_identity *identity;
};

/* Enable only for a standalone, no-Windows-parent process. The immutable
 * installation metadata and broker must outlive the enabled namespace. */
bool kwin_ff_query_enable(struct kwin_ff_query *q,const struct kwin_ff_identity *identity);
u64 kwin_ff_query_import(const struct kwin_ff_query *q,const char *dll,
                         const char *name,u16 ordinal);
bool kwin_ff_query_op(u64 op);
bool kwin_ff_query_call(const struct kwin_ff_query *q,struct kwin_process *p,
                         struct regs *r);

