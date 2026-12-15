/* Recursive, process-local Win64 critical sections. One trusted primary
 * and at most one trusted Relay worker. No guest-supplied host pointers. */
#pragma once
#include "kwin_invoke.h"
#include "kwin_process.h"

enum kwin_ff_cs_op {
    KCS_InitializeCriticalSection=0x3d9,
    KCS_InitializeCriticalSectionAndSpinCount,
    KCS_InitializeCriticalSectionEx,
    KCS_EnterCriticalSection,
    KCS_TryEnterCriticalSection,
    KCS_LeaveCriticalSection,
    KCS_DeleteCriticalSection
};
#define KWIN_FF_CS_CAP 512u
struct kwin_relay;
struct kwin_ff_cs_row {
    u64 address;
    u32 depth;
    u8 owner; /* 0 unowned, 1 primary, 2 worker */
    bool no_debug;
};
struct kwin_ff_cs {
    kwin_vm *owner;
    struct kwin_process *process;
    struct kwin_relay *relay;
    u64 pending[2];
    struct kwin_ff_cs_row rows[KWIN_FF_CS_CAP];
};

/* Enable on a zeroed set before seal. Keep alive until all scheduling stops.
 * Release after closing the relay, before process teardown / VM destruction. */
bool kwin_ff_cs_enable(struct kwin_ff_cs *s,kwin_vm *vm);
void kwin_ff_cs_release(struct kwin_ff_cs *s);
u64 kwin_ff_cs_import(const struct kwin_ff_cs *s,const char *dll,
                      const char *name,u16 ordinal);
bool kwin_ff_cs_op(u64 op);
/* Null relay for the single-lane path. With KWIN_FF_WAIT_SCHEDULER pass
 * the active relay, and schedule after each successful service before any
 * guest return. False always means abort the invocation, never grant. */
bool kwin_ff_cs_call(struct kwin_ff_cs *s,struct kwin_process *p,
                     struct kwin_relay *relay,struct regs *r);

