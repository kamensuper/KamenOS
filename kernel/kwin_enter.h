/* KamenOS: synchronous, single-CPU Win64 test-process boundary. */
#ifndef KAMENOS_KWIN_ENTER_H
#define KAMENOS_KWIN_ENTER_H

#include "k.h"

typedef bool (*kwin_write_fn)(void *ctx, u64 guest_addr, u64 count);
/* Return true only when the extended operation was found and handled. */
typedef bool (*kwin_service_fn)(void *ctx, struct regs *r);
/* Optional scheduler: only the trusted opt-in lab can supply a new target.
 * It selects a sealed VM and TEB from kernel-owned state, never a raw CR3.
 * The FX argument is an aligned FXSAVE64 block owned by the CPU gate. */
struct kwin_vm;
struct kwin_resume { const struct kwin_vm *vm; u64 teb; };
typedef bool (*kwin_schedule_fn)(void *ctx, struct regs *r, u8 *fx, struct kwin_resume *next);
/* Only the fixed pipe-pair lab may consume a child page fault. A handled
 * fault must immediately switch to a different sealed address space. */
typedef bool (*kwin_child_fault_fn)(void *ctx, const struct regs *r, u64 address);
struct kwin_usage;
struct kwin_process;
struct kwin_enter_options {
    kwin_service_fn service;
    u64 teb;
    u32 tick_limit, call_limit;
    kwin_schedule_fn schedule;
    kwin_child_fault_fn child_fault;
    /* Scheduled usage requires explicit single-process ownership. Never
     * valid for child recovery or switching between VMs. */
    struct kwin_usage *usage;
    const struct kwin_process *usage_process;
};
typedef struct {
    u64 marker, exit_code, vector, error, rip, cr2, cs, calls;
} kwin_result;

enum {
    KWIN_EXIT = 0,       /* guest called the exit service */
    KWIN_FAULT = 1,      /* guest exception; see vector/error/rip and #PF cr2 */
    KWIN_PROTOCOL = 2,   /* unsupported service or refused write */
    KWIN_TIMEOUT = 3,    /* wall-clock tick or call budget exhausted */
    KWIN_INVALID = 4     /* CPU or launch precondition failed; no user entry */
};

/*
 * Trusted kernel caller only. Supply a sealed, private, four-level user CR3
 * from kwin_vm_cr3(), a verified executable RIP and a checked writable
 * stack (RSP = stack_top - 40 for a Win64 entry frame). Never pass a CR3
 * or callback obtained from the program. Caller retains VM ownership.
 *
 * A non-null write callback must copy through the checked VM reader and
 * must not sleep or enable interrupts. It is called for 1..4096 bytes; the
 * guest address is an untrusted integer, NEVER a directly usable pointer.
 * The implementation requires the running PIT and IF set on entry.
 */
int kwin_enter(u64 cr3_pa, u64 entry, u64 rsp, kwin_write_fn write,
               void *ctx, kwin_result *out);

int kwin_enter_ex(u64 cr3_pa, u64 entry, u64 rsp, kwin_write_fn write,
                  void *ctx, kwin_result *out, const struct kwin_enter_options *options);
/* Bounded idle inside the service; false means the invocation has expired. */
bool kwin_wait_tick(void);

/* Supervisor only: current, nonscheduled INT 80 service and exact interrupted
 * frame. Caller-owned supervisor buffers, never direct user addresses. */
bool kwin_enter_usage_current(const struct regs *r,const struct kwin_usage *s);
bool kwin_enter_snapshot_fx(const struct regs *r,u8 out[512]);
bool kwin_enter_restore_xmm(const struct regs *r,const u8 xmm[256]);

/* Internal interrupt glue. Gate changes happen with interrupts masked. */
void kwin_cpu_arm(u64 rsp0);
void kwin_cpu_disarm(void);
void kwin_trap(struct regs *r);

#endif
