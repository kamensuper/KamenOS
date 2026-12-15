/* Process-local Win64 slim reader/writer locks. One CPU, two trusted lanes.
 * Guest memory holds an opaque word only, never host addresses or IDs. */
#pragma once
#include "kwin_invoke.h"
#include "kwin_process.h"

enum kwin_ff_srw_op {
    KSRW_AcquireSRWLockExclusive=0x3d0, KSRW_AcquireSRWLockShared,
    KSRW_ReleaseSRWLockExclusive, KSRW_ReleaseSRWLockShared,
    KSRW_TryAcquireSRWLockExclusive, KSRW_TryAcquireSRWLockShared,
    KSRW_InitializeSRWLock,
    KSRW_WaitOnAddress=0x2c9, KSRW_WakeByAddressSingle, KSRW_WakeByAddressAll,
    KSRW_SleepConditionVariableSRW, KSRW_WakeConditionVariable,
    KSRW_WakeAllConditionVariable, KSRW_RtlSleepConditionVariableSRW
};
#define KWIN_FF_SRW_CAP 256u
struct kwin_relay;
struct kwin_ff_srw;
struct kwin_ff_srw_row {
    u64 address;
    u16 readers[2];
    u8 writer;      /* 0 unowned, 1 primary, 2 worker */
};
struct kwin_ff_srw_pending {
    struct kwin_ff_srw *set;
    u64 address;
    bool shared;
};
struct kwin_ff_srw_sleep {
    u64 key,lock,order,start,timeout;
    bool shared,native,notified,expired;
};
struct kwin_ff_srw {
    kwin_vm *owner;
    struct kwin_process *process;
    struct kwin_relay *relay;
    struct kwin_ff_srw_pending pending[2];
    struct kwin_ff_srw_sleep sleeps[2];
    u64 sequence;
    struct kwin_ff_srw_row rows[KWIN_FF_SRW_CAP];
};

/* Zero-initialized process-local storage. Enable after RX bridge mapping and
 * before seal. Keep alive until the scheduler stops. Release only at process
 * teardown, after thread_close and before process_release / VM destruction. */
bool kwin_ff_srw_enable(struct kwin_ff_srw *s,kwin_vm *vm);
void kwin_ff_srw_release(struct kwin_ff_srw *s);
u64 kwin_ff_srw_import(const struct kwin_ff_srw *s,const char *dll,
                       const char *name,u16 ordinal);
bool kwin_ff_srw_op(u64 op);
/* Null relay for the single-lane path. With KWIN_FF_WAIT_SCHEDULER, pass
 * the active relay and schedule after each successful service before any
 * guest return. False always means abort the invocation, never grant. */
bool kwin_ff_srw_call(struct kwin_ff_srw *s,struct kwin_process *p,
                      struct kwin_relay *relay,struct regs *r);

