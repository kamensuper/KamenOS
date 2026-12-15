/* Private event, waitable timer, mutex and semaphore waits. */
#pragma once
#include "kwin_ff_handles.h"
struct kwin_relay;
#define KWIN_FF_WAIT_OP 0x345u
enum kwin_ff_sync_op {
    KFWS_CreateWaitableTimerExA=0x2b9,
    KFWS_SetWaitableTimerEx,
    KFWS_CreateMutexW,
    KFWS_ReleaseMutex,
    KFWS_CreateSemaphoreExW,
    KFWS_CreateEventExW,
    KFWS_WaitForSingleObjectEx,
    KFWS_Sleep,
    KFWS_CreateIoCompletionPort=0x2d0,
    KFWS_PostQueuedCompletionStatus,
    KFWS_GetQueuedCompletionStatus,
    KFWS_GetExitCodeThread=0x346,
    KFWS_SwitchToThread=0x2ec
};
bool kwin_ff_wait_op(u64 op);
struct kwin_ff_dequeue { u64 handle,bytes,key,over,start; u32 delay; };
struct kwin_ff_wait {
    kwin_vm *owner;
    struct kwin_ff_handles *handles;
    struct kwin_ff_dequeue pending[2];
};
/* Fresh process-owned state after handle enable and before sealing. Neither
 * it nor its handle owner may be released while a lane is still parked. */
bool kwin_ff_wait_enable(struct kwin_ff_wait *w,struct kwin_ff_handles *handles);
u64 kwin_ff_wait_import(const struct kwin_ff_wait *w,const char *dll,
                        const char *name,u16 ordinal);
/* Single lane: pass NULL for relay. With KWIN_FF_WAIT_SCHEDULER enabled
 * in both translation units pass the active relay, and invoke its normal
 * scheduler after EVERY successful service before returning to user mode.
 * False aborts the invocation; never return it as a Windows WAIT result. */
bool kwin_ff_wait_call(struct kwin_ff_wait *w,struct kwin_process *p,
                       struct kwin_relay *relay,struct regs *r);
