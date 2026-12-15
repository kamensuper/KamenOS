/* One CPU; process-owned control records for a bounded, trusted PE lab.
 * No sharing of kernel pointers, stacks, handles or save areas with user mode. */
#pragma once
#include "kwin_enter.h"
#include "kwin_memory.h"
#include "kwin_tls_seed.h"

#define KWIN_THREAD_APIS(X)                 \
    X(CreateThread,        0x340, 6)        \
    X(ExitThread,          0x341, 1)        \
    X(CreateEventW,        0x342, 4)        \
    X(SetEvent,            0x343, 1)        \
    X(ResetEvent,          0x344, 1)        \
    X(WaitForSingleObject, 0x345, 2)        \
    X(GetExitCodeThread,   0x346, 2)        \
    X(CloseHandle,         0x364, 1)

#define KWIN_WORKER_TOP    UINT64_C(0x6f000000)
#define KWIN_WORKER_STACK  UINT64_C(65536)
#define KWIN_WORKER_LOW    (KWIN_WORKER_TOP - KWIN_WORKER_STACK)
#define KWIN_WORKER_TEB    UINT64_C(0x4a000000)
#define KWIN_WORKER_RETURN UINT64_C(0x60004000)
struct kwin_relay;
struct kwin_switches {
    u32 switches, preemptions, waits, wakes, expirations, signal_count;
    u32 worker_code, live_handles, stale, invalid_start, ran_worker;
};
struct kwin_relay *kwin_thread_open(struct kwin_process *p, struct kwin_memory *memory, u32 image_size);
bool kwin_thread_enable_tls(struct kwin_relay *relay,
                            const struct kwin_tls_module *modules, u32 count);
void kwin_thread_close(struct kwin_relay *relay);
bool kwin_thread_handle_kind(u64 h);
bool kwin_thread_service(void *ctx, struct regs *r);
bool kwin_thread_schedule(void *ctx, struct regs *r, u8 *fx, struct kwin_resume *next);
void kwin_thread_stats(const struct kwin_relay *relay, struct kwin_switches *out);

#ifdef KWIN_FF_WAIT_SCHEDULER
/* Optional private event source. No guest code or untrusted pointers.
 * The callback returns false on supervisor failure, or sets ready/error. */
typedef bool (*kwin_event_poll_fn)(void *source,u64 handle,bool *ready,u32 *error);
/* A positive yield must be consumed immediately by kwin_thread_schedule
 * on the same invocation; no guest code runs between the two decisions. */
/* The only scheduled admission here is a fixed supervisor-controlled
 * return gateway. User-provided callbacks are admitted separately by
 * the signed loader's guard in the actual worker. */
#define KWIN_THREAD_GATE UINT64_C(0x4e230000)
bool kwin_thread_seed_notifications(struct kwin_relay *s,
                    const struct kwin_tls_module *modules,u32 count,
                    const struct kwin_tls_callbacks *expected);
bool kwin_thread_arm(struct kwin_relay *s,const struct kwin_process *p,bool suspended);
bool kwin_thread_finish(struct kwin_relay *s,const struct kwin_process *p,u32 status);
u32 kwin_thread_hold(struct kwin_relay *s,const struct kwin_process *p,u32 tid,
                     bool suspend,u32 *previous);
/* The only readable save area is the suspended same-process secondary.
 * Copies only. No raw FX region, debug/supervisor state or frame setter. */
u32 kwin_thread_suspended(const struct kwin_relay *,const struct kwin_process *,
                          u32 tid,struct regs *user,u8 fx[512]);
/* Discard a freshly created internal scheduler handle once an independent
 * supervisor-owned thread object is responsible for all public handles. */
bool kwin_thread_transfer(struct kwin_relay *s,const struct kwin_process *p,u64 handle);
bool kwin_thread_yield(struct kwin_relay *s,const struct kwin_process *p,bool *switched);
bool kwin_thread_is_running(const struct kwin_relay *s,const struct kwin_process *p);
bool kwin_thread_park_event(struct kwin_relay *s,struct kwin_process *p,
                            u64 handle,u64 start,u32 ms,kwin_event_poll_fn poll,void *source);
/* A pending BOOL/NT call cannot use a WAIT_OBJECT_0 result: it may have
 * to reacquire a lock after its timeout before returning to user mode. */
struct kwin_api_result {
    u64 value;
    u32 error;
    bool ready,expired;
};
typedef bool (*kwin_api_poll_fn)(void *source,u64 cookie,struct kwin_api_result *result);
bool kwin_thread_park_api(struct kwin_relay *s,struct kwin_process *p,
                          u64 cookie,kwin_api_poll_fn poll,void *source);
#endif
