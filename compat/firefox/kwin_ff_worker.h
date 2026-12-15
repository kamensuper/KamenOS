/* Explicit two-runtime worker admission. Not a generic thread policy. */
#pragma once
#include "kwin_ff_namespace.h"
#include "kwin_ff_live.h"
#include "../threads/kwin_threads.h"
#ifdef KWIN_FF_CRT_WORKER
#include "kwin_ff_thread.h"
#endif

struct kwin_ff_worker {
#ifdef KWIN_FF_CRT_WORKER
    struct kwin_ff_thread t;
#endif
    struct kwin_relay *relay;
    const struct kwin_thread_view *primary;
    struct kwin_ff_namespace *n;
    struct kwin_process *p;
    struct kwin_ff_live *guard;
    u64 public_handle;
    u32 stage,events;
    bool running,complete;
};
bool kwin_ff_worker_prepare(struct kwin_ff_worker *w,struct kwin_ff_namespace *n,
                struct kwin_ff_live *g,struct kwin_process *p,struct kwin_memory *m);
bool kwin_ff_worker_service(struct kwin_ff_worker *w,struct regs *r,bool *claimed);
bool kwin_ff_worker_run(struct kwin_ff_worker *w,kwin_service_fn service,void *ctx);
void kwin_ff_worker_close(struct kwin_ff_worker *w);
