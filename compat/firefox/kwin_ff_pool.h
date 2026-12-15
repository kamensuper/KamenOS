/* Private Win64 default callback pool. Records and jobs are supervisor
 * objects. No C function pointer, registry address or cookie goes to CPL3. */
#pragma once
#include "kwin_ff_handles.h"
struct kwin_relay;
struct kwin_dll_registry;
typedef bool (*kwin_ff_pool_approved)(void *ctx,const kwin_vm *owner,u64 dest);
#define KWIN_FF_POOL_APIS(X) \
 X(CreateThreadpoolWork,             0x320,3) \
 X(SubmitThreadpoolWork,             0x321,1) \
 X(CloseThreadpoolWork,              0x322,1) \
 X(CreateThreadpoolTimer,            0x323,3) \
 X(SetThreadpoolTimer,               0x324,4) \
 X(WaitForThreadpoolTimerCallbacks,   0x325,2) \
 X(CloseThreadpoolTimer,             0x326,1) \
 X(CreateThreadpoolWait,             0x327,3) \
 X(SetThreadpoolWait,                0x328,3) \
 X(CloseThreadpoolWait,              0x329,1) \
 X(FreeLibraryWhenCallbackReturns,    0x32a,2) \
 X(RegisterWaitForSingleObject,       0x32b,6) \
 X(UnregisterWaitEx,                  0x32c,2)
#define KFPOOL_OP(name,id,n) KFPOOL_##name=id,
enum kwin_ff_pool_op { KWIN_FF_POOL_APIS(KFPOOL_OP) };
#undef KFPOOL_OP
#define KFPOOL_CAP 32u
#define KFPOOL_PENDING 64u
struct kwin_ff_pool_job { u64 fn,args[4],cookie; u32 argc; };
struct kwin_ff_pool_object {
    u64 token,fn,context,handle,due_us,period_us,notify;
    u32 pending,awaiting;
    u8 kind;
    bool armed,closing,executing,draining,repeat;
};
struct kwin_ff_pool_entry { u64 token; u32 result; };
struct kwin_ff_pool {
    const kwin_vm *owner;
    struct kwin_ff_handles *handles;
    struct kwin_dll_registry *reg;
    struct kwin_relay *relay;
    kwin_ff_pool_approved approved;
    void *guard;
    struct kwin_ff_pool_object records[KFPOOL_CAP];
    struct kwin_ff_pool_entry pending[KFPOOL_PENDING];
    u32 count;
    u64 executing,cookie,instance,release,drain;
    bool failed;
};
/* Enable during VM construction. Bind the real admitted broker, guarded
 * callback authority and scheduler exactly once before first service. */
bool kwin_ff_pool_enable(struct kwin_ff_pool *,struct kwin_ff_handles *,struct kwin_dll_registry *);
bool kwin_ff_pool_prepare(struct kwin_ff_pool *,struct kwin_relay *);
bool kwin_ff_pool_bind(struct kwin_ff_pool *,kwin_ff_pool_approved,void *guard);
bool kwin_ff_pool_ready(struct kwin_ff_pool *,bool *ready);
bool kwin_ff_pool_op(u64 op);
u64 kwin_ff_pool_import(const struct kwin_ff_pool *,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_pool_call(struct kwin_ff_pool *,struct kwin_process *,struct regs *);
/* Both endpoints run in the actual pool worker. A successful next() with
 * fn==0 means no ready callback. Jobs use two (registered waits), three (work/timers),
 * or four (TP waits) arguments. A job is consumed exactly once;
 * keep its cookie supervisor-side until a validated RX worker return. */
bool kwin_ff_pool_next(struct kwin_ff_pool *,struct kwin_process *,struct kwin_ff_pool_job *);
bool kwin_ff_pool_complete(struct kwin_ff_pool *,struct kwin_process *,u64 cookie);
bool kwin_ff_pool_drained(const struct kwin_ff_pool *);
