/* Supervised same-process worker for an explicitly scheduled Win64 profile.
 * The ordinary, non-scheduled Firefox profile must NOT bind these services. */
#pragma once
#include "kwin_ff_handles.h"
#include "kwin_ff_local.h"
#include "kwin_crtlocale.h"
#include "../threads/kwin_threads.h"
#include "../dll/kwin_dll.h"

#define KFT_GATE UINT64_C(0x4e230000)
enum kwin_ff_thread_op {
    KFT_beginthreadex=0x2de, KFT_endthreadex,
    KFT_ResumeThread=0x2ed, KFT_SuspendThread, KFT_DisableThreadLibraryCalls,
    KFT_GetThreadContext=0x32d,
    KFT_CreateThread=0x340, KFT_ExitThread=0x341,
    KFT_GATE_OP=0x413
};
typedef bool (*kwin_ff_thread_notify)(void *ctx,const kwin_vm *owner,
                                      u64 module,u64 dest,bool is_tls);
struct kwin_ff_thread_bank;
struct kwin_ff_pool;
struct kwin_ff_thread {
    kwin_vm *owner;
    struct kwin_ff_handles *handles;
    struct kwin_ff_local *local;
    struct kwin_crtstrings *crt;
    struct kwin_crtlocale *locale; /* set when locale provider active */
    struct kwin_relay *relay;
    struct kwin_ff_thread_bank *bank;
};
/* Enable BEFORE import inspection after invoke/handle/CRT/local setup. */
bool kwin_ff_thread_enable(struct kwin_ff_thread *,struct kwin_ff_handles *,
                           struct kwin_ff_local *,struct kwin_crtstrings *);
bool kwin_ff_thread_op(u64 op);
u64 kwin_ff_thread_import(const struct kwin_ff_thread *,const char *dll,
                           const char *name,u16 ordinal);
/* Prepare AFTER linking and mapping all DLLs, process, memory and any
 * primary static TLS, BEFORE seal. On failure reclaim the entire VM. */
bool kwin_ff_thread_prepare(struct kwin_ff_thread *,struct kwin_process *,
         struct kwin_memory *,const struct kwin_dll_registry *,const struct kwin_tls_callbacks *);
bool kwin_ff_thread_bind(struct kwin_ff_thread *,void *guard,
                         kwin_ff_local_target approved,kwin_ff_thread_notify notify);
/* Optionally run primary DllMain with the relay active. Once all required
 * process attaches have returned, activate worker creation exactly once. */
bool kwin_ff_thread_activate(struct kwin_ff_thread *);
bool kwin_ff_thread_enter(struct kwin_ff_thread *);
bool kwin_ff_thread_leave(struct kwin_ff_thread *);
bool kwin_ff_thread_call(struct kwin_ff_thread *,struct kwin_process *,struct regs *);
/* Specific signed-runtime FLS destructor terminal free tail-call. The
 * caller must still check its normal provider allowlist and ABI. */
bool kwin_ff_thread_fls_free(struct kwin_ff_thread *,const struct kwin_process *,
                              const struct regs *);
bool kwin_ff_thread_drained(const struct kwin_ff_thread *);
void kwin_ff_thread_release(struct kwin_ff_thread *);

#ifdef KWIN_FF_POOL_ENABLED
/* Register only a prepared pool on this same relay, before VM seal. Call
 * service_tail once after each admitted service, before rescheduling. */
bool kwin_ff_thread_pool(struct kwin_ff_thread *,struct kwin_ff_pool *);
bool kwin_ff_thread_service_tail(struct kwin_ff_thread *,struct regs *);
#endif
