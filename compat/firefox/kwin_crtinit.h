/* CRT initializer and onexit continuation. An image is never called here;
 * only a separately admitted CPL3 process can run the selected targets.
 * No global policy, no guest-supplied predicate, no kernel stack callback. */
#pragma once
#include "kwin_process.h"
#include "kwin_invoke.h"
#define KWIN_CRTINIT_APIS(X) \
    X(_initterm                                  ,0x3f7,2,RUNTIME) \
    X(_initterm_e                                ,0x3f8,2,RUNTIME) \
    X(_initialize_onexit_table                   ,0x3f9,1,RUNTIME) \
    X(_register_onexit_function                  ,0x3fa,2,RUNTIME) \
    X(_execute_onexit_table                      ,0x3fb,1,RUNTIME) \
    X(_crt_atexit                                ,0x3fc,1,RUNTIME) \
    X(_register_thread_local_exe_atexit_callback ,0x3fd,1,RUNTIME) \
    X(_cexit                                     ,0x3fe,0,RUNTIME) \
    X(terminate                                  ,0x252,0,RUNTIME) \
    X(abort                                      ,0x253,0,RUNTIME) \
    X(_exit                                      ,0x254,1,RUNTIME) \
    X(exit                                       ,0x255,1,RUNTIME) \
    X(_c_exit                                    ,0x1e6,0,RUNTIME) \
    X(_seh_filter_exe                            ,0x1e7,2,RUNTIME) \
    X(_seh_filter_dll                            ,0x1e8,2,RUNTIME)
#define KINIT_ID(name,id,argc,provider) KINIT_##name=id,
enum kwin_crtinit_op { KWIN_CRTINIT_APIS(KINIT_ID) KINIT_RETURN=0x3ff };
#undef KINIT_ID
#define KWIN_CRTINIT_RETURN UINT64_C(0x4e0e0000)
#define KWIN_CRTINIT_MAX 512u
#define KWIN_CRTINIT_TABLES 16u
#define KWIN_CRTINIT_DEPTH 8u
struct kwin_crtinit_bank;
typedef bool (*kwin_crtinit_target)(void *ctx,const kwin_vm *owner,u64 guest_va);
typedef bool (*kwin_crtinit_close)(void *ctx,const kwin_vm *owner);
struct kwin_crtinit {
    kwin_vm *owner;
    struct kwin_crtinit_bank *bank;
    kwin_crtinit_target approved;
    kwin_crtinit_close flush_close;
    void *policy,*streams;
};
bool kwin_crtinit_enable(struct kwin_crtinit *s,kwin_vm *vm);
/* Bind once, after sealing; predicate must independently enforce the live
 * owner/CR3, TEB and exact approved image targets. With no predicate, no
 * callback registration or continuation is possible. */
bool kwin_crtinit_guard(struct kwin_crtinit *s,void *ctx,kwin_crtinit_target approved);
/* _cexit also requires the process stream owner. It must flush and close
 * all its open streams and return false on unsupported cleanup. */
bool kwin_crtinit_streams(struct kwin_crtinit *s,void *ctx,kwin_crtinit_close flush_close);
void kwin_crtinit_release(struct kwin_crtinit *s);
u64 kwin_crtinit_import(const struct kwin_crtinit *s,const char *dll,const char *name,u16 ordinal);
/* KINIT_RETURN is a private continuation op, never an import. */
bool kwin_crtinit_op(u64 op);
bool kwin_crtinit_call(struct kwin_crtinit *s,struct kwin_process *p,struct regs *r);
bool kwin_crtinit_pending(const struct kwin_crtinit *s);

/* No return to guest callers of exit, _exit, abort or default terminate.
 * After KWIN_EXIT the supervisor can distinguish the exact approved exit
 * instruction, reason and status from an arbitrary guest exit. */
enum kwin_crt_end {
    KCRT_NOT_EXITED=0,KCRT_TERMINATE,KCRT_ABORT,KCRT_IMMEDIATE,KCRT_CLEANUP,KCRT_NT_STOP
};
enum kwin_crt_end kwin_crtinit_exited(const struct kwin_crtinit *s,const kwin_vm *owner,
                                      u64 rip,u64 exit_code);

/* Trusted broker hook, not a guest import. Only call after authorizing a
 * stop of the CURRENT guest process. Pass the original service frame. */
bool kwin_crtinit_nt_stop(void *ctx,const struct kwin_process *p,struct regs *r,u32 status);

/* One-argument callback service, using the exact same guarded Win64
 * continuation as initializer calls. Only trusted providers call this
 * after validating their original gate. No guest supplies done or ctx. */
typedef bool (*kwin_crtinit_done)(void *ctx,struct kwin_process *p,struct regs *r,
                                   u32 token,u32 status);
bool kwin_crtinit_approves(const struct kwin_crtinit *s,u64 guest_fn);
bool kwin_crtinit_callback(struct kwin_crtinit *s,struct kwin_process *p,struct regs *r,
                           u64 fn,u64 argument,kwin_crtinit_done done,void *ctx,u32 token);

/* Only an approved on-exit destructor, currently active and tail-calling
 * with the exact caller stack, may present the private return address as
 * its callsite. Does not itself approve any service, target, or argument. */
u64 kwin_crtinit_tail_onexit(const struct kwin_crtinit *,const struct kwin_process *,
                             const struct regs *);
/* Approved active _initterm(_e) callback, same-thread exact tail frame.
 * Caller must additionally verify the signed method, gate and arguments. */
u64 kwin_crtinit_tail_initializer(const struct kwin_crtinit *,const struct kwin_process *,
                                  const struct regs *);
