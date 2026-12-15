/* x64 CFG service boundary. A sealed address space is necessary but never
 * sufficient for guest activation. The control process contains NO PE code. */
#pragma once
#include "kwin_ff_five.h"
#include "kwin_process.h"

#define KFF_CHECK_VA UINT64_C(0x60007000)
#define KFF_DISPATCH_VA (KFF_CHECK_VA + 32)
#define KFF_CHECK_OP UINT64_C(0x410)
#define KFF_DISPATCH_OP UINT64_C(0x411)

struct kwin_ff_order;
struct kwin_ff_runtime;
struct kwin_ff_pair;
struct kwin_dll_registry;
/* Supervisor-only, retained alongside one order object until VM teardown.
 * Registration after seal never authorizes invocation; active CR3, TEB,
 * completed graph and mitigation checks remain mandatory at each trap. */
struct kwin_ff_live {
    const struct kwin_process *process;
    const struct kwin_five_guard *guard;
    const struct kwin_ff_order *order;
    u64 cr3,teb,pid_target;
    bool control;
    const struct kwin_ff_runtime *leaf;
    const struct kwin_dll_registry *registry;
    bool leaf_active;
    const struct kwin_ff_pair *duo;
    u32 duo_active;
#ifdef KWIN_FF_TRIO_ENABLED
    const struct kwin_ff_trio *trio;
    u32 trio_active;
#ifdef KWIN_FF_MOZ_ENABLED
    const struct kwin_ff_moz *moz;
    bool exe;
#endif
#endif
    const struct kwin_relay *duo_relay; /* worker witness build only */
};
bool kwin_ff_live_bind(struct kwin_ff_live *l,const struct kwin_ff_order *order,
                      const struct kwin_five_guard *guard);
struct kwin_ff_live_proof { u32 check, dispatch, provider, denied; };
bool kwin_ff_live_map(kwin_vm *vm);
bool kwin_ff_live_target(void *ctx, const kwin_vm *owner, u64 guest_va);
/* Identity for the exception dispatcher only, NOT permission to branch. */
bool kwin_ff_live_image(void *ctx,const kwin_vm *owner,u64 module_base);
bool kwin_ff_live_leaf(struct kwin_ff_live *l,const struct kwin_process *process,
                       const struct kwin_five_guard *guard,const struct kwin_ff_runtime *leaf,
                       const struct kwin_dll_registry *registry);
bool kwin_ff_live_call(void *ctx, struct regs *r);
/* Firmware regression control only: real KamenOS process/thunk and two
 * real INT transitions. Wrong targets must terminate at the guard itself. */
bool kwin_ff_live_control(const struct kwin_five_guard *g,u64 pid_thunk,
                          struct kwin_ff_live_proof *proof);
bool kwin_ff_live_duo(struct kwin_ff_live *l,const struct kwin_process *p,
                      const struct kwin_five_guard *g,const struct kwin_ff_pair *pair,
                      const struct kwin_dll_registry *r);

#ifdef KWIN_FF_TRIO_ENABLED
bool kwin_ff_live_trio(struct kwin_ff_live *l,const struct kwin_process *p,
                       const struct kwin_five_guard *g,const struct kwin_ff_trio *tri,
                       const struct kwin_dll_registry *r);
#endif

#ifdef KWIN_FF_MOZ_ENABLED
bool kwin_ff_live_moz(struct kwin_ff_live *l,const struct kwin_process *p,
                       const struct kwin_five_guard *g,const struct kwin_ff_moz *moz,
                       const struct kwin_dll_registry *r);
#endif

#ifdef KWIN_FF_MOZ_ENABLED
/* Sealed five-image profile, after independent typed binding has
 * produced 324 sorted normal EXE slots and their expected addresses.
 * Supervisor sets trio_active to 1..4 during library notifications,
 * then to 5 only for the two EXE TLS callbacks and application. */
bool kwin_ff_live_exe(struct kwin_ff_live *l,const struct kwin_process *p,
                       const struct kwin_five_guard *g,const struct kwin_ff_moz *moz,
                       const struct kwin_dll_registry *r,
                       const u32 offsets[324],const u64 addresses[324]);
#endif
