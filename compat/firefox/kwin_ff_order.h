/* KamenOS: pinned five-image process construction. Supervisor-only; the
 * control plane has NO API here for activating this as-yet-unlinked VM. */
#pragma once
#include "kwin_ff_five.h"
#include "kwin_ff_live.h"
#include "kwin_static_tls.h"
#include "kwin_memory.h"
#include "../profile/kwin_profile.h"
#include "../dll/kwin_dll.h"

enum kwin_ff_step_kind {
    KFF_DLL_ATTACH=1, KFF_TLS_ATTACH, KFF_EXE_START
};
struct kwin_ff_step {
    enum kwin_ff_step_kind kind;
    u32 index;
    u64 address;
};
struct kwin_ff_order {
    struct kwin_dll_registry graph;
    struct kwin_process process;
    struct kwin_ff_live callbacks;
    struct kwin_tls_callbacks tls;
    struct kwin_memory *memory;
    struct kwin_profile *profile;
    struct kwin_ff_step steps[8];
    u32 edges, nsteps, tls_modules, readonly_iats;
};
enum kwin_ff_setup {
    KFF_SETUP_OK=0, KFF_SETUP_ARGUMENT, KFF_SETUP_GRAPH, KFF_SETUP_STAGE,
    KFF_SETUP_STACK, KFF_SETUP_PROCESS, KFF_SETUP_TLS, KFF_SETUP_MEMORY,
    KFF_SETUP_SEAL, KFF_SETUP_VERIFY, KFF_SETUP_PLAN
};
/* Inputs: authenticated inert stages, exact secondary seeded copies, and
 * the direct private edges found while resolving all real import tables.
 * Zeroed heap output; on ANY error dispose of the object and the entire VM.
 * A success establishes a sealed, INACTIVE process, not authority to run it. */
enum kwin_ff_setup kwin_ff_order_prepare(struct kwin_ff_order *s, kwin_vm *vm,
           const struct kwin_guard_input in[5], const struct kwin_guard_copy copies[5],
           const struct kwin_five_guard *g, const u32 dependencies[5]);
void kwin_ff_order_close(struct kwin_ff_order *s);
