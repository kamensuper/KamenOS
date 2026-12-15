/* Process-level static TLS notifications. Caller owns the private state and
 * the underlying immutable PE plans through final detach or VM destruction. */
#pragma once
#include "../lifecycle/kwin_life_vm.h"
#include "kwin_static_tls.h"

struct kwin_tls_lifecycle {
    struct kwin_tls_callbacks callbacks;
    struct kwin_tls_module modules[KWIN_DLL_MAX_MODULES];
    struct kwin_lifetime session;
    struct kwin_life_vm *guest;
    struct kwin_dll_registry *registry;
    u32 count, notifications;
    bool prepared;
};

/* TLS-specific EXE stage guard. Does NOT change kwin_pe_check_start.
 * A fresh, fully validated kwin_pe_parse plan is required. */
bool kwin_tls_main(const struct kwin_pe_plan *plan);

/* Call with a zeroed state after all modules and startup TEB are mapped,
 * but before sealing. No host pointers or callbacks come from the guest. */
bool kwin_tls_prepare(struct kwin_tls_lifecycle *state,struct kwin_life_vm *guest,
    struct kwin_dll_registry *registry,const struct kwin_pe_plan *main_plan);

/* Call after sealing and before EXE entry. On non-OK discard the entire VM.
 * After a successful attach + EXE exit, use kwin_life_detach(&state->session). */
enum kwin_life_status kwin_tls_attach(struct kwin_tls_lifecycle *state);
