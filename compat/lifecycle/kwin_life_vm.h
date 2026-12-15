#pragma once
#include "kwin_lifetime.h"
#include "kwin_enter.h"
#include "kwin_process.h"

#define KWIN_LIFE_CODE_VA 0x60003000ULL
struct kwin_life_vm {
    struct kwin_process *process;
    kwin_write_fn write;
    kwin_service_fn service;
    void *ctx;
    u32 returned;
    kwin_result last;
    int last_status;
};
/* Call after arbitrary PE sections but prior to VM seal. */
bool kwin_life_map(kwin_vm *vm);
/* CPL3 invocation of a validated DLL entry point. Register this function as
 * kwin_life_fn with a trusted kwin_life_vm instance as its context. */
enum kwin_life_status kwin_life_invoke(void *ctx,
    const struct kwin_dll_module *module,enum kwin_life_notice event);

/* Called only with a guest VA from the loader's private, prevalidated
 * callback snapshot. TLS notifications have no return value. */
enum kwin_life_status kwin_life_invoke_tls(struct kwin_life_vm *g,u64 base,
    const struct kwin_pe_plan *plan,u64 fn,enum kwin_life_notice event);
