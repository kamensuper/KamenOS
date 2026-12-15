/* Process-level startup guard for pre-registered DLLs. No native code
 * pointers originate in a DLL. The supplied backend owns each CPL3 entry. */
#pragma once
#include "../dll/kwin_dll.h"

enum kwin_life_status {
    KWIN_LIFE_OK, KWIN_LIFE_INVALID, KWIN_LIFE_REJECTED, KWIN_LIFE_FAULT
};
enum kwin_life_notice {
    KWIN_LIFE_ATTACH, KWIN_LIFE_TERMINATE, KWIN_LIFE_ROLLBACK
};
enum kwin_life_state {
    KWIN_LIFE_NEW, KWIN_LIFE_BUSY, KWIN_LIFE_READY, KWIN_LIFE_CLOSED, KWIN_LIFE_FAILED
};
/* function = trusted platform adapter, NEVER a user function pointer. */
typedef enum kwin_life_status (*kwin_life_fn)(void *ctx,
    const struct kwin_dll_module *module, enum kwin_life_notice event);

struct kwin_lifetime {
    struct kwin_dll_registry *registry;
    kwin_life_fn function, tls;
    void *ctx;
    enum kwin_life_state state;
    uint32_t started, attempts, detachments;
};

/* Initialize a zeroed session exactly once after linking + VM sealing.
 * On ordinary FALSE return, detach the rejecting module and already-started
 * modules in reverse order. A fault/timeout aborts immediately, with no
 * further guest execution. Discard the VM on ANY failure. */
enum kwin_life_status kwin_life_attach(struct kwin_lifetime *s,
    struct kwin_dll_registry *r,kwin_life_fn fn,void *ctx);
/* The trusted TLS backend runs its snapshotted callback list with reserved=0
 * before each DLL entry point and after all modules for the EXE. It returns
 * OK only for ordinary void returns or an empty list. No EXE on rollback. */
enum kwin_life_status kwin_life_attach_tls(struct kwin_lifetime *s,
    struct kwin_dll_registry *r,kwin_life_fn fn,kwin_life_fn tls,void *ctx);
enum kwin_life_status kwin_life_detach(struct kwin_lifetime *s);
