/* Explicit, bounded static PE TLS for a private, pre-seal Win64 process. */
#pragma once
#include "kwin_process.h"
#include "kwin_pe.h"
#define KWIN_TLS_BASE 0x4c000000ull
#define KWIN_TLS_MAX_BYTES (4u * 1024u * 1024u)
#define KWIN_TLS_MAX_MODULES 128u
#define KWIN_TLS_MAX_CALLBACKS 128u
struct kwin_tls_module { u64 image_base; const struct kwin_pe_plan *plan; };
struct kwin_tls_callback { u64 image_base, callback; };
struct kwin_tls_callbacks {
    u32 count;
    struct kwin_tls_callback entries[KWIN_TLS_MAX_CALLBACKS];
};
/* Valid for fully staged, relocated modules only. Enumerates callbacks in
 * supplied module order, without running any user code. The invoking loader
 * owns CPL3 scheduling and lifecycle rollback. On failure abandon this VM. */
bool kwin_tls_install(struct kwin_process *p, const struct kwin_tls_module *modules,
                      u32 count, struct kwin_tls_callbacks *out);
