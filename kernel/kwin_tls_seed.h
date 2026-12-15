/* One callback-free secondary static TLS vector. This is separate from
 * dynamic TLS allocation and from lifecycle notification dispatch. */
#pragma once
#include "kwin_static_tls.h"

#define KWIN_TLS_WORKER_BASE (KWIN_TLS_BASE + KWIN_TLS_MAX_BYTES)
#define KWIN_TLS_WORKER_BYTES (64u * 1024u)
struct kwin_tls_seed;
/* After primary TLS and worker stack/TEB mapping, before VM seal. Supplies
 * the trusted worker layout. The loader must discard the VM on failure. */
struct kwin_tls_seed *kwin_tls_seed_open(struct kwin_process *p,
                                         const struct kwin_tls_module *modules, u32 count,
                                         u64 teb, u64 stack_limit, u64 stack_top);
/* Separately scheduled profiles only. The caller must supply the complete
 * inspected callback table from the primary install and dispatch each
 * notification. The legacy callback-free entry point remains strict. */
struct kwin_tls_seed *kwin_tls_seed_notifications(struct kwin_process *p,
                                  const struct kwin_tls_module *modules, u32 count,
                                  u64 teb,u64 stack_limit,u64 stack_top,
                                  const struct kwin_tls_callbacks *expected);
/* At thread creation following VM seal, after clearing the worker TEB.
 * Does not allocate, execute user code, or read an existing user template. */
bool kwin_tls_seed_start(struct kwin_tls_seed *seed, struct kwin_process *p, u64 teb);
void kwin_tls_seed_close(struct kwin_tls_seed *seed);
