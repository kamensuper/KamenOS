/* Supervised Firefox launch admission. Trusted index and per-load cookie
 * preparation, NOT a replacement for live CFG enforcement or import checks. */
#pragma once
#include "kwin_load_config.h"

#define KWIN_GUARD_IMAGES 2u
#define KWIN_GUARD_TARGETS (303u+553u)

struct kwin_guard_input {
    const struct kwin_pe_plan *plan;
    const uint8_t *image; /* original, inert staged input */
    size_t bytes;
    uint64_t base;
};
struct kwin_guard_copy {
    uint8_t *image;       /* unpublished secondary buffer, never a guest VA */
    size_t bytes;
};
struct kwin_guard_pair {
    struct kwin_lcfg config[KWIN_GUARD_IMAGES];
    uint32_t targets[KWIN_GUARD_TARGETS];
    bool indexed,seeded;
};
enum kwin_guard_status {
    KWIN_GUARD_INVALID=1, KWIN_GUARD_NO_ENTROPY, KWIN_GUARD_SEEDED
};

/* Kernel-owned object. Parent loader must independently verify the exact
 * source hashes before staging. Input order is firefox.exe, mozglue.dll.
 * Exact GFIDS digests are rechecked here even on a relocated pair. */
bool kwin_guard_index(struct kwin_guard_pair *pair,
                      const struct kwin_guard_input input[KWIN_GUARD_IMAGES]);
/* Exact metadata lookup only: no bridge/thunk/unknown target is admitted.
 * The caller must ADDITIONALLY enforce sealed VM identity, RX, process
 * lifetime, a valid handoff, and all unimplemented mitigation policies. */
bool kwin_guard_target(const struct kwin_guard_pair *pair,uint64_t guest_va);
/* Diagnostic only. Fresh checked entropy is mandatory on every actual seed. */
bool kwin_guard_entropy_available(void);
/* Seed only two exact, private staging copies, atomically or not at all.
 * Never writes a signed source, primary stage, IAT, CFG slot or live VM.
 * A failed attempt does not authorize launch and must not be bypassed. */
enum kwin_guard_status kwin_guard_seed(struct kwin_guard_pair *pair,
    const struct kwin_guard_input input[KWIN_GUARD_IMAGES],
    const struct kwin_guard_copy copies[KWIN_GUARD_IMAGES]);
