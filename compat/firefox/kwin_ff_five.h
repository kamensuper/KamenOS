/* All five signed-source inputs are authenticated by the parent loader.
 * Reuse the sealed pair metadata, but never confuse a target-table match
 * with a live call grant. No CPU handoff or executable mapping occurs here. */
#pragma once
#include "kwin_ff_guard.h"
#include "kwin_crt_guard.h"
#define KWIN_FIVE_IMAGES 5u
#define KWIN_FIVE_CRT_ROWS (1209u+107u+14u)
enum kwin_five_class {
    KWIN_FIVE_NOT_TARGET=0, KWIN_FIVE_FID_SUPPRESSED, KWIN_FIVE_EXPORT_SUPPRESSED,
    KWIN_FIVE_OVERRIDE_PENDING, KWIN_FIVE_CANDIDATE
};
struct kwin_five_guard {
    struct kwin_guard_pair pair;
    struct kwin_crt_guard crt[3];
    uint32_t rows[KWIN_FIVE_CRT_ROWS];
    uint8_t classes[KWIN_FIVE_CRT_ROWS];
    uint8_t digest[KWIN_FIVE_IMAGES][32];
    uint32_t candidates, fid_suppressed, export_suppressed, override_pending;
    bool indexed,seeded;
};
/* Kernel heap object. Never guest-owned or a local variable on the trap
 * stack. Source order: firefox.exe, mozglue.dll, msvcp140.dll,
 * vcruntime140.dll, vcruntime140_1.dll. All five bases must be disjoint.
 * Discard the whole object after any failed index operation. */
bool kwin_five_index(struct kwin_five_guard *g,const struct kwin_guard_input input[5]);
/* This is evidence, NOT a branch gate: even a CANDIDATE is unusable until
 * every policy and live check holds. Never test the enum as a boolean. */
enum kwin_five_class kwin_five_classify(const struct kwin_five_guard *g,uint64_t guest_va);
/* Optional pre-publication transaction. Requires five exact fresh copies
 * of the input stages and trusted CPU entropy. A successful preparation
 * seeds only stack cookies. It does NOT install CFG or admit execution. */
enum kwin_guard_status kwin_five_seed(struct kwin_five_guard *g,
    const struct kwin_guard_input input[5],const struct kwin_guard_copy copies[5]);
