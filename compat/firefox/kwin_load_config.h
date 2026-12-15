/* KamenOS: read-only PE64 load configuration, not a launch authorization.
 * A validated policy describes requirements. It does NOT install CFG,
 * supply entropy, bless signatures, or set execute permission. */
#pragma once
#include "kwin_pe.h"

/* There is deliberately no success status to substitute for a launch gate.
 * Absent metadata must fail for a pinned image that declares load config. */
enum kwin_lcfg_status {
    KWIN_LCFG_NONE = 1, KWIN_LCFG_PROTECTION_REQUIRED, KWIN_LCFG_UNSUPPORTED,
    KWIN_LCFG_ARGUMENT, KWIN_LCFG_LAYOUT, KWIN_LCFG_METADATA,
    KWIN_LCFG_POINTER, KWIN_LCFG_ALIAS, KWIN_LCFG_TARGET, KWIN_LCFG_IAT
};
enum kwin_lcfg_slot {
    KWIN_LCFG_CHECK, KWIN_LCFG_DISPATCH, KWIN_LCFG_XFG_CHECK,
    KWIN_LCFG_XFG_DISPATCH, KWIN_LCFG_XFG_TABLE, KWIN_LCFG_CAST,
    KWIN_LCFG_MEMCPY, KWIN_LCFG_SLOTS
};
struct kwin_lcfg {
    uint64_t base;
    uint32_t image_size, directory_rva, directory_size;
    uint32_t dll_characteristics, guard_flags;
    uint32_t cookie_rva, gfids_rva, gfids_count, gfids_stride;
    uint32_t taken_iat_rva, taken_iat_count;
    uint32_t slot_rva[KWIN_LCFG_SLOTS];
};

/* Inputs: disjoint, trusted plan from kwin_pe_parse and immutable inert
 * output of kwin_pe_stage at base, before any bind or callback. Do not mix
 * images/plans. Out is cleared on error except invalid pointer/alias.
 * Only KWIN_LCFG_PROTECTION_REQUIRED returns a populated policy. Never
 * infer permission to execute from the presence of these facts. */
enum kwin_lcfg_status kwin_lcfg_inspect(const struct kwin_pe_plan *p,
    const uint8_t *image, size_t image_bytes, uint64_t base, struct kwin_lcfg *out);
const char *kwin_lcfg_error(enum kwin_lcfg_status status);

/* For the caller's independent overlap checks before binding data, e.g.
 * TLS and delay-IAT writes. True also on invalid ranges or no policy.
 * Policy belongs to the kernel and never to guest-writable memory. */
bool kwin_lcfg_conflicts(const struct kwin_lcfg *meta,uint32_t rva,uint32_t bytes);
