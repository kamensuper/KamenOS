/* Read-only admission metadata for the exact three authenticated Microsoft
 * runtime DLLs in Firefox 157.0. No mitigation, target, or execution grant. */
#pragma once
#include "kwin_pe.h"
enum kwin_crt_status {
    KWIN_CRT_PROTECTION_REQUIRED=1, KWIN_CRT_ARGUMENT, KWIN_CRT_LAYOUT,
    KWIN_CRT_POLICY, KWIN_CRT_POINTER, KWIN_CRT_ALIAS, KWIN_CRT_TABLE,
    KWIN_CRT_VOLATILE, KWIN_CRT_DYNAMIC, KWIN_CRT_DIGEST
};
struct kwin_crt_guard {
    uint64_t base;
    uint32_t image_size, directory_rva, guard_flags, cookie_rva, gfids_rva;
    uint32_t gfids_count, fid_suppressed, export_suppressed, eh_count;
    uint32_t taken_iat_count, override_count, volatile_count, range_count;
};
/* Call after exact signed-source verification and ordinary PE staging.
 * Inspect at the actual staging base, before imports and mutation. Only
 * PROTECTION_REQUIRED returns a valid record. All statuses block execution. */
enum kwin_crt_status kwin_crt_inspect(const struct kwin_pe_plan *p,
    const uint8_t *image,size_t bytes,uint64_t base,struct kwin_crt_guard *out);
bool kwin_crt_conflicts(const struct kwin_crt_guard *m,uint32_t rva,uint32_t bytes);
const char *kwin_crt_error(enum kwin_crt_status status);
