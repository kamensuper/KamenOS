/* Typed, read-only view over the three authenticated Microsoft runtime
 * images bundled with the Windows Firefox launch graph. This is NOT a
 * load-config, CRT startup or execution gate. Use only after signature/hash
 * pinning and kwin_pe_stage at an independently approved guest address. */
#pragma once
#include "kwin_pe_exports.h"
#define KWIN_CRT_EXPORT_MAX 1515u
enum { KWIN_CRT_EXPORT_RO = 4 }; /* NX, alongside KWIN_EXPORT_RW and BSS */
struct kwin_crt_exports {
    const uint8_t *image; /* immutable, inert staging bytes; not guest memory */
    uint32_t image_size, directory, directory_size;
    uint32_t count, code, initialized, zero_fill, read_only, front_thunks;
    struct kwin_pe_export entries[KWIN_CRT_EXPORT_MAX];
};
bool kwin_crt_exports_inspect(const struct kwin_pe_plan *plan,const uint8_t *image,
    size_t bytes,const char *basename,struct kwin_crt_exports *out);
const struct kwin_pe_export *kwin_crt_export_find(const struct kwin_crt_exports *view,
    const char *name,uint16_t ordinal);
/* Only the four exact MSVCP data exports needed by firefox.exe/mozglue.
 * Returns zero on mismatch. Caller must still check load-config conflicts. */
uint32_t kwin_crt_launcher_width(const struct kwin_crt_exports *view,
    const struct kwin_pe_export *entry);
