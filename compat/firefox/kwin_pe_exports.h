/* Indexed, inert PE32+ export inspection for the pinned Firefox launch set.
 * Views borrow an immutable, previously staged PE, NEVER live user memory.
 * No pointer, thunk or execution authority is returned by a lookup. */
#pragma once
#include "kwin_pe.h"
#define KWIN_PE_EXPORT_MAX 512u
enum kwin_export_kind {
    KWIN_EXPORT_NONE=0, KWIN_EXPORT_RX, KWIN_EXPORT_RW, KWIN_EXPORT_BSS
};
struct kwin_pe_export {
    uint32_t name_rva, rva;
    uint16_t ordinal, kind;
};
struct kwin_pe_exports {
    const uint8_t *image;
    uint32_t image_size, directory, directory_size;
    uint32_t count, code, initialized, zero_fill, first_ordinal;
    struct kwin_pe_export entries[KWIN_PE_EXPORT_MAX];
};
/* Use heap or static storage, not a kernel stack object. Requires a
 * successful kwin_pe_stage at an independently checked guest image base. */
bool kwin_pe_exports_inspect(const struct kwin_pe_plan *plan,const uint8_t *image,
    size_t bytes,const char *basename,struct kwin_pe_exports *out);
/* Exact ASCII name with ordinal 0, or NULL + ordinal. NULL on failure.
 * Only KWIN_EXPORT_RX is a code location; never call RW or BSS. */
const struct kwin_pe_export *kwin_pe_export_find(const struct kwin_pe_exports *view,
    const char *name,uint16_t ordinal);
