/* KamenOS: multi-DLL PE32+ import binding before a process is published. */
#pragma once
#include "kwin_pe.h"

/* Process-owned scratch, NOT a kernel stack object. Allocate once with
 * kmalloc_try(sizeof(struct kwin_link_workspace)); reuse for each PE. */
#define KWIN_LINK_MAX_MODULES 128u
#define KWIN_LINK_MAX_IMPORTS 4096u
#define KWIN_LINK_MAX_DLL 128u       /* including NUL */
#define KWIN_LINK_MAX_NAME 512u      /* including NUL */
struct kwin_link_workspace {
    struct kwin_link_slot {
        uint64_t target;
        uint32_t name_rva;
        uint16_t name_bytes;
    } slots[KWIN_LINK_MAX_IMPORTS];
    struct kwin_link_table {
        uint32_t lookup, iat, bytes, dll, dll_bytes;
    } tables[KWIN_LINK_MAX_MODULES];
    uint32_t table_count, slot_count;
};

enum kwin_link_status {
    KWIN_LINK_OK, KWIN_LINK_ARGUMENT, KWIN_LINK_BOUNDS, KWIN_LINK_DESCRIPTOR,
    KWIN_LINK_DLL, KWIN_LINK_NAME, KWIN_LINK_THUNK, KWIN_LINK_ALIAS,
    KWIN_LINK_LIMIT, KWIN_LINK_UNRESOLVED, KWIN_LINK_ADDRESS
};

/* dll: lower-case ASCII basename including extension, no path or traversal.
 * name: exact, case-sensitive ASCII symbol. NULL means use ordinal instead.
 * Return 0 to reject, else the guest VA of an approved user RX function.
 * Never return kernel/host pointers. Borrowed strings live only for this call.
 * The callback must not mutate the image, plan, scratch, or loader state. */
typedef uint64_t (*kwin_link_resolve_fn)(void *ctx, const char *dll,
                                         const char *name, uint16_t ordinal);

/* Read-only validated import inventory. A successful inspect() yields only
 * checked ranges and strings, NEVER bound targets or admission. No resolver
 * or file lookup is called. Every previous slot target is invalidated. */
enum kwin_link_status kwin_link_inspect(const struct kwin_pe_plan *p,
    const uint8_t *image, size_t bytes, struct kwin_link_workspace *w);

/* p: validated plan from kwin_pe_parse. image: disjoint, writable output
 * from kwin_pe_stage, not live guest memory. scratch: unique, non-overlapping.
 * Errors leave all image bytes unchanged. The caller must enforce the guest
 * mapping permissions and reject any bridge collision before user entry. */
enum kwin_link_status kwin_link_bind(const struct kwin_pe_plan *p,
                                     uint8_t *image, size_t image_bytes,
                                     kwin_link_resolve_fn resolve, void *ctx,
                                     struct kwin_link_workspace *scratch);
const char *kwin_link_error(enum kwin_link_status status);
