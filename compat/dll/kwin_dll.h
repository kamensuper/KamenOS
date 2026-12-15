/* KamenOS: a process-local, pre-staged Win64 module namespace.
 * No disk lookup, untrusted native calls, shared mappings, or kernel-mode DLL calls. */
#pragma once
#include "kwin_link.h"

#define KWIN_DLL_MAX_MODULES 32u
#define KWIN_DLL_MAX_PATH 260u
#define KWIN_DLL_MAX_FORWARD 16u
#define KWIN_DLL_MAX_EXPORTS 65536u

enum kwin_dll_status {
    KWIN_DLL_OK, KWIN_DLL_ARGUMENT, KWIN_DLL_LIMIT, KWIN_DLL_PATH,
    KWIN_DLL_DUPLICATE, KWIN_DLL_ADDRESS, KWIN_DLL_PE, KWIN_DLL_UNSUPPORTED,
    KWIN_DLL_EXPORTS, KWIN_DLL_IMPORTS, KWIN_DLL_STATE, KWIN_DLL_CYCLE
};
enum kwin_dll_kind { KWIN_DLL_MAIN, KWIN_DLL_BUILTIN, KWIN_DLL_PRIVATE };

struct kwin_dll_module {
    char name[KWIN_LINK_MAX_DLL];   /* lowercase basename */
    char path[KWIN_DLL_MAX_PATH];   /* logical absolute DOS path */
    uint64_t base;
    uint32_t image_size, entry_rva;
    enum kwin_dll_kind kind;
    uint32_t refs;
    uint32_t dependencies;       /* private module bitset from the actual imports */
    bool pinned;
    /* Private DLLs only; these caller-owned kernel buffers must stay alive
     * and unmodified for the entire lifetime of this process. */
    const struct kwin_pe_plan *plan;
    uint8_t *image;
    uint32_t directory, directory_bytes;
    uint32_t first_ordinal, functions, names, eat, npt, ordinal_table;
};

/* The optional trusted router maps normalized contract names to a named
 * registered builtin only. NULL symbol means a module query, not ordinal.
 * The caller must not install a router after linking or at guest request. */
typedef const char *(*kwin_dll_route_fn)(const char *contract,const char *symbol);

/* Optional, per-process, pre-staged name search only. Never adds modules,
 * consults a filesystem, changes dependencies, or affects static linking. */
enum kwin_dll_scope {
    KDS_APP=0x200, KDS_USER=0x400, KDS_SYSTEM=0x800, KDS_DEFAULT=0x1000
};
struct kwin_dll_search {
    uint32_t defaults,user;
    bool active;
};
struct kwin_dll_registry {
    kwin_link_resolve_fn builtin;
    void *ctx;
    uint32_t count;
    bool linked, failed, initializing, lifecycle_used;
    uint8_t order[KWIN_DLL_MAX_MODULES];  /* private dependencies first */
    uint32_t order_count;
    struct kwin_dll_module modules[KWIN_DLL_MAX_MODULES];
    kwin_dll_route_fn route;
    struct kwin_dll_search search;
};

/* Allocate the registry OUTSIDE kernel stacks. Zero it or call init. EXE and
 * builtin addresses are mapped by the caller. A builtin address is a handle
 * into an existing guest bridge, not a purported Windows PE export table. */
enum kwin_dll_status kwin_dll_init(struct kwin_dll_registry *reg,
    const char *path, uint64_t base, uint32_t image_size, uint32_t entry_rva,
    kwin_link_resolve_fn builtin, void *ctx);
enum kwin_dll_status kwin_dll_builtin(struct kwin_dll_registry *reg,
    const char *path, uint64_t base, uint32_t image_size);

/* Install one contract router before linking. Never allow a pre-registered
 * file to shadow a virtual contract, or the reverse. Disabled by default. */
bool kwin_dll_route(struct kwin_dll_registry *reg,kwin_dll_route_fn fn);

/* Caller-supplied trusted source snapshots ONLY. Parse, relocate (DIR64),
 * validate the export view, and add this DLL to the per-process allowlist.
 * No mapping until ALL modules have linked. No aliasing among inputs, outputs
 * and existing registered object storage. Nonzero DllMain/TLS and unsafe or
 * unsupported startup requirements are rejected, not silently ignored. */
enum kwin_dll_status kwin_dll_stage(struct kwin_dll_registry *reg,
    const char *path, const uint8_t *file, size_t file_bytes,
    uint64_t base, struct kwin_pe_plan *plan, uint8_t *image, size_t capacity);

/* For callers with a separate, checked user-mode lifecycle runner ONLY.
 * Unlike kwin_dll_stage, accepts a nonzero entrypoint and records its RVA.
 * No entrypoint is ever called by the parser, binder or mapper. */
enum kwin_dll_status kwin_dll_stage_initializable(struct kwin_dll_registry *reg,
    const char *path, const uint8_t *file, size_t file_bytes,
    uint64_t base, struct kwin_pe_plan *plan, uint8_t *image, size_t capacity);

/* The caller MUST install the static TLS adapter before VM sealing and
 * use the TLS-aware lifetime backend. Requires directory 9, unlike either
 * legacy path. Still requires an independent checked binder + mapper. */
enum kwin_dll_status kwin_dll_stage_tls(struct kwin_dll_registry *reg,
    const char *path, const uint8_t *file, size_t file_bytes,
    uint64_t base, struct kwin_pe_plan *plan, uint8_t *image, size_t capacity);

/* Topologically order a bounded private module graph. Public for host checks.
 * Requires zero < count <= 32. Non-private indices do not enter the order. */
bool kwin_dll_order(struct kwin_dll_registry *reg);

/* Bind all private dependencies, including forward references to peers.
 * On failure discard the WHOLE unpublished process, not just the last DLL.
 * On success bind the main program with kwin_link_bind(...,kwin_dll_resolve,
 * reg,scratch), then map sections at module.base with their final permissions. */
enum kwin_dll_status kwin_dll_link(struct kwin_dll_registry *reg,
                                    struct kwin_link_workspace *scratch);
uint64_t kwin_dll_resolve(void *reg, const char *dll, const char *name, uint16_t ordinal);

/* Case insensitive module lookup. Absolute paths are allowed only on exact
 * (case-folded) matches to a predeclared path. Missing .dll is appended
 * for simple basenames. NULL means the main image, never an ambient search. */
struct kwin_dll_module *kwin_dll_find(struct kwin_dll_registry *reg, const char *name);
struct kwin_dll_module *kwin_dll_by_address(struct kwin_dll_registry *reg,
                                           uint64_t va, bool interior);
const char *kwin_dll_error(enum kwin_dll_status status);
