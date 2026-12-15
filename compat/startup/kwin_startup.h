/* KamenOS: build the data for one x86-64 Windows-style process's primary
 * thread in a caller-owned staging buffer. No execution or VM operations. */
#ifndef KWIN_STARTUP_H
#define KWIN_STARTUP_H
#include <stddef.h>
#include <stdint.h>

enum kwin_startup_status {
    KWIN_STARTUP_OK = 0, KWIN_STARTUP_ARGUMENT, KWIN_STARTUP_ADDRESS,
    KWIN_STARTUP_TEXT, KWIN_STARTUP_LIMIT, KWIN_STARTUP_SPACE
};

enum {
    KWIN_STARTUP_MAX_ARGS = 256,
    KWIN_STARTUP_MAX_ENV = 128,
    KWIN_STARTUP_MAX_MODULES = 128,
    KWIN_STARTUP_MAX_BYTES = 64 * 4096
};

/* Mapping inventory supplied by a trusted caller in load order. When
 * present, element zero is the EXE, followed by its private DLLs. A zero
 * entry_rva describes a module without an entry point. */
struct kwin_startup_module {
    const char *name;
    uint64_t base;
    uint32_t image_size, entry_rva;
};

/* All input pointers are trusted, immutable kernel data, never user VAs.
 * Use NUL-terminated UTF-8. args excludes argv[0]; env is a list of NAME=value.
 * Both lists have explicit counts and may be NULL only if empty. */
struct kwin_startup_request {
    uint64_t base;                       /* first VA of the RW/NX data region */
    uint64_t image_base, image_bytes;    /* complete page-aligned PE extent */
    uint64_t stack_limit, stack_top;     /* mapped stack, guard lies just below */
    uint32_t pid, tid;                   /* nonzero IDs supplied by the caller */
    const char *image_path, *directory;  /* absolute DOS drive paths */
    const char *const *args;
    size_t arg_count;
    const char *const *env;
    size_t env_count;
    const struct kwin_startup_module *modules;
    size_t module_count;
};

struct kwin_startup_layout {
    uint64_t teb, peb, params, image_path, command_line, environment, rsp;
    uint64_t directory, ldr;
    uint32_t bytes, environment_bytes;   /* page-rounded total; raw env incl NULs */
    uint32_t directory_bytes, module_count;
};

/* No arguments may alias each other or the buffer. A failure clears *layout
 * if supplied, and never modifies dst. The caller checks all OTHER mappings
 * independently (e.g. bridge and DLLs) and supplies a checked, zeroed stack.
 * The packer independently repeats the preflight; it trusts no cached plan. */
enum kwin_startup_status kwin_startup_measure(const struct kwin_startup_request *req,
                                              struct kwin_startup_layout *layout);
enum kwin_startup_status kwin_startup_pack(const struct kwin_startup_request *req,
                                           uint8_t *dst, size_t capacity,
                                           struct kwin_startup_layout *layout);
#endif
