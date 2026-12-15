/* KamenOS: AMD64 PE32+ layout and data staging. No execution or page maps. */
#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KWIN_PE_PAGE           4096u
#define KWIN_PE_MAX_SECTIONS   96u
#define KWIN_PE_MAX_BYTES      (512u << 20)  /* inspection bound; cap guest memory separately */

enum { KWIN_PE_R = 4, KWIN_PE_W = 2, KWIN_PE_X = 1 };

enum kwin_pe_status {
    KWIN_PE_OK = 0, KWIN_PE_ARGUMENT, KWIN_PE_FORMAT, KWIN_PE_TARGET,
    KWIN_PE_LIMIT, KWIN_PE_ALIGNMENT, KWIN_PE_BOUNDS, KWIN_PE_OVERLAP,
    KWIN_PE_PERMISSIONS, KWIN_PE_ENTRY, KWIN_PE_DIRECTORY, KWIN_PE_RELOC,
    KWIN_PE_IMPORTS, KWIN_PE_UNSUPPORTED
};

struct kwin_pe_section {
    uint32_t rva, size, flags; /* page-aligned RVA; round size up when mapping */
    uint32_t file_offset, file_size;
};

struct kwin_pe_plan {
    uint64_t image_base;
    uint32_t image_size, headers_size, entry_rva;
    uint32_t import_rva, import_size; /* both zero for an empty descriptor list */
    uint32_t iat_rva, iat_size;       /* optional directory 12 */
    uint32_t reloc_rva, reloc_size;
    uint32_t directory_mask; /* bit N: nonempty data directory N */
    uint32_t section_count;
    uint16_t characteristics, subsystem;
    struct kwin_pe_section sections[KWIN_PE_MAX_SECTIONS];
};

/* All return zero on success. Buffers belong to the caller, are disjoint,
 * and the file must stay immutable. Never interpret file contents as a
 * native struct. Failure clears the output plan. */
int kwin_pe_parse(const uint8_t *file, size_t file_size, struct kwin_pe_plan *out);

/* A parsed image need not be runnable. Call this before provisioning a
 * process; allow_imports requires a separate successful guarded bind. */
int kwin_pe_check_start(const struct kwin_pe_plan *p, bool allow_imports);

/* Stage a previously parsed image at logical address base into ordinary
 * non-executable storage of capacity >= p->image_size. Includes zero fill
 * and, when rebased, DIR64 fixups. No symbols or TLS are initialized.
 * Publish the result only on success. Map headers R, section pages as
 * planned, and leave all gaps unmapped. */
int kwin_pe_stage(const uint8_t *file, size_t file_size, const struct kwin_pe_plan *p,
                  uint64_t base, uint8_t *image, size_t capacity);
const char *kwin_pe_error(int rc);
