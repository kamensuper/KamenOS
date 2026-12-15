/* KamenOS: narrow AMD64 PE32+ planner. The file stays data; this module
 * has no way to enter it, allocate guest pages, or resolve a DLL. */
#include "kwin_pe.h"
#include "k.h"

enum {
    PE_AMD64 = 0x8664, PE_PLUS = 0x20b,
    RELOCS_STRIPPED = 1, EXECUTABLE_IMAGE = 2, IMAGE_DLL = 0x2000,
    DIR_IMPORT = 1, DIR_CERT = 4, DIR_RELOC = 5, DIR_TLS = 9,
    DIR_CONFIG = 10, DIR_BOUND = 11, DIR_IAT = 12, DIR_DELAY = 13, DIR_CLR = 14
};

#define DIR_BIT(n) (1u << (n))
#define LOW_LIMIT (UINT64_C(1) << 47)

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)(p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t get32(const uint8_t *p) {
    return (uint32_t)get16(p) | ((uint32_t)get16(p + 2) << 16);
}

static uint64_t get64(const uint8_t *p) {
    return (uint64_t)get32(p) | ((uint64_t)get32(p + 4) << 32);
}

static void put64(uint8_t *p, uint64_t value) {
    for (unsigned i = 0; i < 8; ++i) p[i] = (uint8_t)(value >> (8u * i));
}

static bool fits(size_t start, size_t n, size_t limit) {
    return start <= limit && n <= limit - start;
}

static bool intersects(uintptr_t a, size_t na, uintptr_t b, size_t nb) {
    return na && nb && (a <= b ? b - a < na : a - b < nb);
}

/* Sizes are bounded by KWIN_PE_MAX_BYTES before rounding. */
static uint32_t page_end(uint32_t n) {
    return (n + KWIN_PE_PAGE - 1u) & ~(KWIN_PE_PAGE - 1u);
}

static bool valid_base(uint64_t base, uint32_t size) {
    return base >= 0x10000u && !(base & 0xffffu) && base <= LOW_LIMIT - size;
}

/* Return bytes only from a contiguous, file-backed section. Never follow
 * an RVA into a header, an unmapped gap or a section's zero-filled tail. */
static const uint8_t *source(const uint8_t *file, const struct kwin_pe_plan *p,
                             uint32_t rva, uint32_t n) {
    for (uint32_t i = 0; i < p->section_count; ++i) {
        const struct kwin_pe_section *s = &p->sections[i];
        if (rva < s->rva) break;
        uint32_t offset = rva - s->rva;
        if (fits(offset, n, s->file_size)) return file + s->file_offset + offset;
    }
    return NULL;
}

/* First pass (image == NULL) validates all fixups. Second pass reads
 * immutable records, never the bytes being patched. Accept sorted disjoint
 * DIR64s and type-zero padding, as emitted by the supported linkers. */
static int fixups(const uint8_t *file, const struct kwin_pe_plan *p,
                  uint8_t *image, uint64_t delta) {
    if (!p->reloc_size) return delta ? KWIN_PE_RELOC : KWIN_PE_OK;
    const uint8_t *dir = source(file, p, p->reloc_rva, p->reloc_size);
    if (!dir || (p->characteristics & RELOCS_STRIPPED)) return KWIN_PE_RELOC;
    uint32_t end = 0, pos = 0;
    while (pos < p->reloc_size) {
        if (p->reloc_size - pos < 8) return KWIN_PE_RELOC;
        uint32_t page = get32(dir + pos), block = get32(dir + pos + 4);
        if (page % KWIN_PE_PAGE || page >= p->image_size ||
            block < 8 || block % 4 || block > p->reloc_size - pos) return KWIN_PE_RELOC;
        for (uint32_t j = 8; j < block; j += 2) {
            uint16_t slot = get16(dir + pos + j);
            if (!(slot >> 12)) continue;
            uint32_t rva = page + (slot & 0xfffu);
            if ((slot >> 12) != 10 || rva < end || !source(file, p, rva, 8) ||
                intersects(rva, 8, p->reloc_rva, p->reloc_size)) return KWIN_PE_RELOC;
            end = rva + 8;
            if (image) put64(image + rva, get64(image + rva) + delta);
        }
        pos += block;
    }
    return KWIN_PE_OK;
}

static int directories(const uint8_t *file, size_t len, const uint8_t *table,
                       uint32_t count, struct kwin_pe_plan *p) {
    for (uint32_t i = 0; i < count; ++i) {
        uint32_t rva = get32(table + 8*i), n = get32(table + 8*i + 4);
        if (!rva && !n) continue;
        if (!rva || !n) return KWIN_PE_DIRECTORY;
        if (i == DIR_CERT) {
            /* Authenticode's entry is a file offset, NOT a mapped RVA.
             * Checking its extent makes no assertion about trust. */
            if (rva % 8 || !fits(rva, n, len)) return KWIN_PE_DIRECTORY;
        } else {
            const uint8_t *d = source(file, p, rva, n);
            if (!d) return KWIN_PE_DIRECTORY;
            if (i == DIR_IMPORT) {
                /* GNU ld can emit an .idata containing only a terminator.
                 * The binder is responsible for symbols and individual IATs. */
                uint32_t off = 0;
                for (;;) {
                    if (n - off < 20) return KWIN_PE_DIRECTORY;
                    const uint8_t *item = d + off;
                    if (!(get32(item) | get32(item + 4) | get32(item + 8) |
                          get32(item + 12) | get32(item + 16))) break;
                    if (!get32(item + 12) || !get32(item + 16)) return KWIN_PE_DIRECTORY;
                    off += 20;
                }
                if (!off) continue;
                p->import_rva = rva;
                p->import_size = n;
            } else if (i == DIR_IAT) {
                p->iat_rva = rva;
                p->iat_size = n;
            } else if (i == DIR_RELOC) {
                p->reloc_rva = rva;
                p->reloc_size = n;
            }
        }
        p->directory_mask |= DIR_BIT(i);
    }
    return fixups(file, p, NULL, 0);
}

static int parse(const uint8_t *file, size_t len, struct kwin_pe_plan *p) {
    if (!file) return KWIN_PE_ARGUMENT;
    if (len > KWIN_PE_MAX_BYTES) return KWIN_PE_LIMIT;
    if (len < 64 || file[0] != 'M' || file[1] != 'Z') return KWIN_PE_FORMAT;
    uint32_t nt = get32(file + 60);
    if (nt < 64 || !fits(nt, 24, len)) return KWIN_PE_BOUNDS;
    const uint8_t *coff = file + nt;
    if (get32(coff) != 0x4550) return KWIN_PE_FORMAT;
    p->characteristics = get16(coff + 22);
    if (get16(coff + 4) != PE_AMD64 || !(p->characteristics & EXECUTABLE_IMAGE))
        return KWIN_PE_TARGET;
    p->section_count = get16(coff + 6);
    if (!p->section_count || p->section_count > KWIN_PE_MAX_SECTIONS) return KWIN_PE_LIMIT;
    uint32_t opt_len = get16(coff + 20);
    if (opt_len < 112 || !fits(nt + 24u, opt_len, len)) return KWIN_PE_BOUNDS;
    const uint8_t *opt = coff + 24;
    if (get16(opt) != PE_PLUS) return KWIN_PE_TARGET;
    p->entry_rva = get32(opt + 16);
    p->image_base = get64(opt + 24);
    p->image_size = get32(opt + 56);
    p->headers_size = get32(opt + 60);
    p->subsystem = get16(opt + 68);
    if (p->subsystem != 2 && p->subsystem != 3) return KWIN_PE_TARGET;
    if (!p->image_size || p->image_size > KWIN_PE_MAX_BYTES) return KWIN_PE_LIMIT;
    uint32_t align = get32(opt + 36);
    if (get32(opt + 32) != KWIN_PE_PAGE || align < 512 || align > KWIN_PE_PAGE ||
        (align & (align - 1u)) || p->headers_size % align || p->image_size % KWIN_PE_PAGE ||
        !valid_base(p->image_base, p->image_size)) return KWIN_PE_ALIGNMENT;
    uint32_t count = get32(opt + 108);
    if (count > 16 || count * 8u > opt_len - 112u) return KWIN_PE_DIRECTORY;
    uint32_t sec_off = nt + 24u + opt_len;
    if (p->headers_size > len || p->headers_size > p->image_size ||
        !fits(sec_off, 40u * p->section_count, p->headers_size)) return KWIN_PE_BOUNDS;
    uint32_t end = page_end(p->headers_size);
    bool entry_ok = !p->entry_rva && (p->characteristics & IMAGE_DLL);
    for (uint32_t i = 0; i < p->section_count; ++i) {
        const uint8_t *h = file + sec_off + 40*i;
        struct kwin_pe_section *s = &p->sections[i];
        uint32_t vs = get32(h + 8), attr = get32(h + 36);
        s->rva = get32(h + 12);
        s->file_size = get32(h + 16);
        s->file_offset = get32(h + 20);
        s->size = vs > s->file_size ? vs : s->file_size;
        if (s->rva % KWIN_PE_PAGE || (s->file_size &&
            (s->file_size % align || s->file_offset % align))) return KWIN_PE_ALIGNMENT;
        if (!s->size || !fits(s->rva, s->size, p->image_size)) return KWIN_PE_BOUNDS;
        if (s->rva < end) return KWIN_PE_OVERLAP;
        end = page_end(s->rva + s->size);
        if (s->file_size) {
            if (!fits(s->file_offset, s->file_size, len)) return KWIN_PE_BOUNDS;
            if (s->file_offset < p->headers_size) return KWIN_PE_OVERLAP;
            for (uint32_t j = 0; j < i; ++j) {
                const struct kwin_pe_section *other = &p->sections[j];
                if (intersects(other->file_offset, other->file_size,
                               s->file_offset, s->file_size)) return KWIN_PE_OVERLAP;
            }
        }
        if (attr & 0x40000000u) s->flags |= KWIN_PE_R;
        if (attr & 0x80000000u) s->flags |= KWIN_PE_W;
        if (attr & 0x20000000u) s->flags |= KWIN_PE_X;
        if (!(s->flags & KWIN_PE_R) || ((s->flags & KWIN_PE_W) && (s->flags & KWIN_PE_X)))
            return KWIN_PE_PERMISSIONS;
        if ((s->flags & KWIN_PE_X) && p->entry_rva >= s->rva &&
            p->entry_rva - s->rva < s->file_size && (!vs || p->entry_rva - s->rva < vs))
            entry_ok = true;
    }
    if (!entry_ok) return KWIN_PE_ENTRY;
    return directories(file, len, opt + 112, count, p);
}

int kwin_pe_parse(const uint8_t *file, size_t file_size, struct kwin_pe_plan *out) {
    if (!out) return KWIN_PE_ARGUMENT;
    memset(out, 0, sizeof(*out));
    int rc = parse(file, file_size, out);
    if (rc) memset(out, 0, sizeof(*out));
    return rc;
}

int kwin_pe_check_start(const struct kwin_pe_plan *p, bool allow_imports) {
    if (!p || !p->section_count || p->section_count > KWIN_PE_MAX_SECTIONS)
        return KWIN_PE_ARGUMENT;
    if (p->characteristics & IMAGE_DLL) return KWIN_PE_UNSUPPORTED;
    if (p->import_size && !allow_imports) return KWIN_PE_IMPORTS;
    if (!p->import_size && (p->directory_mask & DIR_BIT(DIR_IAT))) return KWIN_PE_DIRECTORY;
    if (p->directory_mask & (DIR_BIT(DIR_TLS) | DIR_BIT(DIR_CONFIG) | DIR_BIT(DIR_BOUND) |
                             DIR_BIT(DIR_DELAY) | DIR_BIT(DIR_CLR))) return KWIN_PE_UNSUPPORTED;
    return KWIN_PE_OK;
}

int kwin_pe_stage(const uint8_t *file, size_t file_size, const struct kwin_pe_plan *p,
                  uint64_t base, uint8_t *image, size_t capacity) {
    if (!file || !p || !image) return KWIN_PE_ARGUMENT;
    struct kwin_pe_plan verified;
    int rc = kwin_pe_parse(file, file_size, &verified);
    if (rc) return rc;
    if (memcmp(&verified, p, sizeof(verified))) return KWIN_PE_ARGUMENT;
    if (capacity < p->image_size) return KWIN_PE_BOUNDS;
    if (!valid_base(base, p->image_size)) return KWIN_PE_ALIGNMENT;
    if (intersects((uintptr_t)image, p->image_size, (uintptr_t)file, file_size) ||
        intersects((uintptr_t)image, p->image_size, (uintptr_t)p, sizeof(*p))) return KWIN_PE_ARGUMENT;
    if (base != p->image_base && !p->reloc_size) return KWIN_PE_RELOC;
    memset(image, 0, p->image_size);
    memcpy(image, file, p->headers_size);
    for (uint32_t i = 0; i < p->section_count; ++i) {
        const struct kwin_pe_section *s = &p->sections[i];
        if (s->file_size) memcpy(image + s->rva, file + s->file_offset, s->file_size);
    }
    if (base != p->image_base) return fixups(file, p, image, base - p->image_base);
    return KWIN_PE_OK;
}

const char *kwin_pe_error(int rc) {
    static const char *const errors[] = {
        "ok", "bad argument or stale plan", "not a PE file", "not an AMD64 PE32+ application",
        "image or section limit", "unsupported alignment or base", "outside file or image",
        "overlapping ranges", "unsupported section permissions", "entry not in initialized code",
        "invalid data directory", "unsupported or invalid base relocation", "imports need binding",
        "unsupported startup requirements"
    };
    return (unsigned)rc < sizeof(errors)/sizeof(errors[0]) ? errors[rc] : "unknown PE status";
}
