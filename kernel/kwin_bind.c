/* A deliberately small, fail-closed PE32+ binder, not a system DLL loader.
 * Format: https://learn.microsoft.com/windows/win32/debug/pe-format#the-idata-section
 * Never call imported code here. Work only on private, pre-publication bytes.
 */
#include "kwin_bind.h"

_Static_assert(KWIN_BRIDGE_BYTES == KWIN_PE_PAGE, "one RX bridge page");
_Static_assert(KWIN_BRIDGE_VA % KWIN_PE_PAGE == 0, "aligned bridge VA");

struct symbol {
    const char *name;
    uint32_t length;                /* includes NUL */
    uint32_t offset;
};

static const struct symbol symbols[] = {
    {"GetStdHandle", sizeof("GetStdHandle"), KWIN_GETSTD_OFF},
    {"WriteFile", sizeof("WriteFile"), KWIN_WRITEFILE_OFF},
    {"ExitProcess", sizeof("ExitProcess"), KWIN_EXITPROCESS_OFF},
};

enum { NSYM = sizeof(symbols) / sizeof(symbols[0]), DESC_SIZE = 20 };

static uint32_t rd32(const uint8_t *b) {
    return (uint32_t)b[0] | (uint32_t)b[1] << 8 |
           (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
}

static uint64_t rd64(const uint8_t *b) {
    return rd32(b) | (uint64_t)rd32(b + 4) << 32;
}

static void wr64(uint8_t *b, uint64_t v) {
    for (unsigned i = 0; i < 8; ++i) b[i] = (uint8_t)(v >> (8 * i));
}

/* The loader already checks the plan itself. Additionally require every
 * referenced import record (including terminators) to fit in file-backed,
 * readable, non-executable bytes of ONE section. No code, header, gap, or
 * virtual zero padding can double as an IAT or supply a missing NUL. */
static bool data(const struct kwin_pe_plan *p, uint32_t rva, uint32_t n) {
    if (!rva || rva < p->headers_size || rva >= p->image_size || n > p->image_size - rva)
        return false;
    for (uint32_t i = 0; i < p->section_count; i++) {
        const struct kwin_pe_section *s = &p->sections[i];
        if (rva < s->rva || rva - s->rva >= s->size) continue;
        uint32_t off = rva - s->rva;
        return (s->flags & (KWIN_PE_R | KWIN_PE_X)) == KWIN_PE_R &&
               n <= s->size - off && off < s->file_size && n <= s->file_size - off;
    }
    return false;
}

static bool overlaps(uint32_t a, uint32_t n, uint32_t b, uint32_t m) {
    return a < (uint64_t)b + m && b < (uint64_t)a + n;
}

static bool exact(const uint8_t *s, const char *name, uint32_t n, bool fold_ascii) {
    for (uint32_t i = 0; i < n; i++) {
        uint8_t c = s[i];
        if (fold_ascii && c >= 'A' && c <= 'Z') c += 'a' - 'A';
        if (c != (uint8_t)name[i]) return false;
    }
    return true;
}

enum kwin_bind_status kwin_bind(const struct kwin_pe_plan *p, uint8_t *image,
                                size_t image_bytes) {
    if (!p || !image || !p->section_count || p->section_count > KWIN_PE_MAX_SECTIONS ||
        !p->image_size || p->image_size > KWIN_PE_MAX_BYTES || p->image_size > image_bytes ||
        p->image_base > UINT64_MAX - p->image_size)
        return KWIN_BIND_ARGUMENT;
    if (!p->import_rva && !p->import_size)
        return (p->iat_rva || p->iat_size) ? KWIN_BIND_DESCRIPTOR : KWIN_BIND_OK;
    if (p->image_base < KWIN_BRIDGE_VA + KWIN_BRIDGE_BYTES &&
        p->image_base + p->image_size > KWIN_BRIDGE_VA)
        return KWIN_BIND_COLLISION;

    /* Only KERNEL32.dll, so at most one descriptor followed by a full zero
     * descriptor. Some linkers include the rest of .idata in import_size. */
    uint32_t dir = p->import_rva;
    if (p->import_size < 2 * DESC_SIZE || !data(p, dir, p->import_size))
        return KWIN_BIND_BOUNDS;
    const uint8_t *d = image + dir;
    uint32_t lookup = rd32(d), forward = rd32(d + 8), dll = rd32(d + 12), iat = rd32(d + 16);
    if (rd32(d + 4) || (forward && forward != UINT32_MAX) || !dll || !iat)
        return KWIN_BIND_DESCRIPTOR;
    for (unsigned i = DESC_SIZE; i < 2 * DESC_SIZE; i++)
        if (d[i]) return KWIN_BIND_DESCRIPTOR;
    static const char kernel32[] = "kernel32.dll";
    if (!data(p, dll, sizeof(kernel32))) return KWIN_BIND_BOUNDS;
    if (!exact(image + dll, kernel32, sizeof(kernel32), true)) return KWIN_BIND_DLL;

    /* A missing OriginalFirstThunk means use the unbound IAT for lookup.
     * Save the complete binding plan first, so a late failure leaves no
     * earlier thunks resolved. There are exactly three allowed symbols. */
    uint32_t names[NSYM], indices[NSYM], n = 0;
    uint32_t ilt = lookup ? lookup : iat;
    for (;;) {
        uint32_t bytes = 8 * (n + 1);
        if (!data(p, ilt, bytes) || !data(p, iat, bytes)) return KWIN_BIND_BOUNDS;
        uint64_t ref = rd64(image + ilt + 8 * n);
        if (rd64(image + iat + 8 * n) != ref) return KWIN_BIND_THUNK;
        if (!ref) break;
        if (n == NSYM) return KWIN_BIND_LIMIT;
        if (ref >> 63) return KWIN_BIND_ORDINAL;
        if (ref > 0x7fffffffu) return KWIN_BIND_THUNK;
        uint32_t rva = (uint32_t)ref;
        if (!data(p, rva, 3)) return KWIN_BIND_BOUNDS;
        unsigned s;
        for (s = 0; s < NSYM; s++) {
            if (data(p, rva, 2 + symbols[s].length) &&
                exact(image + rva + 2, symbols[s].name, symbols[s].length, false))
                break;                              /* skip the two-byte hint */
        }
        if (s == NSYM) return KWIN_BIND_SYMBOL;
        for (unsigned j = 0; j < n; j++)
            if (indices[j] == s) return KWIN_BIND_THUNK;
        names[n] = rva;
        indices[n++] = s;
    }
    if (!n) return KWIN_BIND_THUNK;

    uint32_t extent = 8 * (n + 1);
    /* Directory 12 is optional. If supplied, our single-DLL IAT must be
     * exactly the declared table, including its terminating null entry. */
    if ((p->iat_rva || p->iat_size) && (p->iat_rva != iat || p->iat_size != extent))
        return KWIN_BIND_THUNK;
    if (overlaps(iat, extent, dir, 2 * DESC_SIZE) ||
        overlaps(iat, extent, dll, sizeof(kernel32)) ||
        (lookup && overlaps(iat, extent, lookup, extent)))
        return KWIN_BIND_ALIAS;
    for (unsigned j = 0; j < n; j++)
        if (overlaps(iat, extent, names[j], 2 + symbols[indices[j]].length))
            return KWIN_BIND_ALIAS;

    for (unsigned j = 0; j < n; j++)
        wr64(image + iat + j * 8, (uint64_t)KWIN_BRIDGE_VA + symbols[indices[j]].offset);
    return KWIN_BIND_OK;
}

const char *kwin_bind_strerror(enum kwin_bind_status status) {
    switch (status) {
    case KWIN_BIND_OK: return "ok";
    case KWIN_BIND_ARGUMENT: return "invalid PE staging buffer or plan";
    case KWIN_BIND_BOUNDS: return "import data outside readable non-code file bytes";
    case KWIN_BIND_DESCRIPTOR: return "unsupported or malformed import descriptor list";
    case KWIN_BIND_DLL: return "unsupported DLL";
    case KWIN_BIND_SYMBOL: return "unsupported or unterminated import name";
    case KWIN_BIND_ORDINAL: return "ordinal import not supported";
    case KWIN_BIND_THUNK: return "invalid, repeated or prebound import thunk";
    case KWIN_BIND_ALIAS: return "IAT overlaps other import metadata";
    case KWIN_BIND_LIMIT: return "too many imports";
    case KWIN_BIND_COLLISION: return "image overlaps user bridge page";
    }
    return "unknown binding error";
}
