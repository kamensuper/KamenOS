/* Fixed guest byte layouts; do not cast host structs or pointers to a
 * guest ABI. See README.md for the documented subset vs fixture policy. */
#include "kwin_startup.h"
#include <stdbool.h>

#define PAGE 4096u
#define LOW UINT64_C(0x10000)
#define END (UINT64_C(1) << 47)
#define PEB (2u * PAGE)
#define PARAMS (3u * PAGE)
#define STRINGS (PARAMS + 0x480u)
#define MAX_UNITS 32767u         /* including the terminating NUL */

static void put16(uint8_t *p, uint16_t x) {
    p[0] = (uint8_t)x;
    p[1] = (uint8_t)(x >> 8);
}

static void put32(uint8_t *p, uint32_t x) {
    put16(p, (uint16_t)x);
    put16(p + 2, (uint16_t)(x >> 16));
}

static void put64(uint8_t *p, uint64_t x) {
    put32(p, (uint32_t)x);
    put32(p + 4, (uint32_t)(x >> 32));
}

static bool extent(uint64_t a, uint64_t bytes) {
    return a >= LOW && a < END && bytes && bytes <= END - a &&
           !((a | bytes) & (PAGE - 1));
}

static bool overlap(uint64_t a, uint64_t an, uint64_t b, uint64_t bn) {
    return a < b + bn && b < a + an;
}

/* Each writer represents a single UNICODE_STRING, or the environment block.
 * Measure with p == NULL; then emit the exact same bytes on the second pass. */
struct writer {
    uint8_t *p;
    uint32_t used;
    enum kwin_startup_status error;
};

static void unit(struct writer *w, uint16_t ch) {
    if (w->error) return;
    if (w->used == MAX_UNITS * 2) { w->error = KWIN_STARTUP_LIMIT; return; }
    if (w->p) put16(w->p + w->used, ch);
    w->used += 2;
}

/* Consume one strict UTF-8 scalar, never reading past the first NUL. */
static void scalar(struct writer *w, const unsigned char **s) {
    uint32_t c = *(*s)++;
    if (c < 0x80) { unit(w, (uint16_t)c); return; }
    if (c < 0xc2 || c > 0xf4) { w->error = KWIN_STARTUP_TEXT; return; }
    unsigned n = c < 0xe0 ? 1 : c < 0xf0 ? 2 : 3;
    c &= 0x3fu >> n;
    for (unsigned i = 0; i < n; ++i) {
        uint32_t b = **s;
        if ((b & 0xc0) != 0x80) { w->error = KWIN_STARTUP_TEXT; return; }
        ++*s;
        c = (c << 6) | (b & 0x3f);
    }
    if ((n == 2 && c < 0x800) || (n == 3 && c < 0x10000) ||
        (c >= 0xd800 && c <= 0xdfff) || c > 0x10ffff) {
        w->error = KWIN_STARTUP_TEXT;
        return;
    }
    if (c >= 0x10000) {
        c -= 0x10000;
        unit(w, (uint16_t)(0xd800 + (c >> 10)));
        c = 0xdc00 + (c & 0x3ff);
    }
    unit(w, (uint16_t)c);
}

static void text(struct writer *w, const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    while (!w->error && *p) scalar(w, &p);
}

static bool alpha(unsigned char ch) {
    return (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z');
}

static void path(struct writer *w, const char *s, bool dir) {
    if (!alpha((unsigned char)s[0]) || s[1] != ':' || s[2] != '\\') {
        w->error = KWIN_STARTUP_TEXT;
        return;
    }
    const unsigned char *p = (const unsigned char *)s;
    while (!w->error && *p) {
        if (*p == '"' || *p == '/' || *p < ' ') { w->error = KWIN_STARTUP_TEXT; return; }
        scalar(w, &p);
    }
    if (w->error) return;
    if (p[-1] == '\\') {
        if (!dir) w->error = KWIN_STARTUP_TEXT;
    } else if (dir) unit(w, '\\');
}

/* Quote *every* tail argument. MS CRT rules: 2N+1 backslashes before an
 * embedded quotation mark, 2N before the closing one, N everywhere else. */
static void argument(struct writer *w, const char *s) {
    const unsigned char *p = (const unsigned char *)s;
    unit(w, '"');
    while (!w->error && *p) {
        uint32_t run = 0;
        while (*p == '\\') {
            if (++run > MAX_UNITS) { w->error = KWIN_STARTUP_LIMIT; return; }
            ++p;
        }
        if (*p == '"' || !*p) run *= 2;
        for (uint32_t i = 0; i < run && !w->error; ++i) unit(w, '\\');
        if (*p == '"') unit(w, '\\');
        if (*p && !w->error) scalar(w, &p);
    }
    unit(w, '"');
}

static unsigned char fold(unsigned char c) {
    return c >= 'a' && c <= 'z' ? (unsigned char)(c - 'a' + 'A') : c;
}

static int env_compare(const char *a, const char *b) {
    /* Keys have been validated as ASCII. A shorter equal prefix sorts first. */
    while (*a != '=' && *b != '=') {
        int d = (int)fold((unsigned char)*a++) - (int)fold((unsigned char)*b++);
        if (d) return d;
    }
    return (*b == '=') - (*a == '=');
}

static enum kwin_startup_status order_env(const struct kwin_startup_request *r,
                                           uint8_t order[KWIN_STARTUP_MAX_ENV]) {
    for (size_t i = 0; i < r->env_count; ++i) {
        const char *s = r->env[i];
        if (!s || !*s || *s == '=') return KWIN_STARTUP_ARGUMENT;
        for (size_t k = 0; s[k] != '='; ++k) {
            unsigned char ch = (unsigned char)s[k];
            if (k >= 127) return KWIN_STARTUP_LIMIT;
            if (!(alpha(ch) || ch == '_' || (ch >= '0' && ch <= '9')))
                return KWIN_STARTUP_TEXT;
        }
        size_t j = i;
        while (j) {
            int diff = env_compare(s, r->env[order[j - 1]]);
            if (!diff) return KWIN_STARTUP_ARGUMENT;
            if (diff > 0) break;
            order[j] = order[j - 1];
            --j;
        }
        order[j] = (uint8_t)i;
    }
    return KWIN_STARTUP_OK;
}

static enum kwin_startup_status preflight(const struct kwin_startup_request *r,
                                         uint8_t order[KWIN_STARTUP_MAX_ENV]) {
    if (!r || !r->pid || !r->tid || !r->image_path || !r->directory ||
        (r->arg_count && !r->args) || (r->env_count && !r->env) ||
        (r->module_count && !r->modules)) return KWIN_STARTUP_ARGUMENT;
    if (r->arg_count > KWIN_STARTUP_MAX_ARGS || r->env_count > KWIN_STARTUP_MAX_ENV ||
        r->module_count > KWIN_STARTUP_MAX_MODULES)
        return KWIN_STARTUP_LIMIT;
    for (size_t i = 0; i < r->arg_count; ++i)
        if (!r->args[i]) return KWIN_STARTUP_ARGUMENT;
    if (!extent(r->base, PAGE) || !extent(r->image_base, r->image_bytes) ||
        r->stack_limit < LOW + PAGE || r->stack_top >= END ||
        r->stack_top <= r->stack_limit ||
        !extent(r->stack_limit, r->stack_top - r->stack_limit) ||
        overlap(r->image_base, r->image_bytes, r->stack_limit - PAGE,
                r->stack_top - r->stack_limit + PAGE))
        return KWIN_STARTUP_ADDRESS;
    return order_env(r, order);
}

/* A loader inventory is a startup snapshot, not a way to ask for mappings.
 * Never follow or reuse user-modified LIST_ENTRY pointers in the kernel.
 * The EXE appears in load/memory order; only DLLs appear in init order. */
#define LDR_BYTES 0x58u
#define MOD_BYTES 0x120u
static void ldr_links(uint8_t *dst, uint32_t start, uint64_t base,
                      uint32_t count, uint32_t link, uint32_t first) {
    uint32_t head = start + 0x10u + link;
    uint32_t item = start + LDR_BYTES + link;
    uint64_t h = base + head;
    uint64_t a = base + item;
    put64(dst + head, first == count ? h : a + first * MOD_BYTES);
    put64(dst + head + 8, first == count ? h : a + (count - 1) * MOD_BYTES);
    for (uint32_t i = first; i < count; ++i) {
        uint8_t *entry = dst + item + i * MOD_BYTES;
        put64(entry, i + 1 == count ? h : a + (i + 1) * MOD_BYTES);
        put64(entry + 8, i == first ? h : a + (i - 1) * MOD_BYTES);
    }
}

static void unicode_string(uint8_t *s, uint64_t buffer, uint32_t total) {
    put16(s, (uint16_t)(total - 2));
    put16(s + 2, (uint16_t)total);
    put64(s + 8, buffer);
}

static enum kwin_startup_status inventory(const struct kwin_startup_request *r,
                                          uint8_t *dst, uint32_t *offset,
                                          struct kwin_startup_layout *l) {
    if (!r->module_count) return KWIN_STARTUP_OK;
    uint32_t count = (uint32_t)r->module_count;
    uint32_t start = *offset;
    uint32_t next = start + LDR_BYTES + count * MOD_BYTES;
    if (next > KWIN_STARTUP_MAX_BYTES) return KWIN_STARTUP_LIMIT;
    l->ldr = r->base + start;
    l->module_count = count;
    if (dst) {
        put64(dst + PEB + 0x18, l->ldr);
        put32(dst + start, LDR_BYTES);
        dst[start + 4] = 1;
        ldr_links(dst, start, r->base, count, 0x00, 0);
        ldr_links(dst, start, r->base, count, 0x10, 0);
        ldr_links(dst, start, r->base, count, 0x20, 1);
    }
    for (uint32_t i = 0; i < count; ++i) {
        const struct kwin_startup_module *m = &r->modules[i];
        if (!m->name || !*m->name) return KWIN_STARTUP_ARGUMENT;
        if (!extent(m->base, m->image_size) || m->entry_rva >= m->image_size ||
            overlap(m->base, m->image_size, r->stack_limit - PAGE,
                    r->stack_top - r->stack_limit + PAGE))
            return KWIN_STARTUP_ADDRESS;
        if (!i && (m->base != r->image_base || m->image_size != r->image_bytes))
            return KWIN_STARTUP_ADDRESS;
        for (uint32_t j = 0; j < i; ++j)
            if (overlap(r->modules[j].base, r->modules[j].image_size, m->base, m->image_size))
                return KWIN_STARTUP_ADDRESS;
        struct writer w = { .p = dst ? dst + next : NULL };
        const unsigned char *p = (const unsigned char *)m->name;
        uint32_t basename = 0;
        while (*p && !w.error) {
            if (*p == '"' || *p == '/' || *p < ' ') return KWIN_STARTUP_TEXT;
            if (*p == '\\') basename = w.used + 2;
            scalar(&w, &p);
        }
        if (w.error) return w.error;
        if (!i) {
            size_t j = 0;
            while (m->name[j] && m->name[j] == r->image_path[j]) ++j;
            if (m->name[j] != r->image_path[j]) return KWIN_STARTUP_TEXT;
        }
        if (basename == w.used) return KWIN_STARTUP_TEXT;
        unit(&w, 0);
        if (w.error) return w.error;
        if (w.used > KWIN_STARTUP_MAX_BYTES - next) return KWIN_STARTUP_LIMIT;
        if (dst) {
            uint8_t *record = dst + start + LDR_BYTES + i * MOD_BYTES;
            put64(record + 0x30, m->base);
            put64(record + 0x38, m->entry_rva ? m->base + m->entry_rva : 0);
            put32(record + 0x40, m->image_size);
            unicode_string(record + 0x48, r->base + next, w.used);
            unicode_string(record + 0x58, r->base + next + basename, w.used - basename);
        }
        next = (next + w.used + 7u) & ~7u;
    }
    *offset = next;
    return KWIN_STARTUP_OK;
}

static enum kwin_startup_status serialize(const struct kwin_startup_request *r,
                                          const uint8_t *order, uint8_t *dst,
                                          struct kwin_startup_layout *l) {
    uint32_t at = STRINGS;
    /* CurrentDirectory.DosPath, ImagePathName, CommandLine, Environment. */
    static const uint32_t field[] = { 0x38, 0x60, 0x70, 0x80 };
    for (unsigned i = 0; i < 4; ++i) {
        struct writer w = { .p = dst ? dst + at : NULL };
        if (i == 0) {
            path(&w, r->directory, true);
            l->directory = r->base + at;
            l->directory_bytes = w.used;
        } else if (i == 1) {
            path(&w, r->image_path, false);
            l->image_path = r->base + at;
        } else if (i == 2) {
            unit(&w, '"');
            text(&w, r->image_path);
            unit(&w, '"');
            for (size_t j = 0; j < r->arg_count && !w.error; ++j) {
                unit(&w, ' ');
                argument(&w, r->args[j]);
            }
            l->command_line = r->base + at;
        } else {
            for (size_t j = 0; j < r->env_count && !w.error; ++j) {
                text(&w, r->env[order[j]]);
                unit(&w, 0);
            }
            if (!r->env_count) unit(&w, 0); /* even an empty block ends in two NULs */
            l->environment = r->base + at;
        }
        unit(&w, 0);
        if (w.error) return w.error;
        if (i == 3) l->environment_bytes = w.used;
        if (dst) {
            uint8_t *f = dst + PARAMS + field[i];
            if (i < 3) {
                unicode_string(f, r->base + at, w.used);
            } else {
                put64(f, r->base + at);
            }
        }
        at = (at + w.used + 7u) & ~7u;
    }
    enum kwin_startup_status error = inventory(r, dst, &at, l);
    if (error) return error;
    l->bytes = (at + PAGE - 1u) & ~(PAGE - 1u);
    if (l->bytes > KWIN_STARTUP_MAX_BYTES) return KWIN_STARTUP_LIMIT;
    if (!extent(r->base, l->bytes) || overlap(r->base, l->bytes, r->image_base, r->image_bytes) ||
        overlap(r->base, l->bytes, r->stack_limit - PAGE, r->stack_top - r->stack_limit + PAGE))
        return KWIN_STARTUP_ADDRESS;

    for (size_t j = 0; j < r->module_count; ++j)
        if (overlap(r->base, l->bytes, r->modules[j].base, r->modules[j].image_size))
            return KWIN_STARTUP_ADDRESS;
    l->teb = r->base;
    l->peb = r->base + PEB;
    l->params = r->base + PARAMS;
    l->rsp = r->stack_top - 40;
    if (dst) {
        put64(dst + 0x08, r->stack_top);
        put64(dst + 0x10, r->stack_limit);
        put64(dst + 0x30, l->teb);
        put64(dst + 0x40, r->pid);
        put64(dst + 0x48, r->tid);
        put64(dst + 0x60, l->peb);
        put64(dst + PEB + 0x10, r->image_base);
        put64(dst + PEB + 0x20, l->params);
        uint32_t params_size = (uint32_t)(l->environment - l->params);
        put32(dst + PARAMS, params_size);
        put32(dst + PARAMS + 4, params_size);
        put32(dst + PARAMS + 8, 1);          /* normalized (absolute) pointers */
        put64(dst + PARAMS + 0x3f0, l->environment_bytes);
    }
    return KWIN_STARTUP_OK;
}

static enum kwin_startup_status build(const struct kwin_startup_request *r,
                                       uint8_t *dst, size_t cap, bool emit,
                                       struct kwin_startup_layout *out) {
    if (!out) return KWIN_STARTUP_ARGUMENT;
    *out = (struct kwin_startup_layout){0};
    uint8_t order[KWIN_STARTUP_MAX_ENV];
    struct kwin_startup_layout plan = {0};
    enum kwin_startup_status status = preflight(r, order);
    if (status) return status;
    status = serialize(r, order, NULL, &plan);
    if (status) return status;
    if (emit) {
        if (!dst) return KWIN_STARTUP_ARGUMENT;
        if (cap < plan.bytes) return KWIN_STARTUP_SPACE;
        for (uint32_t i = 0; i < plan.bytes; ++i) dst[i] = 0;
        /* The kernel-owned input and order are immutable across both passes. */
        status = serialize(r, order, dst, &plan);
        if (status) return status;
    }
    *out = plan;
    return KWIN_STARTUP_OK;
}

enum kwin_startup_status kwin_startup_measure(const struct kwin_startup_request *req,
                                              struct kwin_startup_layout *layout) {
    return build(req, NULL, 0, false, layout);
}

enum kwin_startup_status kwin_startup_pack(const struct kwin_startup_request *req,
                                           uint8_t *dst, size_t capacity,
                                           struct kwin_startup_layout *layout) {
    return build(req, dst, capacity, true, layout);
}
