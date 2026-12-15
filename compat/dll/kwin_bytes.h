/* Private PE helpers used on inert byte buffers, never on a user pointer. */
#pragma once
#include "kwin_link.h"

static inline uint16_t kd16(const uint8_t *p) {
    return (uint16_t)(p[0] | (uint16_t)p[1] << 8);
}
static inline uint32_t kd32(const uint8_t *p) {
    return kd16(p) | (uint32_t)kd16(p+2) << 16;
}
static inline uint64_t kd64(const uint8_t *p) {
    return kd32(p) | (uint64_t)kd32(p+4) << 32;
}
static inline void kdput64(uint8_t *p, uint64_t v) {
    for (unsigned i=0; i<8; ++i) p[i] = (uint8_t)(v >> (8u*i));
}
static inline bool kdguest(uint64_t a) {
    return a >= 0x10000u && a < (UINT64_C(1) << 47);
}
static inline bool kdintersects(uintptr_t a, size_t n, uintptr_t b, size_t m) {
    return n && m && (a <= b ? b-a < n : a-b < m);
}
static inline bool kdspan(uint32_t off, uint32_t n, uint32_t limit) {
    return off <= limit && n <= limit-off;
}
static inline bool kdvalid(const struct kwin_pe_plan *p, size_t cap) {
    return p && p->section_count && p->section_count <= KWIN_PE_MAX_SECTIONS &&
           p->image_size && p->image_size <= KWIN_PE_MAX_BYTES &&
           p->image_size <= cap && p->headers_size &&
           p->headers_size <= p->image_size;
}
/* How much initialized, file-backed data in this ONE readable region?
 * No other section, BSS or page padding can complete a partial table. */
static inline uint32_t kdrun(const struct kwin_pe_plan *p, uint32_t rva,
                             uint32_t want, uint32_t forbid) {
    if (rva < p->headers_size || rva >= p->image_size) return 0;
    for (uint32_t i=0; i<p->section_count; i++) {
        const struct kwin_pe_section *s=&p->sections[i];
        if (rva < s->rva) break;
        uint32_t d=rva-s->rva;
        if (d>=s->size) continue;
        if ((s->flags & want)!=want || (s->flags & forbid) || d>=s->file_size)
            return 0;
        uint32_t n=s->file_size-d;
        if (n>s->size-d) n=s->size-d;
        if (n>p->image_size-rva) n=p->image_size-rva;
        return n;
    }
    return 0;
}
static inline uint32_t kddata(const struct kwin_pe_plan *p, uint32_t rva) {
    return kdrun(p, rva, KWIN_PE_R, KWIN_PE_X);
}
static inline char kdfold(char c) {
    return c>='A' && c<='Z' ? (char)(c+'a'-'A') : c;
}
/* ASCII only; count includes the NUL. Empty names are not valid. */
static inline uint32_t kdascii(const uint8_t *p, uint32_t avail, uint32_t cap) {
    if (avail>cap) avail=cap;
    for (uint32_t i=0; i<avail; ++i) {
        if (!p[i]) return i ? i+1 : 0;
        if (p[i]<0x20 || p[i]>0x7e) return 0;
    }
    return 0;
}
static inline int kdcmp(const char *a, const char *b) {
    while (*a && *a==*b) { ++a; ++b; }
    return (int)(unsigned char)*a-(int)(unsigned char)*b;
}
/* Restricted flat ASCII namespace: no drive/UNC names or dot components.
 * The caller supplies immutable ASCII bytes, including the terminating NUL. */
static inline bool kdbasename(const char *name, uint32_t n, char *out) {
    if (n<2 || n>KWIN_LINK_MAX_DLL || name[0]=='.' || name[n-2]=='.' || name[n-1])
        return false;
    for (uint32_t j=0; j+1<n; ++j) {
        char c=kdfold(name[j]);
        if (!((c>='a' && c<='z') || (c>='0' && c<='9') || c=='_' || c=='-' ||
            (c=='.' && name[j+1]!='.'))) return false;
        if (out) out[j]=c;
    }
    if (out) out[n-1]=0;
    return true;
}
