/* Exact five-image Firefox 157.0 startup policy. All targets and digests
 * are copied into kernel-owned memory. No mutable PE bytes are consulted by
 * the runtime lookup. Suppression and dynamic selection are fail-closed. */
#include "kwin_ff_five.h"
#include <bearssl_hash.h>
static const uint32_t sizes[5]={0x10a000,0xb9000,0x9d000,0x2c000,0xc000};
static const uint32_t counts[3]={1209,107,14};
static const uint32_t cookies[5]={0x75040,0xae040,0x927c0,0x26040,0x8040};
static uint32_t get32(const uint8_t *p) {
    return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static uint64_t get64(const uint8_t *p) {
    return get32(p)|((uint64_t)get32(p+4)<<32);
}
static bool overlaps(uint64_t a,uint64_t n,uint64_t b,uint64_t m) {
    return n && m && (a<b?b-a<n:a-b<m);
}
#define CONFLICT(a,n,b,m) overlaps((uintptr_t)(a),(n),(uintptr_t)(b),(m))
static bool touches_source(const struct kwin_guard_input *input,const void *ptr,size_t bytes) {
    if (CONFLICT(ptr,bytes,input,5*sizeof *input)) return true;
    for (unsigned i=0;i<5;++i)
        if (CONFLICT(ptr,bytes,input[i].image,input[i].bytes) ||
            CONFLICT(ptr,bytes,input[i].plan,sizeof *input[i].plan)) return true;
    return false;
}
static void fingerprint(const uint8_t *image,size_t n,uint8_t out[32]) {
    br_sha256_context ctx;
    br_sha256_init(&ctx);
    br_sha256_update(&ctx,image,n);
    br_sha256_out(&ctx,out);
}
/* Every VCRUNTIME140 front thunk and every GFID that appears among the
 * pinned dynamic override originals or alternates remains pending. The
 * other two CRTs have no such records. No BDD is evaluated or patched. */
static bool dynamic_row(uint32_t rva) {
    static const uint32_t pending[]={
        0x1f010,0x1f020,0x1f030,0x1da00,0x1e490,0x1e3b0,0x1db00,0x1c010,
        0x1c440,0x1cb40,0x1c890,0x1bd60,0x1e580,0x1e190
    };
    for (unsigned i=0;i<sizeof pending/sizeof pending[0];++i)
        if (pending[i]==rva) return true;
    return false;
}
static bool disjoint(const struct kwin_guard_input *a) {
    for (unsigned i=0;i<5;++i) {
        if (!a[i].plan || !a[i].image || a[i].bytes!=sizes[i] ||
            a[i].plan->image_size!=sizes[i]) return false;
        for (unsigned j=0;j<i;++j)
            if (overlaps(a[i].base,a[i].bytes,a[j].base,a[j].bytes) ||
                CONFLICT(a[i].image,a[i].bytes,a[j].image,a[j].bytes)) return false;
        for (unsigned j=0;j<5;++j)
            if (CONFLICT(a[i].image,a[i].bytes,a[j].plan,sizeof *a[j].plan)) return false;
    }
    return true;
}
bool kwin_five_index(struct kwin_five_guard *g,const struct kwin_guard_input in[5]) {
    if (!g || !in || touches_source(in,g,sizeof *g)) return false;
    g->indexed=false;
    g->seeded=false;
    if (!disjoint(in) || !kwin_guard_index(&g->pair,in)) return false;
    g->candidates=KWIN_GUARD_TARGETS;
    g->fid_suppressed=g->export_suppressed=g->override_pending=0;
    uint32_t pos=0;
    for (unsigned i=0;i<3;++i) {
        const struct kwin_guard_input *src=in+i+2;
        struct kwin_crt_guard *m=g->crt+i;
        if (kwin_crt_inspect(src->plan,src->image,src->bytes,src->base,m)!=KWIN_CRT_PROTECTION_REQUIRED ||
            m->gfids_count!=counts[i] || m->cookie_rva!=cookies[i+2] ||
            m->override_count!=(i==1?3u:0u)) return false;
        for (uint32_t j=0;j<m->gfids_count;++j) {
            const uint8_t *row=src->image+m->gfids_rva+5*j;
            uint32_t rva=get32(row);
            g->rows[pos]=rva;
            if (row[4]==1) {
                ++g->fid_suppressed;
                g->classes[pos]=KWIN_FIVE_FID_SUPPRESSED;
            } else if (row[4]==2) {
                ++g->export_suppressed;
                g->classes[pos]=KWIN_FIVE_EXPORT_SUPPRESSED;
            } else if (row[4]) return false;
            else if (i==1 && dynamic_row(rva)) {
                ++g->override_pending;
                g->classes[pos]=KWIN_FIVE_OVERRIDE_PENDING;
            } else {
                ++g->candidates;
                g->classes[pos]=KWIN_FIVE_CANDIDATE;
            }
            ++pos;
        }
    }
    if (pos!=KWIN_FIVE_CRT_ROWS || g->candidates!=1311 ||
        g->fid_suppressed!=6 || g->export_suppressed!=865 || g->override_pending!=4) return false;
    for (unsigned i=0;i<5;++i)
        fingerprint(in[i].image,in[i].bytes,g->digest[i]);
    g->indexed=true;
    return true;
}
enum kwin_five_class kwin_five_classify(const struct kwin_five_guard *g,uint64_t va) {
    if (!g || !g->indexed || !g->pair.indexed || va<0x10000 || va>=(UINT64_C(1)<<47))
        return KWIN_FIVE_NOT_TARGET;
    if (kwin_guard_target(&g->pair,va)) return KWIN_FIVE_CANDIDATE;
    uint32_t cursor=0;
    for (unsigned i=0;i<3;++i) {
        const struct kwin_crt_guard *m=g->crt+i;
        if (m->image_size!=sizes[i+2] || m->gfids_count!=counts[i] || !m->base)
            return KWIN_FIVE_NOT_TARGET;
        if (va>=m->base && va-m->base<m->image_size) {
            uint32_t rva=(uint32_t)(va-m->base);
            uint32_t lo=cursor,hi=cursor+counts[i];
            while (lo<hi) {
                uint32_t mid=lo+(hi-lo)/2;
                if (rva==g->rows[mid]) {
                    unsigned c=g->classes[mid];
                    if (c>KWIN_FIVE_CANDIDATE) return KWIN_FIVE_NOT_TARGET;
                    return (enum kwin_five_class)c;
                }
                if (rva<g->rows[mid]) hi=mid;
                else lo=mid+1;
            }
            return KWIN_FIVE_NOT_TARGET;
        }
        cursor+=counts[i];
    }
    return KWIN_FIVE_NOT_TARGET;
}
/* Do not fall back to predictable addresses, counters, instruction timing,
 * PID or ordinary PRNGs. CPUID must advertise a trusted RDRAND provider. */
static bool draw(volatile uint64_t *v) {
#if defined(__x86_64__) && !defined(KWIN_GUARD_DENY_RDRAND)
    uint32_t a,b,c,d;
    __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1),"c"(0));
    if (!(c&(1u<<30))) return false;
    for (unsigned i=0;i<10;++i) {
        uint64_t sample;
        uint8_t ok;
        __asm__ volatile("rdrand %0; setc %1":"=&r"(sample),"=qm"(ok)::"cc");
        if (!ok) continue;
        *v=sample&UINT64_C(0xffffffffffff);
        return *v && *v!=UINT64_C(0xffffffffffff);
    }
#else
    (void)v;
#endif
    return false;
}
static bool exact_copy(const struct kwin_five_guard *g,const struct kwin_guard_input *in,
                       const struct kwin_guard_copy *copies,unsigned i) {
    uint8_t *dst=copies[i].image;
    size_t n=copies[i].bytes;
    uint64_t base=i<2?g->pair.config[i].base:g->crt[i-2].base;
    if (!dst || n!=sizes[i] || base!=in[i].base || touches_source(in,dst,n) ||
        CONFLICT(dst,n,g,sizeof *g) || CONFLICT(dst,n,copies,5*sizeof *copies)) return false;
    for (unsigned j=0;j<i;++j)
        if (CONFLICT(dst,n,copies[j].image,copies[j].bytes)) return false;
    uint8_t hash[32];
    fingerprint(in[i].image,n,hash);
    for (unsigned j=0;j<32;++j)
        if (g->digest[i][j]!=hash[j]) return false;
    for (size_t j=0;j<n;++j)
        if (dst[j]!=in[i].image[j]) return false;
    return true;
}
enum kwin_guard_status kwin_five_seed(struct kwin_five_guard *g,
        const struct kwin_guard_input in[5],const struct kwin_guard_copy copies[5]) {
    if (!g || !in || !copies || !g->indexed || g->seeded || !g->pair.indexed || g->pair.seeded ||
        touches_source(in,g,sizeof *g) || CONFLICT(g,sizeof *g,copies,5*sizeof *copies) ||
        !disjoint(in)) return KWIN_GUARD_INVALID;
    uint8_t *slots[5];
    for (unsigned i=0;i<5;++i) {
        if (!exact_copy(g,in,copies,i)) return KWIN_GUARD_INVALID;
        slots[i]=copies[i].image+cookies[i];
    }
    enum kwin_guard_status result=KWIN_GUARD_NO_ENTROPY;
    volatile uint64_t values[5]={0};
    for (unsigned i=0;i<5;++i) {
        if (!draw(values+i)) goto clear;
        for (unsigned j=0;j<5;++j)
            if (values[i]==get64(slots[j]) || (j<i && values[i]==values[j])) goto clear;
    }
    /* No fallible work remains and none of these buffers have been mapped. */
    for (unsigned i=0;i<5;++i)
        for (unsigned j=0;j<8;++j)
            slots[i][j]=(uint8_t)(values[i]>>(8*j));
    g->seeded=true;
    g->pair.seeded=true;
    result=KWIN_GUARD_SEEDED;
clear:
    for (unsigned i=0;i<5;++i) values[i]=0;
    return result;
}
