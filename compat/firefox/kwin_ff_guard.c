#include "kwin_ff_guard.h"
#include <bearssl_hash.h>

/* Identities of the two independently signed-and-digest-checked inputs.
 * GFIDS hold RVAs, so the hash is stable even when the image is rebased.
 * There is no import-based fallback and no extension from image exports. */
struct identity {
    uint64_t preferred;
    uint32_t bytes,entry,count,gfids,cookie,taken;
    const char *sha256;
};
static const struct identity known[KWIN_GUARD_IMAGES]={
    {UINT64_C(0x140000000),0x10a000,0x3aeb0,303,0x6d4ec,0x75040,1,
     "c3345cc06729c39bc2b49ef12b5d632b22ee6ff12bf893c5db6eba0e71ad2938"},
    {UINT64_C(0x180000000),0xb9000,0x53640,553,0xa1bb4,0xae040,0,
     "b25131deebf5ad982fcc86dbbf80e7576674fd5ab5e0ae41e085863c43b252fd"}
};
static bool overlap(uint64_t a,uint64_t na,uint64_t b,uint64_t nb) {
    return na && nb && (a<b ? b-a<na : a-b<nb);
}
#define COLLIDE(a,n,b,m) overlap((uintptr_t)(a),(n),(uintptr_t)(b),(m))
static uint32_t word(const uint8_t *b) {
    return b[0]|((uint32_t)b[1]<<8)|((uint32_t)b[2]<<16)|((uint32_t)b[3]<<24);
}
static uint64_t slot(const uint8_t *b) {
    return (uint64_t)word(b)|((uint64_t)word(b+4)<<32);
}
static bool expected_table(const uint8_t *src,const struct identity *id) {
    static const char digits[]="0123456789abcdef";
    uint8_t sum[32];
    br_sha256_context ctx;
    br_sha256_init(&ctx);
    br_sha256_update(&ctx,src,4*id->count);
    br_sha256_out(&ctx,sum);
    for (unsigned i=0;i<32;++i) {
        if (digits[sum[i]>>4]!=id->sha256[2*i] ||
            digits[sum[i]&15u]!=id->sha256[2*i+1]) return false;
    }
    return true;
}
static bool matches(const struct kwin_guard_input *in,unsigned i,struct kwin_lcfg *m) {
    const struct identity *id=known+i;
    return in->plan && in->image && in->bytes==id->bytes &&
           in->plan->image_base==id->preferred && in->plan->image_size==id->bytes &&
           in->plan->entry_rva==id->entry && !!(in->plan->characteristics&0x2000)==!!i &&
           kwin_lcfg_inspect(in->plan,in->image,in->bytes,in->base,m)==KWIN_LCFG_PROTECTION_REQUIRED &&
           m->cookie_rva==id->cookie && m->taken_iat_count==id->taken &&
           m->gfids_count==id->count && m->gfids_rva==id->gfids &&
           expected_table(in->image+id->gfids,id);
}
static bool overlaps_input(const struct kwin_guard_input *in,const void *ptr,size_t bytes) {
    if (COLLIDE(ptr,bytes,in,2*sizeof *in)) return true;
    for (unsigned i=0;i<2;++i)
        if (COLLIDE(ptr,bytes,in[i].image,in[i].bytes) ||
            COLLIDE(ptr,bytes,in[i].plan,sizeof *in[i].plan)) return true;
    return false;
}
bool kwin_guard_index(struct kwin_guard_pair *pair,const struct kwin_guard_input in[2]) {
    if (!pair || !in || overlaps_input(in,pair,sizeof *pair)) return false;
    pair->indexed=false;
    pair->seeded=false;
    struct kwin_lcfg a[2];
    if (!matches(in,0,a) || !matches(in+1,1,a+1) ||
        overlap(in[0].base,in[0].bytes,in[1].base,in[1].bytes) ||
        COLLIDE(in[0].image,in[0].bytes,in[1].image,in[1].bytes)) return false;
    unsigned offset=0;
    for (unsigned i=0;i<2;++i) {
        pair->config[i]=a[i];
        const uint8_t *table=in[i].image+a[i].gfids_rva;
        for (uint32_t j=0;j<a[i].gfids_count;++j)
            pair->targets[offset++]=word(table+4*j);
    }
    pair->indexed=offset==KWIN_GUARD_TARGETS;
    return pair->indexed;
}
bool kwin_guard_target(const struct kwin_guard_pair *pair,uint64_t va) {
    if (!pair || !pair->indexed) return false;
    for (unsigned i=0;i<2;++i) {
        const struct kwin_lcfg *m=pair->config+i;
        const struct identity *id=known+i;
        if (m->gfids_count!=id->count || m->image_size!=id->bytes || !m->base) return false;
        if (va<m->base || va-m->base>=m->image_size) continue;
        uint32_t rva=(uint32_t)(va-m->base);
        uint32_t start=i?known[0].count:0, end=start+id->count;
        while (start<end) {
            uint32_t mid=start+(end-start)/2, cur=pair->targets[mid];
            if (rva==cur) return true;
            if (rva<cur) end=mid;
            else start=mid+1;
        }
        return false;
    }
    return false;
}

/* This build supports a trusted x86-64 CPU or platform-provided RDRAND
 * implementation. CPUID, successful carry flags, nondegenerate independent
 * values and the actual per-load draw are mandatory. No time, PID, address,
 * host I/O, guest pointer or deterministic fallback is accepted. */
static bool have_rng(void) {
#if defined(__x86_64__) && !defined(KWIN_GUARD_DENY_RDRAND)
    uint32_t a,b,c,d;
    __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1),"c"(0));
    return (c&(1u<<30))!=0;
#else
    return false;
#endif
}
static bool draw(volatile uint64_t *v) {
#if defined(__x86_64__) && !defined(KWIN_GUARD_DENY_RDRAND)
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
static bool fresh(volatile uint64_t values[2]) {
    return have_rng() && draw(values) && draw(values+1) && values[0]!=values[1];
}
bool kwin_guard_entropy_available(void) {
    volatile uint64_t values[2]={0};
    bool ok=fresh(values);
    values[0]=0;
    values[1]=0;
    return ok;
}
enum kwin_guard_status kwin_guard_seed(struct kwin_guard_pair *pair,
        const struct kwin_guard_input in[2],const struct kwin_guard_copy copies[2]) {
    if (!pair || !in || !copies || !pair->indexed || pair->seeded ||
        overlaps_input(in,pair,sizeof *pair) ||
        COLLIDE(pair,sizeof *pair,copies,2*sizeof *copies) ||
        COLLIDE(copies[0].image,copies[0].bytes,copies[1].image,copies[1].bytes))
        return KWIN_GUARD_INVALID;
    uint8_t *cookies[2];
    unsigned offset=0;
    for (unsigned i=0;i<2;++i) {
        struct kwin_lcfg m;
        uint8_t *dst=copies[i].image;
        size_t bytes=copies[i].bytes;
        if (!dst || bytes!=in[i].bytes || overlaps_input(in,dst,bytes) ||
            COLLIDE(dst,bytes,pair,sizeof *pair) || COLLIDE(dst,bytes,copies,2*sizeof *copies) ||
            !matches(in+i,i,&m) || pair->config[i].base!=m.base ||
            pair->config[i].cookie_rva!=m.cookie_rva || pair->config[i].gfids_count!=m.gfids_count)
            return KWIN_GUARD_INVALID;
        for (size_t j=0;j<bytes;++j)
            if (dst[j]!=in[i].image[j]) return KWIN_GUARD_INVALID;
        for (uint32_t j=0;j<m.gfids_count;++j)
            if (pair->targets[offset++]!=word(dst+m.gfids_rva+4*j)) return KWIN_GUARD_INVALID;
        cookies[i]=dst+m.cookie_rva;
    }
    volatile uint64_t values[2]={0};
    enum kwin_guard_status status=KWIN_GUARD_NO_ENTROPY;
    if (fresh(values) && values[0]!=slot(cookies[0]) && values[1]!=slot(cookies[1])) {
        /* No fallible operation remains. Both buffers are private until the
         * parent loader enforces all other conditions, including live CFG. */
        for (unsigned i=0;i<2;++i)
            for (unsigned j=0;j<8;++j)
                cookies[i][j]=(uint8_t)(values[i]>>(8*j));
        pair->seeded=true;
        status=KWIN_GUARD_SEEDED;
    }
    values[0]=0;
    values[1]=0;
    return status;
}
