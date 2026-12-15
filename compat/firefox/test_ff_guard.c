/* Host-only checks on inert, digest-pinned images. No symbol execution. */
#include "kwin_ff_guard.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr,"ff guard: %d: %s\n",__LINE__,#expr); exit(1); } } while (0)
static uint32_t word(const uint8_t *p) {
    return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static uint64_t slot(const uint8_t *b) {
    return (uint64_t)word(b)|((uint64_t)word(b+4)<<32);
}
static void run(char **argv,bool rebase) {
    struct kwin_pe_plan p[2];
    struct kwin_guard_input in[2];
    struct kwin_guard_copy copy[2];
    struct kwin_guard_pair pair={0};
    uint8_t *raw[2],*orig[2],*saved[2];
    CHECK(!kwin_guard_target(&pair,0));
    for (unsigned i=0;i<2;++i) {
        FILE *f=fopen(argv[i],"rb");
        CHECK(f && !fseek(f,0,SEEK_END));
        long len=ftell(f);
        CHECK(len==(i?736384:1081984) && !fseek(f,0,SEEK_SET));
        raw[i]=malloc((size_t)len);
        CHECK(raw[i] && fread(raw[i],1,(size_t)len,f)==(size_t)len && !fclose(f));
        CHECK(!kwin_pe_parse(raw[i],(size_t)len,p+i) && p[i].image_size<2*1024*1024);
        uint32_t n=p[i].image_size;
        orig[i]=malloc(n);
        saved[i]=malloc(n);
        copy[i]=(struct kwin_guard_copy){malloc(n),n};
        CHECK(orig[i] && saved[i] && copy[i].image);
        uint64_t base=p[i].image_base+(rebase?0x1000000u:0);
        CHECK(!kwin_pe_stage(raw[i],(size_t)len,p+i,base,orig[i],n));
        in[i]=(struct kwin_guard_input){p+i,orig[i],n,base};
        memcpy(saved[i],orig[i],n);
        memcpy(copy[i].image,orig[i],n);
    }
    CHECK(kwin_guard_index(&pair,in));
    CHECK(pair.indexed && !pair.seeded);
    CHECK(!kwin_guard_target(&pair,0) && !kwin_guard_target(&pair,UINT64_MAX));
    CHECK(!kwin_guard_target(&pair,UINT64_C(0x60001000)));
    for (unsigned i=0;i<2;++i) {
        const struct kwin_lcfg *m=pair.config+i;
        const uint8_t *list=orig[i]+m->gfids_rva;
        uint32_t seen=0;
        for (uint32_t off=0;off<m->image_size;++off) {
            bool yes=seen<m->gfids_count && off==word(list+4*seen);
            CHECK(yes==kwin_guard_target(&pair,m->base+off));
            seen+=yes;
        }
        CHECK(seen==m->gfids_count);
        CHECK(!kwin_guard_target(&pair,m->base-1));
        CHECK(!kwin_guard_target(&pair,m->base+m->image_size));
        CHECK(!kwin_guard_target(&pair,m->base+m->cookie_rva));
        /* A sorted in-range but different GFID cannot extend the authority. */
        const uint32_t at=m->gfids_rva;
        uint32_t before=word(orig[i]+at);
        CHECK(before+16<word(orig[i]+at+4));
        orig[i][at]^=16;
        CHECK(kwin_guard_target(&pair,m->base+before));
        CHECK(!kwin_guard_target(&pair,m->base+word(orig[i]+at)));
        CHECK(!kwin_guard_index(&pair,in));
        CHECK(!kwin_guard_target(&pair,m->base+before));
        orig[i][at]^=16;
        CHECK(kwin_guard_index(&pair,in));
    }
    struct kwin_guard_input wrong[2]={in[1],in[0]};
    CHECK(!kwin_guard_index(&pair,wrong));
    CHECK(kwin_guard_index(&pair,in));
    struct kwin_guard_copy alias[2]={copy[0],{orig[1],in[1].bytes}};
    CHECK(kwin_guard_seed(&pair,in,alias)==KWIN_GUARD_INVALID);
    copy[1].image[0]^=1;
    CHECK(kwin_guard_seed(&pair,in,copy)==KWIN_GUARD_INVALID && !pair.seeded);
    CHECK(!memcmp(copy[0].image,saved[0],in[0].bytes));
    copy[1].image[0]^=1;
    CHECK(!memcmp(copy[1].image,saved[1],in[1].bytes));
    bool hardware=kwin_guard_entropy_available();
#ifdef KWIN_GUARD_DENY_RDRAND
    CHECK(!hardware);
#endif
    enum kwin_guard_status s=kwin_guard_seed(&pair,in,copy);
    CHECK(s==(hardware?KWIN_GUARD_SEEDED:KWIN_GUARD_NO_ENTROPY) && pair.seeded==hardware);
    if (hardware) {
        CHECK(kwin_guard_seed(&pair,in,copy)==KWIN_GUARD_INVALID);
        CHECK(slot(copy[0].image+pair.config[0].cookie_rva)!=slot(copy[1].image+pair.config[1].cookie_rva));
    }
    for (unsigned i=0;i<2;++i) {
        uint32_t at=pair.config[i].cookie_rva;
        if (hardware) {
            uint8_t *value=copy[i].image+at;
            CHECK(slot(value) && slot(value)!=slot(saved[i]+at) && !(slot(value)>>48));
            memset(value,0,8);
            memcpy(value,saved[i]+at,8);
        }
        CHECK(!memcmp(copy[i].image,saved[i],in[i].bytes));
        CHECK(!memcmp(orig[i],saved[i],in[i].bytes));
        free(copy[i].image); free(saved[i]); free(orig[i]); free(raw[i]);
    }
    printf("guard: %s, 856 exact matches, all other image bytes rejected, entropy=%s, originals unchanged\n",
        rebase?"rebased":"preferred",hardware?"available":"unavailable (stopped)");
}
int main(int argc,char **argv) {
    if (argc!=3) return 2;
    run(argv+1,false);
    run(argv+1,true);
    printf("guard: %u assertions, no launch authorization or live dispatch\n",checks);
    return 0;
}
