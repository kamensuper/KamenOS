/* Host checks on the actual five independently authenticated inputs only.
 * Never enters an image or calls a function address from a PE. */
#include "kwin_ff_five.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr,"five: %d: %s\n",__LINE__,#expr); exit(1); } } while (0)
static uint32_t word(const uint8_t *p) {
    return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static uint64_t slot(const uint8_t *b) {
    return (uint64_t)word(b)|((uint64_t)word(b+4)<<32);
}
static void run(char **argv,bool rebase) {
    static const uint32_t lengths[]={1081984,736384,643512,178616,50112};
    static const uint32_t counts[]={303,553,1209,107,14};
    static const uint32_t gfids[]={0x6d4ec,0xa1bb4,0x63b50,0x201c4,0x5158};
    static const uint32_t cookie[]={0x75040,0xae040,0x927c0,0x26040,0x8040};
    struct kwin_pe_plan p[5];
    struct kwin_guard_input in[5];
    struct kwin_guard_copy copy[5];
    struct kwin_five_guard g={0};
    uint8_t *raw[5],*orig[5],*saved[5];
    CHECK(kwin_five_classify(&g,0)==KWIN_FIVE_NOT_TARGET);
    for (unsigned i=0;i<5;++i) {
        FILE *f=fopen(argv[i],"rb");
        CHECK(f && !fseek(f,0,SEEK_END));
        long len=ftell(f);
        CHECK(len==lengths[i] && !fseek(f,0,SEEK_SET));
        raw[i]=malloc((size_t)len);
        CHECK(raw[i] && fread(raw[i],1,(size_t)len,f)==(size_t)len && !fclose(f));
        CHECK(!kwin_pe_parse(raw[i],(size_t)len,p+i) && p[i].image_size<2*1024*1024);
        uint32_t n=p[i].image_size;
        orig[i]=malloc(n);
        saved[i]=malloc(n);
        copy[i]=(struct kwin_guard_copy){malloc(n),n};
        CHECK(orig[i] && saved[i] && copy[i].image);
        uint64_t base=p[i].image_base+(i>1?(i-1)*0x1000000u:0)+(rebase?0x8000000u:0);
        CHECK(!kwin_pe_stage(raw[i],(size_t)len,p+i,base,orig[i],n));
        in[i]=(struct kwin_guard_input){p+i,orig[i],n,base};
        memcpy(saved[i],orig[i],n);
        memcpy(copy[i].image,orig[i],n);
    }
    CHECK(kwin_five_index(&g,in) && g.indexed && !g.seeded);
    CHECK(g.candidates==1311 && g.fid_suppressed==6 && g.export_suppressed==865 && g.override_pending==4);
    unsigned seen[5]={0};
    for (unsigned i=0;i<5;++i) {
        uint32_t stride=i<2?4u:5u, row=0;
        for (uint32_t rva=0;rva<in[i].bytes;++rva) {
            enum kwin_five_class expected=KWIN_FIVE_NOT_TARGET;
            const uint8_t *t=orig[i]+gfids[i]+stride*row;
            if (row<counts[i] && word(t)==rva) {
                ++row;
                if (i>=2 && t[4]==1) expected=KWIN_FIVE_FID_SUPPRESSED;
                else if (i>=2 && t[4]==2) expected=KWIN_FIVE_EXPORT_SUPPRESSED;
                else if (i==3 && (rva==0x1e3b0 || rva==0x1f010 || rva==0x1f020 || rva==0x1f030))
                    expected=KWIN_FIVE_OVERRIDE_PENDING;
                else expected=KWIN_FIVE_CANDIDATE;
            }
            CHECK(kwin_five_classify(&g,in[i].base+rva)==expected);
            ++seen[expected];
        }
        CHECK(row==counts[i]);
        CHECK(kwin_five_classify(&g,in[i].base-1)==KWIN_FIVE_NOT_TARGET);
        CHECK(kwin_five_classify(&g,in[i].base+in[i].bytes)==KWIN_FIVE_NOT_TARGET);
    }
    CHECK(seen[KWIN_FIVE_CANDIDATE]==1311 && seen[KWIN_FIVE_FID_SUPPRESSED]==6 &&
          seen[KWIN_FIVE_EXPORT_SUPPRESSED]==865 && seen[KWIN_FIVE_OVERRIDE_PENDING]==4);
    CHECK(kwin_five_classify(&g,UINT64_MAX)==KWIN_FIVE_NOT_TARGET);
    CHECK(kwin_five_classify(&g,UINT64_C(0x60001000))==KWIN_FIVE_NOT_TARGET);
    uint64_t last=in[4].base;
    in[4].base=in[1].base;
    CHECK(!kwin_five_index(&g,in) && !g.indexed);
    CHECK(kwin_five_classify(&g,in[0].base+0x1080)==KWIN_FIVE_NOT_TARGET);
    in[4].base=last;
    CHECK(kwin_five_index(&g,in));
    for (unsigned i=0;i<5;++i) {
        uint8_t *dst=copy[i].image;
        copy[i].image=orig[i];
        CHECK(kwin_five_seed(&g,in,copy)==KWIN_GUARD_INVALID);
        copy[i].image=dst;
        dst[in[i].bytes-1]^=1;
        CHECK(kwin_five_seed(&g,in,copy)==KWIN_GUARD_INVALID);
        dst[in[i].bytes-1]^=1;
        /* Even a matching change to stage and copy must fail freshness. */
        dst[1024]^=1; orig[i][1024]^=1;
        CHECK(kwin_five_seed(&g,in,copy)==KWIN_GUARD_INVALID && !g.seeded);
        dst[1024]^=1; orig[i][1024]^=1;
        orig[i][gfids[i]]^=16;
        CHECK(!kwin_five_index(&g,in) && !g.indexed);
        orig[i][gfids[i]]^=16;
        CHECK(kwin_five_index(&g,in));
        for (unsigned j=0;j<5;++j) CHECK(!memcmp(copy[j].image,saved[j],copy[j].bytes));
    }
    bool hardware=kwin_guard_entropy_available();
#ifdef KWIN_GUARD_DENY_RDRAND
    CHECK(!hardware);
#endif
    enum kwin_guard_status s=kwin_five_seed(&g,in,copy);
    CHECK(s==(hardware?KWIN_GUARD_SEEDED:KWIN_GUARD_NO_ENTROPY) && g.seeded==hardware && g.pair.seeded==hardware);
    if (hardware) {
        CHECK(kwin_five_seed(&g,in,copy)==KWIN_GUARD_INVALID);
        for (unsigned i=0;i<5;++i)
            for (unsigned j=0;j<i;++j)
                CHECK(slot(copy[i].image+cookie[i])!=slot(copy[j].image+cookie[j]));
    }
    for (unsigned i=0;i<5;++i) {
        if (hardware) {
            uint8_t *value=copy[i].image+cookie[i];
            CHECK(slot(value) && slot(value)!=slot(saved[i]+cookie[i]) && !(slot(value)>>48));
            memset(value,0,8);
            memcpy(value,saved[i]+cookie[i],8);
        }
        CHECK(!memcmp(copy[i].image,saved[i],in[i].bytes));
        CHECK(!memcmp(orig[i],saved[i],in[i].bytes));
        free(copy[i].image); free(saved[i]); free(orig[i]); free(raw[i]);
    }
    printf("five: %s, 1311 candidates, 6 FID denied, 865 export denied, 4 override denied, %u absent, cookie=%s, originals unchanged\n",
        rebase?"relocated":"planned bases",seen[0],hardware?"prepared":"unavailable (stopped)");
}
int main(int argc,char **argv) {
    if (argc!=6) return 2;
    run(argv+1,false);
    run(argv+1,true);
    printf("five: %u assertions, no launch authorization or live dispatch\n",checks);
    return 0;
}
