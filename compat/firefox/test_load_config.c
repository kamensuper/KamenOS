/* Host-only integration test against the official pinned data. No execution,
 * process provisioning or loading a native library. */
#include "kwin_load_config.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr,"load-config: %d: %s\n",__LINE__,#expr); exit(1); } } while (0)
static void put(uint8_t *d,uint64_t v,unsigned n) {
    for (unsigned i=0;i<n;++i) d[i]=(uint8_t)(v>>(i*8u));
}
static uint32_t first(const uint8_t *p) {
    return p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static void reject(const struct kwin_pe_plan *p,uint8_t *b,uint64_t base,
                   uint32_t at,unsigned width,uint64_t new_value,enum kwin_lcfg_status expected) {
    uint8_t original[8];
    CHECK(width<=8 && at<p->image_size && p->image_size-at>=width);
    memcpy(original,b+at,width);
    put(b+at,new_value,width);
    struct kwin_lcfg m;
    memset(&m,0xc3,sizeof m);
    enum kwin_lcfg_status rc=kwin_lcfg_inspect(p,b,p->image_size,base,&m);
    if (rc!=expected) fprintf(stderr,"expected %u got %u at %u: %s\n",expected,rc,at,kwin_lcfg_error(rc));
    CHECK(rc==expected && !m.gfids_count && !m.base && !m.cookie_rva);
    memcpy(b+at,original,width);
}
static void run(const char *file,unsigned n) {
    FILE *f=fopen(file,"rb");
    CHECK(f && !fseek(f,0,SEEK_END));
    long len=ftell(f);
    CHECK(len==(n?736384:1081984) && !fseek(f,0,SEEK_SET));
    uint8_t *src=malloc((size_t)len);
    CHECK(src && fread(src,1,(size_t)len,f)==(size_t)len && !fclose(f));
    struct kwin_pe_plan p;
    CHECK(!kwin_pe_parse(src,(size_t)len,&p) && p.image_size<2*1024*1024);
    uint8_t *b=malloc(p.image_size),*saved=malloc(p.image_size);
    CHECK(b && saved);
    for (unsigned pass=0;pass<2;++pass) {
        uint64_t base=p.image_base+(uint64_t)pass*0x1000000;
        CHECK(!kwin_pe_stage(src,(size_t)len,&p,base,b,p.image_size));
        memcpy(saved,b,p.image_size);
        struct kwin_lcfg m;
        enum kwin_lcfg_status rc=kwin_lcfg_inspect(&p,b,p.image_size,base,&m);
        printf("%s %s: %s; gfids=%u taken_iat=%u guard_flags=0x%x\n",n?"mozglue.dll":"firefox.exe",
               pass?"rebased":"preferred",kwin_lcfg_error(rc),m.gfids_count,m.taken_iat_count,m.guard_flags);
        CHECK(rc==KWIN_LCFG_PROTECTION_REQUIRED && m.directory_size==320 &&
              m.base==base && m.image_size==p.image_size && m.guard_flags==0x500 &&
              m.dll_characteristics==(n?0x4160u:0xc160u));
        CHECK(m.gfids_count==(n?553u:303u) && m.gfids_stride==4 && m.taken_iat_count==(n?0u:1u));
        CHECK(m.cookie_rva && m.slot_rva[KWIN_LCFG_CHECK] && m.slot_rva[KWIN_LCFG_DISPATCH] &&
              m.slot_rva[KWIN_LCFG_XFG_CHECK] && m.slot_rva[KWIN_LCFG_XFG_DISPATCH] &&
              m.slot_rva[KWIN_LCFG_XFG_TABLE] && m.slot_rva[KWIN_LCFG_CAST] &&
              !!m.slot_rva[KWIN_LCFG_MEMCPY]==!!n);
        CHECK(!memcmp(saved,b,p.image_size) && kwin_pe_check_start(&p,true)==KWIN_PE_UNSUPPORTED);
        uint32_t cfg=m.directory_rva;
        CHECK(kwin_lcfg_conflicts(&m,cfg,1) && kwin_lcfg_conflicts(&m,cfg-1,2) &&
              kwin_lcfg_conflicts(&m,cfg+319,1) && kwin_lcfg_conflicts(&m,m.cookie_rva+7,1));
        CHECK(kwin_lcfg_conflicts(&m,m.gfids_rva+m.gfids_count*4-1,1));
        CHECK(!kwin_lcfg_conflicts(&m,p.iat_rva,p.iat_size));
        CHECK(kwin_lcfg_conflicts(&m,UINT32_MAX-4,9) && kwin_lcfg_conflicts(NULL,1,1));
        for (unsigned i=0;i<KWIN_LCFG_SLOTS;++i)
            if (m.slot_rva[i]) CHECK(kwin_lcfg_conflicts(&m,m.slot_rva[i],8));
        if (m.taken_iat_count) CHECK(kwin_lcfg_conflicts(&m,m.taken_iat_rva+2,1));
        struct kwin_lcfg scratch;
        CHECK(kwin_lcfg_inspect(&p,b,p.image_size-1,base,&scratch)==KWIN_LCFG_ARGUMENT);
        CHECK(kwin_lcfg_inspect(&p,b,p.image_size,base+1,&scratch)==KWIN_LCFG_ARGUMENT);
        CHECK(kwin_lcfg_inspect(&p,b,p.image_size,base+0x1000000,&scratch)==KWIN_LCFG_POINTER);
        CHECK(kwin_lcfg_inspect(&p,b,p.image_size,base,(struct kwin_lcfg *)(void *)b)==KWIN_LCFG_ARGUMENT);
        uint32_t opt=first(b+60)+24;
        reject(&p,b,base,opt+70,2,0x0160,KWIN_LCFG_UNSUPPORTED);
        reject(&p,b,base,opt+112+80,4,0,KWIN_LCFG_LAYOUT);
        reject(&p,b,base,opt+112+84,4,200,KWIN_LCFG_UNSUPPORTED);
        reject(&p,b,base,cfg,4,319,KWIN_LCFG_METADATA);
        reject(&p,b,base,cfg+144,4,0x10000500,KWIN_LCFG_UNSUPPORTED);
        reject(&p,b,base,cfg+144,4,0x1500,KWIN_LCFG_UNSUPPORTED);
        reject(&p,b,base,cfg+224,4,1,KWIN_LCFG_UNSUPPORTED);
        reject(&p,b,base,cfg+88,8,base+m.gfids_rva,KWIN_LCFG_POINTER);
        reject(&p,b,base,cfg+112,8,base+m.cookie_rva,KWIN_LCFG_POINTER);
        reject(&p,b,base,cfg+112,8,base+m.slot_rva[1],KWIN_LCFG_ALIAS);
        reject(&p,b,base,m.slot_rva[1],8,base+cfg,KWIN_LCFG_POINTER);
        reject(&p,b,base,m.slot_rva[5],8,base+cfg,KWIN_LCFG_UNSUPPORTED);
        reject(&p,b,base,cfg+128,8,base+cfg,KWIN_LCFG_ALIAS);
        reject(&p,b,base,cfg+136,8,UINT64_MAX,KWIN_LCFG_METADATA);
        reject(&p,b,base,cfg+136,8,0,KWIN_LCFG_METADATA);
        reject(&p,b,base,cfg+168,8,UINT64_MAX,KWIN_LCFG_METADATA);
        reject(&p,b,base,m.gfids_rva,4,first(b+m.gfids_rva+4),KWIN_LCFG_TARGET);
        reject(&p,b,base,m.gfids_rva+4*(m.gfids_count-1),4,cfg,KWIN_LCFG_TARGET);
        if (!n) {
            reject(&p,b,base,cfg+160,8,0,KWIN_LCFG_METADATA);
            reject(&p,b,base,m.taken_iat_rva,4,p.iat_rva+p.iat_size-8,KWIN_LCFG_IAT);
            reject(&p,b,base,m.taken_iat_rva,4,p.iat_rva-8,KWIN_LCFG_IAT);
        }
        CHECK(!memcmp(saved,b,p.image_size));
    }
    free(saved);free(b);free(src);
}
int main(int argc,char **argv) {
    if (argc!=3) return 2;
    run(argv[1],0);
    run(argv[2],1);
    printf("load-config: %u assertions, no image changes, no launch authorization\n",checks);
    return 0;
}
