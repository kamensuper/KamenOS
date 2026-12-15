/* Data-only, never enter a CRT. Test the actual checked launch closure. */
#include "kwin_crt_guard.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks;
#define CHECK(expr) do { ++checks; if (!(expr)) { \
    fprintf(stderr,"crt guard: %d: %s\n",__LINE__,#expr); exit(1); } } while (0)
struct expected {
    const char *file;
    uint32_t size,gfid,fid,export,eh,taken,dvrt,vol,regions,slot,eh_table,meta;
};
static const struct expected known[]={
    {"msvcp140.dll",643512,1209,0,808,145,0,0,83,3,0x63638,0x63878,0x6c4d4},
    {"vcruntime140.dll",178616,107,5,56,15,1,3,41,4,0x20148,0x20178,0x227ec},
    {"vcruntime140_1.dll",50112,14,1,1,6,0,0,27,4,0x5100,0x5138,0x63ec}
};
static void reject(const struct kwin_pe_plan *p,uint8_t *b,uint64_t base,uint32_t at,uint8_t change) {
    CHECK(at<p->image_size);
    b[at]^=change;
    struct kwin_crt_guard m;
    memset(&m,0xc3,sizeof m);
    CHECK(kwin_crt_inspect(p,b,p->image_size,base,&m)!=KWIN_CRT_PROTECTION_REQUIRED);
    CHECK(!m.cookie_rva && !m.gfids_count && !m.guard_flags && !m.base);
    b[at]^=change;
}
static void run(const char *file,unsigned n) {
    const struct expected *t=known+n;
    FILE *f=fopen(file,"rb");
    CHECK(f && !fseek(f,0,SEEK_END));
    long len=ftell(f);
    CHECK(len==t->size && !fseek(f,0,SEEK_SET));
    uint8_t *src=malloc((size_t)len);
    CHECK(src && fread(src,1,(size_t)len,f)==(size_t)len && !fclose(f));
    struct kwin_pe_plan p;
    CHECK(!kwin_pe_parse(src,(size_t)len,&p) && p.image_size<2*1024*1024);
    uint8_t *b=malloc(p.image_size),*saved=malloc(p.image_size);
    CHECK(b && saved);
    for (unsigned pass=0;pass<2;++pass) {
        uint64_t base=p.image_base+(uint64_t)pass*(n+1)*0x1000000;
        CHECK(!kwin_pe_stage(src,(size_t)len,&p,base,b,p.image_size));
        memcpy(saved,b,p.image_size);
        struct kwin_crt_guard m,scratch;
        enum kwin_crt_status rc=kwin_crt_inspect(&p,b,p.image_size,base,&m);
        printf("%s %s: %s; gfids=%u fid-suppressed=%u export-suppressed=%u eh=%u dynamic=%u\n",
               t->file,pass?"rebased":"preferred",kwin_crt_error(rc),m.gfids_count,
               m.fid_suppressed,m.export_suppressed,m.eh_count,m.override_count);
        CHECK(rc==KWIN_CRT_PROTECTION_REQUIRED && m.guard_flags==0x10417500u &&
              m.image_size==p.image_size && m.base==base && m.gfids_count==t->gfid);
        CHECK(m.fid_suppressed==t->fid && m.export_suppressed==t->export && m.eh_count==t->eh);
        CHECK(m.override_count==t->dvrt && m.taken_iat_count==t->taken);
        CHECK(m.volatile_count==t->vol && m.range_count==t->regions);
        CHECK(!memcmp(b,saved,p.image_size) && kwin_pe_check_start(&p,true)==KWIN_PE_UNSUPPORTED);
        CHECK(kwin_crt_conflicts(&m,m.directory_rva,1) && kwin_crt_conflicts(&m,t->slot-1,2) &&
              kwin_crt_conflicts(&m,m.cookie_rva+7,1) && kwin_crt_conflicts(&m,t->eh_table+4,1) &&
              kwin_crt_conflicts(&m,m.gfids_rva+m.gfids_count*5-1,1) &&
              kwin_crt_conflicts(&m,t->meta+24+t->vol*4+t->regions*8-1,1));
        CHECK(!kwin_crt_conflicts(&m,p.iat_rva,p.iat_size));
        CHECK(kwin_crt_conflicts(NULL,1,1) && kwin_crt_conflicts(&m,UINT32_MAX-1,3));
        CHECK(kwin_crt_inspect(&p,b,p.image_size-1,base,&scratch)==KWIN_CRT_ARGUMENT);
        CHECK(kwin_crt_inspect(&p,b,p.image_size,base+1,&scratch)==KWIN_CRT_ARGUMENT);
        CHECK(kwin_crt_inspect(&p,b,p.image_size,base+0x1000000,&scratch)==KWIN_CRT_POLICY);
        CHECK(kwin_crt_inspect(&p,b,p.image_size,base,(struct kwin_crt_guard *)(void *)b)==KWIN_CRT_ARGUMENT);
        for (uint32_t j=0;j<320;++j) reject(&p,b,base,m.directory_rva+j,1);
        for (uint32_t j=0;j<m.gfids_count*5;++j) reject(&p,b,base,m.gfids_rva+j,1);
        for (uint32_t j=0;j<m.eh_count*5;++j) reject(&p,b,base,t->eh_table+j,1);
        for (uint32_t j=0;j<24+t->vol*4+t->regions*8;++j) reject(&p,b,base,t->meta+j,1);
        for (uint32_t j=0;j<(n==1?48u:56u);++j) reject(&p,b,base,t->slot+j,1);
        if (n==1) {
            for (uint32_t j=0;j<632;++j) reject(&p,b,base,0x2b1a0+j,1);
            for (uint32_t j=0;j<5;++j) reject(&p,b,base,0x203dc+j,1);
            CHECK(kwin_crt_conflicts(&m,0x2b1a0,632) && kwin_crt_conflicts(&m,0x203dc,5));
        }
        CHECK(!memcmp(saved,b,p.image_size));
    }
    free(saved);free(b);free(src);
}
int main(int argc,char **argv) {
    if (argc!=4) return 2;
    for (unsigned i=0;i<3;++i) run(argv[i+1],i);
    printf("CRT: %u assertions, immutable images, mandatory policy stop\n",checks);
    return 0;
}
