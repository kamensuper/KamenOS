/* Offline tests for the authenticated 157.0 x64 en-US launch graph only.
 * Buffer inspection, not a loader, mitigation implementation or browser run. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kwin_crt_exports.h"
#include "../delay/kwin_delay.h"
#include "../dll/kwin_bytes.h"

#define CHECK(v) do { ++assertions; if (!(v)) {fprintf(stderr,"typed:%u: %s\n",__LINE__,#v);exit(1);} } while (0)
static unsigned assertions;
struct image {
    struct kwin_pe_plan p;
    uint8_t *img;
    uint64_t base;
    struct kwin_delay_plan delay;
    struct kwin_crt_exports crt;
    struct kwin_pe_exports pe;
};
static const char *names[]={"firefox.exe","mozglue.dll","msvcp140.dll",
                            "vcruntime140.dll","vcruntime140_1.dll","xul.dll"};
static const uint64_t bases[]={0x140000000ull,0x180000000ull,0x181000000ull,
                               0x182000000ull,0x183000000ull,0x1a0000000ull};
static struct image file[6];
static struct kwin_link_workspace work;
static struct kwin_pe_exports pe,empty_pe;
static struct kwin_crt_exports crt,empty_crt;
static struct kwin_delay_plan delayed;
static bool runtime(unsigned i) { return i>=2 && i<=4; }
#ifndef KWIN_HAVE_LINK_INSPECT
static uint64_t reject(void *ctx,const char *dll,const char *name,uint16_t ord) {
    (void)ctx; (void)dll; (void)name; (void)ord;
    return 0;
}
#endif
static void put32(uint8_t *q,uint32_t v) {
    for (unsigned i=0;i<4;i++) q[i]=(uint8_t)(v>>(i*8u));
}
static const struct kwin_pe_export *lookup(unsigned i,const char *name,uint16_t ordinal) {
    return runtime(i)?kwin_crt_export_find(&file[i].crt,name,ordinal):
                      kwin_pe_export_find(&file[i].pe,name,ordinal);
}
static bool inspect(unsigned i,const char *name) {
    const struct image *m=&file[i];
    return runtime(i)?kwin_crt_exports_inspect(&m->p,m->img,m->p.image_size,name,&crt):
                      kwin_pe_exports_inspect(&m->p,m->img,m->p.image_size,name,&pe);
}
static void load(unsigned i,const char *directory,uint64_t requested) {
    char path[2048];
    int written=snprintf(path,sizeof path,"%s/%s",directory,names[i]);
    CHECK(written>0 && (size_t)written<sizeof path);
    FILE *f=fopen(path,"rb"); CHECK(f && !fseek(f,0,SEEK_END));
    long len=ftell(f); CHECK(len>0 && len<KWIN_PE_MAX_BYTES && !fseek(f,0,SEEK_SET));
    uint8_t *raw=malloc(len); CHECK(raw && fread(raw,1,len,f)==(size_t)len && !fclose(f));
    struct image *m=&file[i];
    CHECK(!kwin_pe_parse(raw,len,&m->p));
    CHECK(kwin_pe_check_start(&m->p,true)==KWIN_PE_UNSUPPORTED);
    CHECK(m->p.image_base==(i?0x180000000ull:0x140000000ull));
    m->base=requested?requested:m->p.image_base;
    m->img=malloc(m->p.image_size); CHECK(m->img);
    CHECK(!kwin_pe_stage(raw,len,&m->p,m->base,m->img,m->p.image_size));
    free(raw);
    CHECK(inspect(i,names[i]));
    unsigned count,code,rw,bss,ro;
    const struct kwin_pe_export *entries;
    if (runtime(i)) {
        m->crt=crt; entries=crt.entries;
        count=crt.count; code=crt.code; rw=crt.initialized; bss=crt.zero_fill; ro=crt.read_only;
        CHECK(!(m->p.directory_mask&((1u<<9)|(1u<<13))));
        CHECK(!kwin_pe_exports_inspect(&m->p,m->img,m->p.image_size,names[i],&pe));
        CHECK(kwin_delay_inspect(&m->p,m->img,m->p.image_size,m->base,&m->delay)==KWIN_DELAY_DIRECTORY);
    } else {
        m->pe=pe; entries=pe.entries;
        count=pe.count; code=pe.code; rw=pe.initialized; bss=pe.zero_fill; ro=0;
        CHECK(!kwin_crt_exports_inspect(&m->p,m->img,m->p.image_size,names[i],&crt));
        CHECK(!kwin_delay_inspect(&m->p,m->img,m->p.image_size,m->base,&m->delay));
        CHECK(kwin_delay_main(&m->p,m->img,m->p.image_size,m->base,&delayed)==KWIN_DELAY_POLICY);
    }
    printf("%s base=0x%llx: exports=%u rx=%u rw=%u zero=%u ro=%u delay=%u/%u/%u\n",names[i],
           (unsigned long long)m->base,count,code,rw,bss,ro,
           m->delay.tables,m->delay.slots,m->delay.ordinals);
    CHECK(count==code+rw+bss+ro);
    for (unsigned j=0;j<count;j++) {
        const struct kwin_pe_export *p=&entries[j];
        const char *symbol=(const char *)m->img+p->name_rva;
        CHECK(lookup(i,symbol,0)==lookup(i,NULL,p->ordinal));
        CHECK(lookup(i,symbol,0) && !memcmp(p,lookup(i,symbol,0),sizeof *p));
        CHECK(!lookup(i,symbol,p->ordinal));
        for (unsigned k=0;k<m->delay.tables;k++) {
            const struct kwin_delay_table *d=&m->delay.table[k];
            CHECK(!kdintersects(d->handle,8,p->rva,1));
            CHECK(!kdintersects(d->iat,8u*(d->count+1),p->rva,1));
        }
    }
    CHECK(!lookup(i,"",0)); CHECK(!lookup(i,NULL,0));
    CHECK(!lookup(i,NULL,0xffff)); CHECK(!lookup(i,"MissingExport",0));
    CHECK(!inspect(i,"wrong.dll"));
}

static void imports(unsigned image) {
    struct image *m=&file[image];
    uint8_t *saved=malloc(m->p.iat_size);
    CHECK(saved); memcpy(saved,m->img+m->p.iat_rva,m->p.iat_size);
#ifdef KWIN_HAVE_LINK_INSPECT
    CHECK(kwin_link_inspect(&m->p,m->img,m->p.image_size,&work)==KWIN_LINK_OK);
#else
    /* M9: intentionally refuse the first host callback after the binder's
     * complete descriptor scan. No successful provider or patch. */
    CHECK(kwin_link_bind(&m->p,m->img,m->p.image_size,reject,NULL,&work)==KWIN_LINK_UNRESOLVED);
#endif
    CHECK(!memcmp(saved,m->img+m->p.iat_rva,m->p.iat_size)); free(saved);
    /* Rows are consumers; columns are mozglue, MSVCP, VCRUNTIME, VCRUNTIME_1.
     * Each cell is {code imports, data imports}. */
    static const unsigned expected[6][4][2]={
        {{52,1},{25,1},{ 8,0},{1,0}},
        {{ 0,0},{34,4},{10,0},{1,0}},
        {{ 0,0},{ 0,0},{17,0},{1,0}},
        {{ 0,0},{ 0,0},{ 0,0},{0,0}},
        {{ 0,0},{ 0,0},{ 5,0},{0,0}},
        {{231,22},{107,8},{23,0},{1,0}}
    };
    unsigned counts[4][2]={{0}},k=0,functions=0,variables=0;
    for (unsigned i=0;i<work.table_count;i++) {
        const struct kwin_link_table *t=&work.tables[i];
        char dll[KWIN_LINK_MAX_DLL];
        CHECK(kdbasename((const char *)m->img+t->dll,t->dll_bytes,dll));
        unsigned target=1;
        while (target<=4 && strcmp(dll,names[target])) ++target;
        for (unsigned j=0;j+8<t->bytes;j+=8) {
            CHECK(k<work.slot_count);
            const struct kwin_link_slot *slot=&work.slots[k++];
            if (target>4) continue;
            const char *name=slot->name_bytes?(const char *)m->img+slot->name_rva+2:NULL;
            const struct kwin_pe_export *e=lookup(target,name,name?0:(uint16_t)slot->name_rva);
            CHECK(e);
            if (e->kind==KWIN_EXPORT_RX) {
                ++functions; ++counts[target-1][0];
            } else {
                CHECK(e->kind==KWIN_EXPORT_BSS || e->kind==KWIN_EXPORT_RW || e->kind==KWIN_CRT_EXPORT_RO);
                ++variables; ++counts[target-1][1];
                if (image<2 && target==1) {
                    CHECK(name && !strcmp(name,"?sChildProcessType@startup@mozilla@@3W4GeckoProcessType@@A"));
                    CHECK(e->ordinal==334 && e->rva==0xb138c && e->kind==KWIN_EXPORT_BSS);
                } else if (image<2 && target==2) {
                    CHECK(kwin_crt_launcher_width(&file[target].crt,e)==(e->ordinal==495?4u:8u));
                    CHECK(e->kind==KWIN_EXPORT_BSS && (e->ordinal==495 || e->ordinal==605 ||
                          e->ordinal==970 || e->ordinal==976));
                }
            }
        }
    }
    printf("%s -> local DLL edges: %u code, %u data (%u other normal imports not bound)\n",
           names[image],functions,variables,k-functions-variables);
    CHECK(k==work.slot_count && !memcmp(expected[image],counts,sizeof counts));
}
static void bad(unsigned i,uint32_t offset,uint32_t value) {
    uint8_t *b=file[i].img+offset;
    uint32_t previous=kd32(b); put32(b,value);
    CHECK(!inspect(i,names[i]));
    CHECK(runtime(i)?!memcmp(&crt,&empty_crt,sizeof crt):!memcmp(&pe,&empty_pe,sizeof pe));
    put32(b,previous);
}
static void negatives(unsigned i) {
    struct image *m=&file[i];
    uint32_t d=runtime(i)?m->crt.directory:m->pe.directory,opt=kd32(m->img+60)+24;
    uint32_t size=runtime(i)?m->crt.directory_size:m->pe.directory_size;
    uint32_t count=runtime(i)?m->crt.count:m->pe.count;
    const struct kwin_pe_export *entries=runtime(i)?m->crt.entries:m->pe.entries;
    uint32_t eat=kd32(m->img+d+28),npt=kd32(m->img+d+32),ords=kd32(m->img+d+36);
    bad(i,opt+112,UINT32_MAX); bad(i,opt+116,size-1);
    bad(i,opt+116,size+1); bad(i,opt+70,0);
    bad(i,d,1); bad(i,d+12,d); bad(i,d+16,65535); bad(i,d+20,0);
    bad(i,d+24,count-1); bad(i,d+28,npt); bad(i,d+32,ords); bad(i,d+36,npt);
    bad(i,eat,0); bad(i,eat,d); bad(i,eat,m->p.iat_rva); bad(i,eat,m->p.image_size);
    bad(i,npt,0); bad(i,npt,kd32(m->img+npt+4)); bad(i,ords,1);
    bad(i,entries[0].name_rva,0);
    for (unsigned j=0;j<count;j++) {
        if (entries[j].kind==KWIN_EXPORT_BSS) { bad(i,entries[j].rva,1); break; }
    }
    if (!runtime(i)) {
        uint32_t directory=kd32(m->img+opt+112+8*13);
        const struct kwin_delay_table *t=&m->delay.table[0];
        uint32_t offsets[]={directory,directory+20,directory+24,directory+28,t->handle,t->iat,t->lookup};
        for (unsigned j=0;j<sizeof offsets/sizeof offsets[0];j++) {
            uint8_t *at=m->img+offsets[j]; uint32_t old=kd32(at);
            put32(at,j?UINT32_MAX:0);
            CHECK(kwin_delay_inspect(&m->p,m->img,m->p.image_size,m->base,&delayed)!=KWIN_DELAY_OK);
            CHECK(!delayed.slots && !delayed.tables && !delayed.ordinals);
            put32(at,old);
        }
    }
    CHECK(inspect(i,names[i]));
}
int main(int argc,char **argv) {
    CHECK(argc==2 || argc==3);
    unsigned limit=argc==3?6:5;
    for (unsigned i=0;i<limit;i++) {
        load(i,argv[1],bases[i]);
        for (unsigned j=0;j<i;j++)
            CHECK(!kdintersects(file[j].base,file[j].p.image_size,file[i].base,file[i].p.image_size));
        if (i>=2) CHECK(kdintersects(file[1].p.image_base,file[1].p.image_size,file[i].p.image_base,file[i].p.image_size));
    }
    CHECK(file[0].pe.count==68 && file[0].pe.code==54 && file[0].pe.initialized==3 && file[0].pe.zero_fill==11);
    CHECK(file[1].pe.count==439 && file[1].pe.code==409 && file[1].pe.initialized==2 && file[1].pe.zero_fill==28);
    CHECK(file[0].delay.tables==7 && file[0].delay.slots==78 && file[0].delay.ordinals==5);
    CHECK(file[1].delay.tables==6 && file[1].delay.slots==27 && file[1].delay.ordinals==1);
    CHECK(file[2].crt.count==1515 && file[3].crt.front_thunks==3 && file[4].crt.count==3);
    for (unsigned i=0;i<limit;i++) { imports(i); negatives(i); }
    for (unsigned i=0;i<limit;i++) free(file[i].img);
    /* Exercise the opposite placement of each image independently. */
    for (unsigned i=0;i<5;i++) {
        load(i,argv[1],i<2?bases[i]+0x10000000ull:0);
        free(file[i].img);
    }
    printf("%u inert checks, no image execution or binding\n",assertions);
}
