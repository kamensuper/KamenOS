/* https://learn.microsoft.com/windows/win32/debug/pe-format#delay-load-import-tables-image-only
 * Preflight only. No imports are serviced or published during this pass. */
#include "kwin_delay.h"
#include "../dll/kwin_bytes.h"
#include "k.h"
#define DELAY_ID 13u
#define DESC 32u
#define ORDINAL (UINT64_C(1)<<63)
#define WORD 8u

static uint32_t ro(const struct kwin_pe_plan *p,uint32_t a) {
    return kdrun(p,a,KWIN_PE_R,KWIN_PE_W|KWIN_PE_X);
}
static uint32_t rw(const struct kwin_pe_plan *p,uint32_t a) {
    return kdrun(p,a,KWIN_PE_R|KWIN_PE_W,KWIN_PE_X);
}

static bool protected_range(const uint8_t *dirs,uint32_t count,uint32_t off,uint32_t n) {
    for (uint32_t j=0;j<count;j++) {
        const uint8_t *d=dirs+j*8;
        if (j!=4 && kdintersects(off,n,kd32(d),kd32(d+4))) return true;
    }
    return false;
}

static bool isolated(const struct kwin_delay_plan *plan,const struct kwin_delay_table *t,
                     const uint8_t *dirs,uint32_t count) {
    uint32_t n=(t->count+1)*WORD;
    if (kdintersects(t->handle,WORD,t->iat,n) ||
        protected_range(dirs,count,t->handle,WORD) ||
        protected_range(dirs,count,t->iat,n)) return false;
    for (uint32_t i=0;i<plan->tables;i++) {
        const struct kwin_delay_table *prev=&plan->table[i];
        uint32_t m=(prev->count+1)*WORD;
        if (kdintersects(prev->handle,WORD,t->handle,WORD) ||
            kdintersects(prev->handle,WORD,t->iat,n) ||
            kdintersects(prev->iat,m,t->handle,WORD) ||
            kdintersects(prev->iat,m,t->iat,n)) return false;
    }
    return true;
}

/* Initialized RX bytes only; exclude raw file alignment padding even when
 * the actual processor maps the rest of the final code page executable. */
static bool code(const struct kwin_pe_plan *p,const uint8_t *sections,uint32_t rva) {
    if (!kdrun(p,rva,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)) return false;
    for (uint32_t i=0;i<p->section_count;i++) {
        const struct kwin_pe_section *s=&p->sections[i];
        if (rva<s->rva || rva-s->rva>=s->file_size) continue;
        uint32_t vs=kd32(sections+i*40+8);
        return !vs || rva-s->rva<vs;
    }
    return false;
}

static enum kwin_delay_status inspect(const struct kwin_pe_plan *p,const uint8_t *img,
    uint64_t base,struct kwin_delay_plan *plan,bool main) {
    if (!(p->directory_mask&(1u<<DELAY_ID)) || p->headers_size<64 ||
        kd16(img)!=0x5a4d || !kdguest(base) || base%65536 ||
        !kdguest(base+p->image_size-1)) return KWIN_DELAY_DIRECTORY;
    uint32_t nt=kd32(img+60);
    if (!kdspan(nt,24+112,p->headers_size) || kd32(img+nt)!=0x4550 ||
        kd16(img+nt+4)!=0x8664 || kd16(img+nt+6)!=p->section_count)
        return KWIN_DELAY_DIRECTORY;
    const uint8_t *opt=img+nt+24;
    uint32_t len=kd16(img+nt+20),n=kd32(opt+108);
    if (n<=DELAY_ID || n>16 || len<112+8*n || kd16(opt)!=0x20b ||
        !kdspan(nt,24+len+p->section_count*40,p->headers_size))
        return KWIN_DELAY_DIRECTORY;
    const uint8_t *sec=opt+len,*dirs=opt+112;
    const uint8_t *dir=dirs+8*DELAY_ID;
    uint32_t a=kd32(dir),bytes=kd32(dir+4);
    if (main) {
        const uint32_t allowed=0x7fu|(1u<<12)|(1u<<DELAY_ID);
        if ((p->directory_mask&~allowed) || (p->characteristics&0x2000u) ||
            !(kd16(opt+70)&0x100u) || !p->import_size || !p->iat_size ||
            !p->entry_rva || !code(p,sec,p->entry_rva)) return KWIN_DELAY_POLICY;
    }
    if (!a || a%4 || bytes<2*DESC || bytes%DESC || ro(p,a)<bytes ||
        kdintersects(a,bytes,p->iat_rva,p->iat_size) ||
        kdintersects(a,bytes,p->import_rva,p->import_size)) return KWIN_DELAY_DIRECTORY;
    if (bytes/DESC>KWIN_DELAY_MAX_TABLES+1) return KWIN_DELAY_LIMIT;
    for (uint32_t pos=0;pos<bytes;pos+=DESC) {
        const uint8_t *d=img+a+pos;
        if (pos+DESC==bytes) {
            for (uint32_t j=0;j<DESC;j++)
                if (d[j]) return KWIN_DELAY_DESCRIPTOR;
            return KWIN_DELAY_OK;
        }
        /* Only RVA-form, no bound IAT, unload IAT, timestamp or legacy VA fields. */
        if (kd32(d)!=1 || kd32(d+20) || kd32(d+24) || kd32(d+28))
            return KWIN_DELAY_DESCRIPTOR;
        struct kwin_delay_table *t=&plan->table[plan->tables];
        t->dll=kd32(d+4); t->handle=kd32(d+8); t->iat=kd32(d+12);
        t->lookup=kd32(d+16); t->first=plan->slots;
        if ((t->handle|t->iat|t->lookup)&7u || rw(p,t->handle)<WORD ||
            kd64(img+t->handle)) return KWIN_DELAY_DESCRIPTOR;
        uint32_t m=ro(p,t->dll);
        if (!m) return KWIN_DELAY_NAME;
        uint32_t size=kdascii(img+t->dll,m,KWIN_LINK_MAX_DLL);
        char name[KWIN_LINK_MAX_DLL];
        if (!kdbasename((const char *)img+t->dll,size,name) || size<=5 ||
            (kdcmp(name+size-5,".dll") && (main || kdcmp(name+size-5,".drv"))))
            return KWIN_DELAY_NAME; /* e.g. winspool.drv is inventory-only */
        uint32_t src=ro(p,t->lookup),dst=rw(p,t->iat);
        uint32_t bound=(src<dst?src:dst)/WORD;
        for (uint32_t j=0; ;j++) {
            if (j>=bound) return KWIN_DELAY_LOOKUP;
            uint64_t raw=kd64(img+t->lookup+j*WORD);
            uint64_t target=kd64(img+t->iat+j*WORD);
            if (!raw) {
                if (!j || target) return KWIN_DELAY_LOOKUP;
                t->count=j;
                break;
            }
            if (plan->slots>=KWIN_DELAY_MAX_SLOTS) return KWIN_DELAY_LIMIT;
            if (target<base || target-base>=p->image_size ||
                !code(p,sec,(uint32_t)(target-base))) return KWIN_DELAY_TARGET;
            struct kwin_delay_slot *s=&plan->slot[plan->slots++];
            s->initial=(uint32_t)(target-base);
            if (raw&ORDINAL) {
                if ((raw&~(ORDINAL|UINT64_C(0xffff))) || !(uint16_t)raw)
                    return KWIN_DELAY_LOOKUP;
                s->ordinal=(uint16_t)raw;
                ++plan->ordinals;
            } else {
                if (raw>0x7fffffffu) return KWIN_DELAY_NAME;
                uint32_t r=(uint32_t)raw,avail=ro(p,r);
                if (avail<4 || !kdascii(img+r+2,avail-2,KWIN_LINK_MAX_NAME))
                    return KWIN_DELAY_NAME;
                s->name=r+2;
                s->hint=kd16(img+r);
            }
        }
        if (!isolated(plan,t,dirs,n)) return KWIN_DELAY_OVERLAP;
        ++plan->tables;
    }
    return KWIN_DELAY_DESCRIPTOR;
}

static enum kwin_delay_status check(const struct kwin_pe_plan *p,const uint8_t *img,
    size_t length,uint64_t base,struct kwin_delay_plan *out,bool main) {
    if (!out || !img || !kdvalid(p,length) ||
        kdintersects((uintptr_t)out,sizeof *out,(uintptr_t)img,length) ||
        kdintersects((uintptr_t)out,sizeof *out,(uintptr_t)p,sizeof *p))
        return KWIN_DELAY_ARGUMENT;
    memset(out,0,sizeof *out);
    enum kwin_delay_status status=inspect(p,img,base,out,main);
    if (status) memset(out,0,sizeof *out);
    return status;
}
enum kwin_delay_status kwin_delay_inspect(const struct kwin_pe_plan *p,const uint8_t *img,
    size_t length,uint64_t base,struct kwin_delay_plan *out) {
    return check(p,img,length,base,out,false);
}
enum kwin_delay_status kwin_delay_main(const struct kwin_pe_plan *p,const uint8_t *img,
    size_t length,uint64_t base,struct kwin_delay_plan *out) {
    return check(p,img,length,base,out,true);
}
const char *kwin_delay_error(enum kwin_delay_status rc) {
    static const char *const errors[]={
        "ok","bad arguments","unsupported startup","delay directory","delay descriptor",
        "delay name","delay name table","delay target","overlapping delay slots","delay limit"
    };
    return (unsigned)rc<ARRAY_LEN(errors)?errors[rc]:"unknown delay status";
}
