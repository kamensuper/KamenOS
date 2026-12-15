/* Typed inspection for the dense LLD export layout used by the signed
 * Windows Firefox release. No changes to the code-only kwin_dll resolver.
 * https://learn.microsoft.com/windows/win32/debug/pe-format#the-edata-section-image-only */
#include "kwin_pe_exports.h"
#include "../dll/kwin_bytes.h"
#include "k.h"

static bool section_is(const uint8_t *s,const char *wanted) {
    for (unsigned i=0;i<8;i++) {
        char c=*wanted;
        if (s[i]!=(uint8_t)c) return false;
        if (c) ++wanted;
    }
    return true;
}

/* Data includes the loader's zero-fill tail, but excludes PE raw alignment
 * bytes, page padding, code, the headers and non-.data writable sections.
 * The kind describes a single export location; no object size is implied. */
static uint16_t classify(const struct kwin_pe_plan *p,const uint8_t *img,
                         const uint8_t *sec,uint32_t rva) {
    if (rva<p->headers_size || rva>=p->image_size) return KWIN_EXPORT_NONE;
    for (uint32_t j=0;j<p->section_count;j++) {
        const struct kwin_pe_section *s=&p->sections[j];
        const uint8_t *header=sec+40*j;
        if (rva<s->rva || rva-s->rva>=s->size) continue;
        uint32_t delta=rva-s->rva;
        if (delta>=kd32(header+8) || kd32(header+12)!=s->rva ||
            kd32(header+16)!=s->file_size || (kd32(header+36)&0x02000000u))
            return KWIN_EXPORT_NONE;
        if (s->flags==(KWIN_PE_R|KWIN_PE_X) && section_is(header,".text") &&
            delta<s->file_size) return KWIN_EXPORT_RX;
        if (s->flags!=(KWIN_PE_R|KWIN_PE_W) || !section_is(header,".data"))
            return KWIN_EXPORT_NONE;
        if (delta<s->file_size) return KWIN_EXPORT_RW;
        return img[rva]?KWIN_EXPORT_NONE:KWIN_EXPORT_BSS;
    }
    return KWIN_EXPORT_NONE;
}

static bool overlaps(const uint8_t *dirs,uint32_t count,uint32_t rva,uint32_t bytes) {
    for (uint32_t i=1;i<count;i++) {
        const uint8_t *d=dirs+8*i;
        /* Certificate directory uses a raw file offset rather than an RVA. */
        if (i!=4 && kdintersects(rva,bytes,kd32(d),kd32(d+4))) return true;
    }
    return false;
}
static bool inspect(const struct kwin_pe_plan *p,const uint8_t *img,
                    const char *wanted,struct kwin_pe_exports *v) {
    if (!(p->directory_mask&1u) || p->headers_size<64 || kd16(img)!=0x5a4d)
        return false;
    uint32_t nt=kd32(img+60);
    if (!kdspan(nt,24+112,p->headers_size) || kd32(img+nt)!=0x4550 ||
        kd16(img+nt+4)!=0x8664 || kd16(img+nt+6)!=p->section_count)
        return false;
    const uint8_t *opt=img+nt+24;
    uint32_t len=kd16(img+nt+20),n=kd32(opt+108);
    if (!n || n>16 || len<112+8*n || kd16(opt)!=0x20b ||
        !(kd16(opt+70)&0x100u) || kd32(opt+56)!=p->image_size ||
        !kdspan(nt,24+len+p->section_count*40,p->headers_size)) return false;
    const uint8_t *sec=opt+len,*dirs=opt+112;
    uint32_t start=kd32(dirs),size=kd32(dirs+4);
    if (size<40 || kdrun(p,start,KWIN_PE_R,KWIN_PE_W|KWIN_PE_X)<size ||
        overlaps(dirs,n,start,size)) return false;
    const uint8_t *d=img+start;
    uint32_t count=kd32(d+20),first=kd32(d+16);
    if (kd32(d) || kd32(d+12)!=start+40 || !count ||
        count>KWIN_PE_EXPORT_MAX || count!=kd32(d+24) ||
        !first || first>65536u-count) return false;
    uint32_t m=kdascii(d+40,size-40,KWIN_LINK_MAX_DLL);
    char normalized[KWIN_LINK_MAX_DLL];
    if (!kdbasename((const char *)d+40,m,normalized) ||
        kdascii((const uint8_t *)wanted,KWIN_LINK_MAX_DLL,KWIN_LINK_MAX_DLL)!=m)
        return false;
    for (uint32_t i=0;i<m;i++)
        if (normalized[i]!=kdfold(wanted[i])) return false;
    /* This pinned LLD profile has adjacent, non-overlapping tables and a
     * contiguous run of unique, sorted names. Deliberately decline holes,
     * unnamed exports, forwarders, sparse ordinals and other layouts. */
    uint32_t eat=start+40+m,npt=eat+4*count,ord=npt+4*count,cursor=ord+2*count;
    if (kd32(d+28)!=eat || kd32(d+32)!=npt || kd32(d+36)!=ord ||
        cursor>start+size) return false;
    const char *last=NULL;
    for (uint32_t i=0;i<count;i++) {
        uint32_t rva=kd32(img+eat+4*i);
        if (kd16(img+ord+2*i)!=i || kd32(img+npt+4*i)!=cursor ||
            overlaps(dirs,n,rva,1) || kdintersects(rva,1,start,size)) return false;
        uint32_t length=kdascii(img+cursor,start+size-cursor,KWIN_LINK_MAX_NAME);
        const char *s=(const char *)img+cursor;
        if (!length || (last && kdcmp(last,s)>=0)) return false;
        uint16_t kind=classify(p,img,sec,rva);
        if (kind==KWIN_EXPORT_RX) ++v->code;
        else if (kind==KWIN_EXPORT_RW) ++v->initialized;
        else if (kind==KWIN_EXPORT_BSS) ++v->zero_fill;
        else return false;
        v->entries[i]=(struct kwin_pe_export){cursor,rva,(uint16_t)(first+i),kind};
        last=s;
        cursor+=length;
    }
    if (cursor!=start+size) return false;
    v->image=img; v->image_size=p->image_size; v->count=count;
    v->directory=start; v->directory_size=size; v->first_ordinal=first;
    return true;
}

bool kwin_pe_exports_inspect(const struct kwin_pe_plan *p,const uint8_t *img,
    size_t bytes,const char *basename,struct kwin_pe_exports *out) {
    if (!out || !img || !basename || !kdvalid(p,bytes) ||
        kdintersects((uintptr_t)out,sizeof *out,(uintptr_t)img,bytes) ||
        kdintersects((uintptr_t)out,sizeof *out,(uintptr_t)p,sizeof *p))
        return false;
    memset(out,0,sizeof *out);
    if (inspect(p,img,basename,out)) return true;
    memset(out,0,sizeof *out);
    return false;
}
const struct kwin_pe_export *kwin_pe_export_find(const struct kwin_pe_exports *v,
    const char *name,uint16_t ordinal) {
    if (!v || !v->image || !v->count || v->count>KWIN_PE_EXPORT_MAX ||
        !kdspan(v->directory,v->directory_size,v->image_size)) return NULL;
    if (!name) {
        if (!ordinal || ordinal<v->first_ordinal || ordinal-v->first_ordinal>=v->count)
            return NULL;
        const struct kwin_pe_export *e=&v->entries[ordinal-v->first_ordinal];
        return e->ordinal==ordinal?e:NULL;
    }
    if (ordinal || !kdascii((const uint8_t *)name,KWIN_LINK_MAX_NAME,KWIN_LINK_MAX_NAME))
        return NULL;
    uint32_t lo=0,hi=v->count;
    while (lo<hi) {
        uint32_t mid=lo+(hi-lo)/2;
        const struct kwin_pe_export *e=&v->entries[mid];
        uint32_t end=v->directory+v->directory_size;
        if (e->name_rva<v->directory || e->name_rva>=end ||
            !kdascii(v->image+e->name_rva,end-e->name_rva,KWIN_LINK_MAX_NAME)) return NULL;
        int c=kdcmp(name,(const char *)v->image+e->name_rva);
        if (!c) return e;
        if (c<0) hi=mid; else lo=mid+1;
    }
    return NULL;
}
