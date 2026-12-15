/* Typed inspection for the dense MSVC export layout used by the signed
 * Windows Firefox release. No changes to the code-only kwin_dll resolver.
 * https://learn.microsoft.com/windows/win32/debug/pe-format#the-edata-section-image-only */
#include "kwin_crt_exports.h"
#include "../dll/kwin_bytes.h"
#include "k.h"

struct profile {
    const char *name;
    uint32_t bytes, count, code, initialized, zero_fill, read_only, front;
};
static const struct profile profiles[]={
    { "msvcp140.dll",      0x9d000u, 1515, 1360, 25, 59, 71, 0 },
    { "vcruntime140.dll",  0x2c000u,   71,   71,  0,  0,  0, 3 },
    { "vcruntime140_1.dll",0x0c000u,    3,    3,  0,  0,  0, 0 }
};
static bool front_thunk(const char *name,uint16_t ordinal,uint32_t rva) {
    return (ordinal==60 && rva==0x1f010 && !kdcmp(name,"memcmp")) ||
           (ordinal==61 && rva==0x1f020 && !kdcmp(name,"memcpy")) ||
           (ordinal==63 && rva==0x1f030 && !kdcmp(name,"memset"));
}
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
                         const uint8_t *sec,uint32_t rva,const char *name,
                         uint16_t ordinal,const struct profile *which,
                         struct kwin_crt_exports *v) {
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
        if (s->flags==(KWIN_PE_R|KWIN_PE_X) && section_is(header,"fothk") &&
            delta<s->file_size && which->front && front_thunk(name,ordinal,rva)) {
            ++v->front_thunks;
            return KWIN_EXPORT_RX;
        }
        if (s->flags==KWIN_PE_R && section_is(header,".rdata") &&
            delta<s->file_size && rva<v->directory) return KWIN_CRT_EXPORT_RO;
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
                    const char *wanted,struct kwin_crt_exports *v) {
    if (p->directory_mask!=0x147fu || !(p->characteristics&0x2000u) ||
        p->image_base!=UINT64_C(0x180000000) || !p->reloc_size ||
        !p->import_size || !p->iat_size || p->headers_size<64 ||
        kd16(img)!=0x5a4d)
        return false;
    uint32_t nt=kd32(img+60);
    if (!kdspan(nt,24+112,p->headers_size) || kd32(img+nt)!=0x4550 ||
        kd16(img+nt+4)!=0x8664 || kd16(img+nt+6)!=p->section_count)
        return false;
    const uint8_t *opt=img+nt+24;
    uint32_t len=kd16(img+nt+20),n=kd32(opt+108);
    if (n!=16 || len!=240 || kd16(opt)!=0x20b ||
        kd16(opt+70)!=0x4160 || kd32(opt+56)!=p->image_size ||
        !kdspan(nt,24+len+p->section_count*40,p->headers_size)) return false;
    const uint8_t *sec=opt+len,*dirs=opt+112;
    uint32_t start=kd32(dirs),size=kd32(dirs+4);
    if (size<40 || kdrun(p,start,KWIN_PE_R,KWIN_PE_W|KWIN_PE_X)<size ||
        overlaps(dirs,n,start,size) || start+size!=p->import_rva) return false;
    const uint8_t *d=img+start;
    uint32_t count=kd32(d+20),first=kd32(d+16);
    if (kd32(d) || !count || count>KWIN_CRT_EXPORT_MAX ||
        count!=kd32(d+24) || first!=1) return false;
    /* In these MSVC images the fixed header is followed by all three
     * tables, the DLL basename, sorted export names, and <=3 zero bytes. */
    uint32_t eat=start+40,npt=eat+4*count,ord=npt+4*count,cursor=ord+2*count;
    if (kd32(d+28)!=eat || kd32(d+32)!=npt || kd32(d+36)!=ord ||
        kd32(d+12)!=cursor || cursor>=start+size) return false;
    uint32_t m=kdascii(img+cursor,start+size-cursor,KWIN_LINK_MAX_DLL);
    char normalized[KWIN_LINK_MAX_DLL];
    if (!kdbasename((const char *)img+cursor,m,normalized) ||
        kdascii((const uint8_t *)wanted,KWIN_LINK_MAX_DLL,KWIN_LINK_MAX_DLL)!=m)
        return false;
    for (uint32_t i=0;i<m;i++)
        if (normalized[i]!=kdfold(wanted[i])) return false;
    const struct profile *which=NULL;
    for (unsigned i=0;i<ARRAY_LEN(profiles);i++)
        if (!kdcmp(normalized,profiles[i].name)) which=&profiles[i];
    if (!which || p->image_size!=which->bytes || count!=which->count) return false;
    v->directory=start;
    cursor+=m;
    const char *last=NULL;
    for (uint32_t i=0;i<count;i++) {
        uint32_t rva=kd32(img+eat+4*i);
        if (kd16(img+ord+2*i)!=i || kd32(img+npt+4*i)!=cursor ||
            overlaps(dirs,n,rva,1) || kdintersects(rva,1,start,size)) return false;
        uint32_t length=kdascii(img+cursor,start+size-cursor,KWIN_LINK_MAX_NAME);
        const char *s=(const char *)img+cursor;
        if (!length || (last && kdcmp(last,s)>=0)) return false;
        uint16_t kind=classify(p,img,sec,rva,s,(uint16_t)(i+1),which,v);
        if (kind==KWIN_EXPORT_RX) ++v->code;
        else if (kind==KWIN_EXPORT_RW) ++v->initialized;
        else if (kind==KWIN_EXPORT_BSS) ++v->zero_fill;
        else if (kind==KWIN_CRT_EXPORT_RO) ++v->read_only;
        else return false;
        v->entries[i]=(struct kwin_pe_export){cursor,rva,(uint16_t)(first+i),kind};
        last=s;
        cursor+=length;
    }
    if (start+size-cursor>3 || (size&3u) || v->code!=which->code ||
        v->front_thunks!=which->front || v->initialized!=which->initialized ||
        v->zero_fill!=which->zero_fill || v->read_only!=which->read_only) return false;
    while (cursor<start+size) if (img[cursor++]) return false;
    v->image=img; v->image_size=p->image_size; v->count=count;
    v->directory=start; v->directory_size=size;
    return true;
}

bool kwin_crt_exports_inspect(const struct kwin_pe_plan *p,const uint8_t *img,
    size_t bytes,const char *basename,struct kwin_crt_exports *out) {
    if (!out || !img || !basename || !kdvalid(p,bytes) ||
        kdintersects((uintptr_t)out,sizeof *out,(uintptr_t)img,bytes) ||
        kdintersects((uintptr_t)out,sizeof *out,(uintptr_t)p,sizeof *p))
        return false;
    memset(out,0,sizeof *out);
    if (inspect(p,img,basename,out)) return true;
    memset(out,0,sizeof *out);
    return false;
}
const struct kwin_pe_export *kwin_crt_export_find(const struct kwin_crt_exports *v,
    const char *name,uint16_t ordinal) {
    if (!v || !v->image || !v->count || v->count>KWIN_CRT_EXPORT_MAX ||
        !kdspan(v->directory,v->directory_size,v->image_size)) return NULL;
    if (!name) {
        if (!ordinal || ordinal>v->count)
            return NULL;
        const struct kwin_pe_export *e=&v->entries[ordinal-1];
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

/* Widths for the x64 ABI: locale::id contains size_t; _Id_cnt is int.
 * _Raise_handler is a pointer stored in writable data, not an RX target.
 * https://github.com/microsoft/STL/blob/main/stl/inc/xlocale
 * https://github.com/microsoft/STL/blob/main/stl/inc/exception */
uint32_t kwin_crt_launcher_width(const struct kwin_crt_exports *v,
    const struct kwin_pe_export *e) {
    static const struct {
        const char *name;
        uint32_t ordinal, rva, bytes;
    } needs[]={
        {"?_Id_cnt@id@locale@std@@0HA",495,0x94608,4},
        {"?_Raise_handler@std@@3P6AXAEBVexception@stdext@@@ZEA",605,0x94670,8},
        {"?id@?$codecvt@DDU_Mbstatet@@@std@@2V0locale@2@A",970,0x94130,8},
        {"?id@?$ctype@D@std@@2V0locale@2@A",976,0x94620,8}
    };
    if (!v || !e || v->count!=1515 || !v->image || v->image_size!=0x9d000u ||
        e->kind!=KWIN_EXPORT_BSS) return 0;
    for (unsigned i=0;i<ARRAY_LEN(needs);i++) {
        if (e->ordinal!=needs[i].ordinal || e->rva!=needs[i].rva ||
            kwin_crt_export_find(v,needs[i].name,0)!=e) continue;
        if ((e->rva&(needs[i].bytes-1)) || !kdspan(e->rva,needs[i].bytes,v->image_size))
            return 0;
        for (unsigned j=0;j<needs[i].bytes;j++) if (v->image[e->rva+j]) return 0;
        return needs[i].bytes;
    }
    return 0;
}
