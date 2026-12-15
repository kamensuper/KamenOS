/* KamenOS: validated multiple-descriptor PE32+ import binding.
 * https://learn.microsoft.com/windows/win32/debug/pe-format#the-idata-section
 * Never call imported code; only touch the IAT after every lookup succeeds.
 */
#include "kwin_bytes.h"

enum { DESC=20u, THUNK=8u };
#define BY_ORDINAL (UINT64_C(1)<<63)

/* Validate one unbound ILT/IAT pair, keeping enough metadata to reject
 * cross-descriptor aliases before calling a resolver or editing bytes. */
static enum kwin_link_status scan(const struct kwin_pe_plan *p, const uint8_t *img,
                                  struct kwin_link_table *t,
                                  struct kwin_link_workspace *w) {
    const uint32_t src=t->lookup?t->lookup:t->iat;
    const uint32_t a=kddata(p,src), b=kddata(p,t->iat);
    uint32_t cap=(a<b?a:b)/THUNK;
    for (uint32_t j=0; j<cap; ++j) {
        uint64_t r=kd64(img+src+j*THUNK);
        if (r!=kd64(img+t->iat+j*THUNK)) return KWIN_LINK_THUNK;
        if (!r) {
            if (!j) return KWIN_LINK_THUNK;
            t->bytes=(j+1)*THUNK;
            if (p->iat_size && (t->iat<p->iat_rva ||
                    !kdspan(t->iat-p->iat_rva,t->bytes,p->iat_size)))
                return KWIN_LINK_THUNK;
            return KWIN_LINK_OK;
        }
        if (w->slot_count==KWIN_LINK_MAX_IMPORTS) return KWIN_LINK_LIMIT;
        struct kwin_link_slot *slot=&w->slots[w->slot_count++];
        slot->target=0; /* no authority from a previous inspection */
        if (r & BY_ORDINAL) {
            if (r & ~(BY_ORDINAL | UINT64_C(0xffff))) return KWIN_LINK_THUNK;
            slot->name_bytes=0;
            slot->name_rva=(uint16_t)r;
        } else {
            if (r>0x7fffffffu) return KWIN_LINK_THUNK;
            uint32_t off=(uint32_t)r;
            uint32_t n=kddata(p,off);
            if (n<4) return KWIN_LINK_BOUNDS;
            uint32_t len=kdascii(img+off+2,n-2,KWIN_LINK_MAX_NAME);
            if (!len) return KWIN_LINK_NAME;
            slot->name_bytes=(uint16_t)(len+2);
            slot->name_rva=off;
        }
    }
    return KWIN_LINK_BOUNDS;
}

/* Every IAT must be disjoint from all other tables and referenced strings,
 * even those belonging to later DLLs. OriginalFirstThunk==0 is the one
 * permissible case where lookup is performed directly on the unbound IAT. */
static bool disjoint(const struct kwin_pe_plan *p, const struct kwin_link_workspace *w) {
    for (uint32_t i=0; i<w->table_count; ++i) {
        uint32_t a=w->tables[i].iat, n=w->tables[i].bytes;
        if (kdintersects(a,n,p->import_rva,(w->table_count+1)*DESC) ||
            kdintersects(a,n,p->reloc_rva,p->reloc_size)) return false;
        for (uint32_t j=0; j<w->table_count; ++j) {
            const struct kwin_link_table *t=&w->tables[j];
            if (kdintersects(a,n,t->dll,t->dll_bytes) ||
                (i!=j && kdintersects(a,n,t->iat,t->bytes)) ||
                (t->lookup && kdintersects(a,n,t->lookup,t->bytes))) return false;
        }
        for (uint32_t j=0; j<w->slot_count; ++j)
            if (kdintersects(a,n,w->slots[j].name_rva,w->slots[j].name_bytes))
                return false;
    }
    return true;
}

/* Structural validation is identical for a dry inspection and a live
 * binding. Neither path publishes its workspace. Keep resolver absence an
 * error for binding, including a malformed descriptor list. */
static enum kwin_link_status inspect(const struct kwin_pe_plan *p, const uint8_t *img,
    size_t len, struct kwin_link_workspace *w, bool can_resolve) {
    if (!img || !w || !kdvalid(p,len) ||
        kdintersects((uintptr_t)w,sizeof(*w),(uintptr_t)img,p->image_size) ||
        kdintersects((uintptr_t)w,sizeof(*w),(uintptr_t)p,sizeof(*p)) ||
        kdintersects((uintptr_t)p,sizeof(*p),(uintptr_t)img,p->image_size))
        return KWIN_LINK_ARGUMENT;
    w->slot_count=0; w->table_count=0;
    if (!p->import_size && !p->import_rva)
        return (p->iat_size || p->iat_rva) ? KWIN_LINK_DESCRIPTOR : KWIN_LINK_OK;
    if (!can_resolve) return KWIN_LINK_ARGUMENT;
    if ((!!p->iat_rva != !!p->iat_size) || p->import_size<2*DESC ||
        kddata(p,p->import_rva)<p->import_size ||
        (p->iat_size && kddata(p,p->iat_rva)<p->iat_size)) return KWIN_LINK_BOUNDS;
    for (;;) {
        uint32_t offset=w->table_count*DESC;
        if (!kdspan(offset,DESC,p->import_size)) return KWIN_LINK_DESCRIPTOR;
        const uint8_t *d=img+p->import_rva+offset;
        uint32_t lookup=kd32(d), stamp=kd32(d+4), fwd=kd32(d+8),
                 dll=kd32(d+12), iat=kd32(d+16);
        if (!(lookup|stamp|fwd|dll|iat)) break;
        if (stamp || (fwd && fwd!=UINT32_MAX) || !dll || !iat)
            return KWIN_LINK_DESCRIPTOR;
        if (w->table_count==KWIN_LINK_MAX_MODULES) return KWIN_LINK_LIMIT;
        uint32_t n=kddata(p,dll);
        if (!n) return KWIN_LINK_BOUNDS;
        uint32_t dll_bytes=kdascii(img+dll,n,KWIN_LINK_MAX_DLL);
        if (!kdbasename((const char *)img+dll,dll_bytes,NULL)) return KWIN_LINK_DLL;
        struct kwin_link_table *t=&w->tables[w->table_count++];
        *t=(struct kwin_link_table){lookup,iat,0,dll,dll_bytes};
        enum kwin_link_status rc=scan(p,img,t,w);
        if (rc!=KWIN_LINK_OK) return rc;
    }
    if (!w->table_count) return KWIN_LINK_DESCRIPTOR;
    if (!disjoint(p,w)) return KWIN_LINK_ALIAS;
    return KWIN_LINK_OK;
}
enum kwin_link_status kwin_link_inspect(const struct kwin_pe_plan *p, const uint8_t *img,
    size_t len, struct kwin_link_workspace *w) {
    return inspect(p,img,len,w,true);
}
enum kwin_link_status kwin_link_bind(const struct kwin_pe_plan *p, uint8_t *img,
                                     size_t len, kwin_link_resolve_fn resolve,
                                     void *ctx, struct kwin_link_workspace *w) {
    enum kwin_link_status result=inspect(p,img,len,w,resolve!=NULL);
    if (result!=KWIN_LINK_OK) return result;
    uint32_t idx=0;
    for (uint32_t i=0; i<w->table_count; ++i) {
        const struct kwin_link_table *t=&w->tables[i];
        char dll[KWIN_LINK_MAX_DLL];
        if (!kdbasename((const char *)img+t->dll,t->dll_bytes,dll)) return KWIN_LINK_DLL;
        for (uint32_t j=0; j+THUNK<t->bytes; j+=THUNK) {
            struct kwin_link_slot *s=&w->slots[idx++];
            const char *name=s->name_bytes?(const char *)img+s->name_rva+2:NULL;
            s->target=resolve(ctx,dll,name,name?0:(uint16_t)s->name_rva);
            if (!s->target) return KWIN_LINK_UNRESOLVED;
            if (!kdguest(s->target)) return KWIN_LINK_ADDRESS;
        }
    }
    idx=0;
    for (uint32_t i=0; i<w->table_count; ++i) {
        const struct kwin_link_table *t=&w->tables[i];
        for (uint32_t j=0; j+THUNK<t->bytes; j+=THUNK)
            kdput64(img+t->iat+j,w->slots[idx++].target);
    }
    return KWIN_LINK_OK;
}

const char *kwin_link_error(enum kwin_link_status rc) {
    static const char *const msg[]={
        "ok","bad PE staging buffer, plan or resolver","invalid file-backed import span",
        "invalid unbound descriptor list","invalid DLL basename","invalid symbol name",
        "invalid import thunk or IAT directory","overlapping IAT and metadata",
        "import workspace limit","unresolved import","not a guest address"
    };
    return (unsigned)rc<sizeof(msg)/sizeof(*msg)?msg[rc]:"unknown import error";
}
