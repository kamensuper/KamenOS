/* As the source is an immutable file snapshot, each read-only mapped view
 * may have independent, privately-owned pages. There are no disk accesses
 * under the service gate, writable views, named sections, pagefile-backed
 * allocation, cross-process handles, or executable pages in this API. */
#include "kwin_mapping.h"
#include "kwin_memory.h"

#define MEM_ID(name,id) M_##name=id,
enum memory_id { KWIN_MEMORY_APIS(MEM_ID) };
#undef MEM_ID
#define PAGE KWIN_VM_PAGE_SIZE
#define MAX_PAGES ((KWF_BYTES+PAGE-1)/PAGE)
_Static_assert(KWF_BYTES<KWM_STRIDE && !(KWM_STRIDE&(KWM_STRIDE-1)) &&
               !(KWM_BASE%KWM_STRIDE) && KWM_LIMIT<=KWIN_VM_END,"file view layout");
enum {
    DENIED=5, BAD_HANDLE=6, NO_MEMORY=8, BAD_ARGUMENT=87, BAD_ADDRESS=487,
    INACCESSIBLE=998, FILE_INVALID=1006, ALIGNMENT=1132,
    READ_ONLY=2, MAP_READ=4, COMMIT=0x1000, MAPPED=0x40000, FREE=0x10000
};
struct memory_info {
    u64 address,allocation;
    u32 initial,partition_and_padding;
    u64 length;
    u32 state,protection,type,padding;
};
_Static_assert(sizeof(struct memory_info)==48 && offsetof(struct memory_info,length)==24,
               "Win64 MEMORY_BASIC_INFORMATION layout");
static u32 next_handle=0x5b000000;
bool kwin_mapping_handle_kind(u64 h) {
    return h>=0x5b000000 && h<0x5c000000 && !(h&3);
}
bool kwin_mapping_address(u64 p) { return p>=KWM_BASE && p<KWM_LIMIT; }
static u64 address(unsigned slot) { return KWM_BASE+slot*KWM_STRIDE; }
static unsigned index_of(u64 va) { return (unsigned)((va-KWM_BASE)/KWM_STRIDE); }
bool kwin_mapping_reserve(struct kwin_mapping *m,kwin_vm *vm,const struct kwin_files *files) {
    if (!m || m->owner || !vm || !files || kwin_vm_cr3(vm) ||
        !kwin_vm_arena_map(vm,KWM_BASE,KWM_LIMIT-KWM_BASE)) return false;
    *m=(struct kwin_mapping){.owner=vm,.files=files};
    return true;
}
static bool set_pages(kwin_vm *vm,u64 base,u32 pages,u8 mode,bool clear) {
    u8 modes[MAX_PAGES];
    if (!pages || pages>MAX_PAGES) return false;
    memset(modes,mode,pages);
    return kwin_vm_arena_set(vm,base,pages,modes,clear);
}
static bool drop(struct kwin_mapping *m,unsigned i) {
    if (!set_pages(m->owner,address(i),m->views[i].pages,0,true)) return false;
    m->views[i]=(struct kwin_view){0};
    return true;
}
bool kwin_mapping_release(struct kwin_mapping *m) {
    if (!m) return true;
    bool ok=true;
    for (unsigned i=0;i<KWM_SLOTS;i++) if (m->views[i].pages && !drop(m,i)) ok=false;
    *m=(struct kwin_mapping){0};
    return ok;
}
static struct kwin_section *section(struct kwin_mapping *m,u64 h) {
    if (kwin_mapping_handle_kind(h))
        for (unsigned i=0;i<KWM_SLOTS;i++) if (m->sections[i].handle==h) return &m->sections[i];
    return NULL;
}
static u32 create(struct kwin_mapping *m,const u64 *a,u64 *value) {
    /* Only anonymous mappings of previously opened, read-only documents.
     * The A/W variants coincide because both reject every non-NULL name. */
    if (!kwin_files_handle_kind(a[0])) return BAD_HANDLE;
    if (a[1] || a[5]) return BAD_ARGUMENT;
    if ((u32)a[2]!=READ_ONLY) return DENIED;
    const struct kwin_files *f=m->files;
    const struct kwin_file_slot *file=NULL;
    for (unsigned i=0;i<KWF_SLOTS;i++) if (f->slots[i].handle==a[0]) { file=&f->slots[i]; break; }
    if (!file || file->index>=KWF_DOCS) return BAD_HANDLE;
    u32 length=f->docs[file->index].length;
    if (!length || length>KWF_BYTES || !f->docs[file->index].bytes) return FILE_INVALID;
    if ((u32)a[3] || (u32)a[4]>length) return BAD_ARGUMENT;
    if ((u32)a[4]) length=(u32)a[4];
    if (!kwin_mapping_handle_kind(next_handle)) return NO_MEMORY;
    for (unsigned i=0;i<KWM_SLOTS;i++) if (!m->sections[i].handle) {
        m->sections[i]=(struct kwin_section){next_handle,file->index,length};
        *value=next_handle;
        next_handle+=4;
        ++m->stats.created;
        return 0;
    }
    return NO_MEMORY;
}
static bool map_view(struct kwin_mapping *m,const u64 *a,u64 *value,u32 *error) {
    const struct kwin_section *s=section(m,a[0]);
    if (!s) { *error=BAD_HANDLE; return true; }
    if ((u32)a[1]!=MAP_READ) { *error=DENIED; return true; }
    /* Every allowed document is smaller than the Win64 64-KiB granularity,
     * so zero is the sole aligned in-range starting offset. */
    if ((u32)a[3]&(KWM_STRIDE-1)) { *error=ALIGNMENT; return true; }
    if ((u32)a[2] || (u32)a[3] || a[4]>s->bytes) { *error=BAD_ARGUMENT; return true; }
    u32 length=a[4]?(u32)a[4]:s->bytes;
    const struct kwin_document *doc=&m->files->docs[s->doc];
    if (!doc->bytes || !length || length>doc->length || length>KWF_BYTES) return false;
    for (unsigned n=0;n<KWM_SLOTS;n++) {
        unsigned i=(m->next+n)%KWM_SLOTS;
        if (m->views[i].pages) continue;
        u64 base=address(i);
        u32 pages=(u32)((length+PAGE-1)/PAGE);
        /* Single CPU, masked service gate. Only the trusted kernel can run
         * during the temporary RW/NX copy. Publish after final R/NX and
         * zero padding, or stop the process; never expose intermediate W. */
        if (!set_pages(m->owner,base,pages,KWIN_VM_R|KWIN_VM_W,true)) return false;
        m->views[i].pages=pages;
        if (!kwin_vm_write(m->owner,base,doc->bytes,length) ||
            !set_pages(m->owner,base,pages,KWIN_VM_R,false)) {
            (void)drop(m,i);
            return false;
        }
        m->next=(i+1)%KWM_SLOTS;
        *value=base;
        ++m->stats.mapped; m->stats.bytes+=length;
        return true;
    }
    *error=NO_MEMORY;
    return true;
}
static bool query(struct kwin_mapping *m,const u64 *a,u64 *value,u32 *error) {
    if (!kwin_mapping_address(a[0])) return false;
    if (a[2]<sizeof(struct memory_info)) { *error=BAD_ARGUMENT; return true; }
    struct kwin_vm_view v;
    if (!kwin_vm_query(m->owner,a[0],&v) || !v.arena || v.allocation!=KWM_BASE ||
        v.limit<=v.base || v.limit>KWM_LIMIT) return false;
    unsigned i=index_of(a[0]);
    u64 base=address(i),end=base+(u64)m->views[i].pages*PAGE;
    bool live=v.base<end;
    if (v.access!=(live?KWIN_VM_R:0) || (live && v.limit!=end)) return false;
    struct memory_info info={
        .address=v.base,.allocation=live?base:0,.initial=live?READ_ONLY:0,
        .length=v.limit-v.base,.state=live?COMMIT:FREE,.protection=live?READ_ONLY:1,
        .type=live?MAPPED:0
    };
    if (!kwin_vm_write(m->owner,a[1],&info,sizeof info)) { *error=INACCESSIBLE; return true; }
    *value=sizeof info;
    ++m->stats.queries;
    return true;
}
bool kwin_mapping_dispatch(struct kwin_mapping *m,kwin_vm *vm,u32 op,const u64 a[13],
                           u64 *value,u32 *error) {
    if (!m || !vm || vm!=m->owner || !m->files || m->files->owner!=vm ||
        !kwin_vm_cr3(vm) || !a || !value || !error) return false;
    *value=0;
    *error=0;
    switch (op) {
    case KWM_CreateFileMappingA: case KWM_CreateFileMappingW:
        *error=create(m,a,value); break;
    case KWF_CloseHandle: {
        struct kwin_section *s=section(m,a[0]);
        if (!s) *error=BAD_HANDLE;
        else { *s=(struct kwin_section){0}; ++m->stats.closed; *value=1; }
        break;
    }
    case KWM_MapViewOfFile:
        if (!map_view(m,a,value,error)) return false;
        break;
    case KWM_UnmapViewOfFile: {
        if (!kwin_mapping_address(a[0]) || a[0]%KWM_STRIDE ||
            !m->views[index_of(a[0])].pages) { *error=BAD_ADDRESS; break; }
        if (!drop(m,index_of(a[0]))) return false;
        ++m->stats.unmapped;
        *value=1;
        break;
    }
    case M_VirtualQuery:
        if (!query(m,a,value,error)) return false;
        break;
    default: return false;
    }
    if (*error) ++m->stats.denied;
    return true;
}
