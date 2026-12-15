/* Current-process, unnamed, committed, non-executable shared memory only.
 * A reservation owns eight 128 KiB framesets. Each of eight independent views
 * aliases one of those framesets. Integer handles can never select a host
 * address, arbitrary guest memory, a PE, or another process. See Microsoft
 * ZwMapViewOfSection, ZwUnmapViewOfSection and MapViewOfFile/UnmapViewOfFile. */
#include "kwin_ff_sections.h"
#define ACT(name,id,count) {#name,id,count},
static const struct op { const char *name; u32 id,count; } operations[]={
    KWIN_FF_SECTION_APIS(ACT)
};
#undef ACT
#define API_MEMORY "api-ms-win-core-memory-l1-1-0.dll"
#define PAGE KWIN_VM_PAGE_SIZE
#define GRAN UINT64_C(65536)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define INVALID_HANDLE UINT32_C(0xc0000008)
#define ACCESS_FAULT UINT32_C(0xc0000005)
#define BAD_PARAMETER UINT32_C(0xc000000d)
#define NO_MEMORY UINT32_C(0xc0000017)
#define ADDR_CONFLICT UINT32_C(0xc0000018)
#define NOT_MAPPED UINT32_C(0xc0000019)
#define VIEW_SIZE UINT32_C(0xc000001f)
#define DENIED UINT32_C(0xc0000022)
#define SECTION_PROTECTION UINT32_C(0xc000004e)
#define INVALID_PROTECTION UINT32_C(0xc0000045)
#define NOT_SUPPORTED UINT32_C(0xc00000bb)
#define MISALIGNED UINT32_C(0xc0000220)
#define INTERNAL_STOP UINT32_C(0xffffffff)
enum { RO=2, READ_WRITE=4, SEC_COMMIT=0x8000000, MAP_READ=4, MAP_WRITE=2,
       MAP_ALL=0xf001f, VIEW_UNMAP=2 };
static const struct op *find_op(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(operations);++j) if (operations[j].id==op) return operations+j;
    return NULL;
}
bool kwin_ff_sections_op(u64 op) { return !!find_op(op); }
bool kwin_ff_sections_enable(struct kwin_ff_sections *s,struct kwin_ff_handles *handles) {
    if (!s || s->owner || s->handles || !handles || !handles->owner ||
        kwin_vm_cr3(handles->owner)) return false;
    kwin_vm *vm=handles->owner;
    for (u32 j=0;j<ARRAY_LEN(operations);++j) {
        const u32 op=operations[j].id;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) || !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    if (!kwin_vm_sections_reserve(vm)) return false;
    memset(s,0,sizeof *s);
    s->owner=vm;
    s->handles=handles;
    return true;
}
u64 kwin_ff_sections_import(const struct kwin_ff_sections *s,const char *dll,
                            const char *name,u16 ordinal) {
    if (!s || !s->owner || !s->handles || s->handles->owner!=s->owner ||
        !dll || !name || ordinal) return 0;
    for (u32 i=0;i<ARRAY_LEN(operations);++i) {
        const struct op *o=operations+i;
        if (strcmp(o->name,name)) continue;
        bool native=(o->id==KSEC_NtMapViewOfSection || o->id==KSEC_NtUnmapViewOfSection);
        if (!strcmp(dll,native?"ntdll.dll":"kernel32.dll") ||
            (!native && o->id!=KSEC_CreateFileMappingA && !strcmp(dll,API_MEMORY)))
            return kwin_invoke_address(o->id);
        return 0;
    }
    return 0;
}
static u64 base_of(u32 view) { return KWIN_VM_SEC_BASE+view*KWIN_VM_SEC_BYTES; }
static bool pinned(const struct kwin_ff_sections *s,u16 j) {
    for (u32 i=0;i<KWIN_VM_SEC_COUNT;++i)
        if (s->view[i].bytes && s->view[i].backing==j) return true;
    return false;
}
static u32 create(struct kwin_ff_sections *s,const u64 *a,u64 *value) {
    /* INVALID_HANDLE_VALUE denotes anonymous system paging-file backing.
     * No implicit acceptance of inheritance, named sharing, files or images. */
    if (a[0]!=UINT64_MAX || a[1] || a[5]) return NOT_SUPPORTED;
    const u32 prot=(u32)a[2]&~(u32)SEC_COMMIT;
    if (prot!=RO && prot!=READ_WRITE) return INVALID_PROTECTION;
    if (!(u32)a[3] && !(u32)a[4]) return BAD_PARAMETER;
    if ((u32)a[3] || (u32)a[4]>KWIN_VM_SEC_BYTES) return NO_MEMORY;
    const u32 pages=(u32)(((u32)a[4]+PAGE-1)/PAGE);
    const bool writable=prot==READ_WRITE;
    for (u16 j=0;j<KWIN_VM_SEC_COUNT;++j) {
        if (kwin_ffh_section_live(s->handles,j) || pinned(s,j)) continue;
        /* No references survive. Zero the complete slot before publishing
         * a fresh generation, including padding and previously longer tails. */
        if (!kwin_vm_section_init(s->owner,j,pages,writable)) return INTERNAL_STOP;
        if (!kwin_ffh_section_open(s->handles,j,writable?MAP_READ|MAP_WRITE:MAP_READ,value))
            return NO_MEMORY;
        s->object[j]=(struct kwin_ff_section){.bytes=pages*4096u,.writable=writable};
        return 0;
    }
    return NO_MEMORY;
}
struct map_request {
    u64 handle,where,offset,bytes,commit;
    bool write;
};
static u32 map(struct kwin_ff_sections *s,struct map_request *q) {
    u16 slot;
    u32 rights;
    if (!kwin_ffh_section_lookup(s->handles,q->handle,&slot,&rights)) return INVALID_HANDLE;
    const struct kwin_ff_section *obj=s->object+slot;
    if (!obj->bytes || obj->bytes>KWIN_VM_SEC_BYTES) return INTERNAL_STOP;
    if (q->write && !obj->writable) return SECTION_PROTECTION;
    if (!(rights&(q->write?MAP_WRITE:MAP_READ))) return DENIED;
    if (q->offset%GRAN) return MISALIGNED;
    if (q->offset>=obj->bytes || q->bytes>obj->bytes-q->offset) return VIEW_SIZE;
    if (!q->bytes) q->bytes=obj->bytes-q->offset;
    q->bytes=(q->bytes+PAGE-1)&~(PAGE-1);
    if (q->commit>q->bytes) return BAD_PARAMETER;
    for (u32 i=0;i<KWIN_VM_SEC_COUNT;++i) {
        if (s->view[i].bytes || (q->where && q->where!=base_of(i))) continue;
        if (!kwin_vm_section_bind(s->owner,i,slot,(u32)q->offset,(u32)(q->bytes/PAGE),
                                  q->write?RW:KWIN_VM_R)) return INTERNAL_STOP;
        s->view[i]=(struct kwin_ff_view){.bytes=(u32)q->bytes,.backing=slot};
        q->where=base_of(i);
        return 0;
    }
    return q->where?ADDR_CONFLICT:NO_MEMORY;
}
static u32 unmap(struct kwin_ff_sections *s,u64 addr,bool allow_interior) {
    if (addr<KWIN_VM_SEC_BASE || addr>=KWIN_VM_SEC_END) return NOT_MAPPED;
    u32 i=(u32)((addr-KWIN_VM_SEC_BASE)/KWIN_VM_SEC_BYTES);
    if (!s->view[i].bytes || (!allow_interior && addr!=base_of(i)) ||
        addr-base_of(i)>=s->view[i].bytes) return NOT_MAPPED;
    if (!kwin_vm_section_unbind(s->owner,i)) return INTERNAL_STOP;
    s->view[i]=(struct kwin_ff_view){0};
    return 0;
}
static u32 win_map(struct kwin_ff_sections *s,const u64 *a,u64 *result) {
    const u32 mask=(u32)a[1];
    if (mask!=MAP_READ && mask!=MAP_WRITE && mask!=(MAP_READ|MAP_WRITE) && mask!=MAP_ALL)
        return NOT_SUPPORTED;
    struct map_request q={.handle=a[0],.offset=((u64)(u32)a[2]<<32)|(u32)a[3],
                          .bytes=a[4],.write=mask!=MAP_READ};
    u32 status=map(s,&q);
    if (!status) *result=q.where;
    return status;
}

static bool slot_overlap(const kwin_vm *vm,u64 a,u64 b) {
    return kwin_vm_overlap(vm,a,8,b,8);
}
static u32 native_map(struct kwin_ff_sections *s,const u64 *a) {
    if (a[1]!=UINT64_MAX) return INVALID_HANDLE;
    if (a[3] || (u32)a[7]!=VIEW_UNMAP || (u32)a[8]) return NOT_SUPPORTED;
    u32 prot=(u32)a[9];
    if (prot!=RO && prot!=READ_WRITE) return INVALID_PROTECTION;
    if (!kwin_vm_check(s->owner,a[2],8,RW) || !kwin_vm_check(s->owner,a[6],8,RW) ||
        (a[5] && !kwin_vm_check(s->owner,a[5],8,RW))) return ACCESS_FAULT;
    if (slot_overlap(s->owner,a[2],a[6]) || (a[5] && (slot_overlap(s->owner,a[2],a[5]) || slot_overlap(s->owner,a[5],a[6]))))
        return BAD_PARAMETER;
    struct map_request q={.handle=a[0],.commit=a[4],.write=prot==READ_WRITE};
    if (!kwin_vm_read(s->owner,&q.where,a[2],8) || !kwin_vm_read(s->owner,&q.bytes,a[6],8) ||
        (a[5] && !kwin_vm_read(s->owner,&q.offset,a[5],8))) return INTERNAL_STOP;
    if (q.where && q.where<GRAN) return ADDR_CONFLICT;
    q.where&=~(GRAN-1);
    q.offset&=~(GRAN-1);
    u32 status=map(s,&q);
    if (status) return status;
    /* Single masked owner and distinct, non-overlapping outputs. No
     * permissions can change between the preflight and the following writes.
     * Abort the gate on any broken invariant, never resume half published. */
    if (!kwin_vm_write(s->owner,a[2],&q.where,8) ||
        !kwin_vm_write(s->owner,a[6],&q.bytes,8) ||
        (a[5] && !kwin_vm_write(s->owner,a[5],&q.offset,8))) {
        (void)unmap(s,q.where,false);
        return INTERNAL_STOP;
    }
    return 0;
}
static u32 win_error(u32 status) {
    switch (status) {
    case DENIED: case SECTION_PROTECTION: return 5;
    case INVALID_HANDLE: return 6;
    case NO_MEMORY: return 8;
    case NOT_SUPPORTED: return 50;
    case BAD_PARAMETER: case VIEW_SIZE: case INVALID_PROTECTION: return 87;
    case NOT_MAPPED: case ADDR_CONFLICT: return 487;
    case ACCESS_FAULT: return 998;
    case MISALIGNED: return 1132;
    default: return 0;
    }
}
bool kwin_ff_sections_call(struct kwin_ff_sections *s,struct kwin_process *p,struct regs *r) {
    if (!s || !s->owner || !s->handles || s->owner!=s->handles->owner || !p ||
        p->vm!=s->owner || !kwin_process_ready(p) || !r || (r->cs&3)!=3) return false;
    const struct op *o=find_op(r->rax);
    u64 a[12],out=0;
    if (!o || !kwin_invoke_args(p->vm,r,o->count,a)) return false;
    u32 status;
    switch (o->id) {
    case KSEC_CreateFileMappingA: case KSEC_CreateFileMappingW:
        status=create(s,a,&out); break;
    case KSEC_MapViewOfFile:
        status=win_map(s,a,&out); break;
    case KSEC_UnmapViewOfFile:
        status=unmap(s,a[0],false); out=1; break;
    case KSEC_NtMapViewOfSection:
        status=native_map(s,a);
        if (status==INTERNAL_STOP) return false;
        r->rax=status; return true;
    case KSEC_NtUnmapViewOfSection:
        status=a[0]==UINT64_MAX?unmap(s,a[1],true):INVALID_HANDLE;
        if (status==INTERNAL_STOP) return false;
        r->rax=status; return true;
    default: return false;
    }
    if (status==INTERNAL_STOP) return false;
    r->rax=status?0:out;
    if (!status) return true;
    const u32 error=win_error(status);
    return error && kwin_process_write_error(p,error);
}
