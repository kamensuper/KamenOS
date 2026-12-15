/* Win64 NtQueryInformationProcess and NtQueryObject: public information
 * layouts, no arbitrary reads. All values come from the supervisor's private
 * startup snapshot or this launch's object broker. No PEB/TEB field in guest
 * memory is an authority for output. No host filesystem, PID, or addresses.
 * See Microsoft winternl.h: NtQueryInformationProcess, NtQueryObject. */
#include "kwin_ff_query.h"
#include "kwin_ff_manifest.h"

#define Q_BAD_CLASS  UINT32_C(0xc0000003)
#define Q_SHORT      UINT32_C(0xc0000004)
#define Q_FAULT      UINT32_C(0xc0000005)
#define Q_BAD_HANDLE UINT32_C(0xc0000008)
#define Q_BAD_ARG    UINT32_C(0xc000000d)
#define Q_TOO_SMALL  UINT32_C(0xc0000023)
#define Q_UNSUPPORTED UINT32_C(0xc00000bb)
enum {
    PROC_BASIC=0, PROC_IMAGE=27, OBJ_NAME=1, OBJ_TYPE=2,
    LIVE_PROCESS=259, NORMAL_PRIORITY=8, MAX_UNITS=264, TYPE_BYTES=104
};
struct info64 {
    u32 exit_status,pad0;
    u64 peb,affinity;
    u32 priority,pad1;
    u64 pid,parent;
};
struct string64 {
    u16 bytes,capacity;
    u32 pad;
    u64 buffer;
};
struct reply {
    /* At most one public type record followed by a checked UTF-16 name. */
    u8 bytes[TYPE_BYTES+2*MAX_UNITS];
    u32 size,header;
};
_Static_assert(sizeof(struct info64)==48 && sizeof(struct string64)==16,"Win64 query ABI");
_Static_assert(ARRAY_LEN(kfi_assets)==KFI_MAX,"all registered install metadata");

bool kwin_ff_query_op(u64 op) {
    return op==KFQ_NtQueryInformationProcess || op==KFQ_NtQueryObject;
}
static bool registered(const struct kwin_ff_identity *s) {
    if (!s || !s->broker || !s->owner || s->broker->owner!=s->owner ||
        (s->count!=2 && s->count!=KFI_MAX)) return false;
    for (u16 i=0;i<s->count;i++) if (!s->source[i]) return false;
    return true;
}
bool kwin_ff_query_enable(struct kwin_ff_query *q,const struct kwin_ff_identity *s) {
    if (!q || q->owner || q->identity || !registered(s) || kwin_vm_cr3(s->owner))
        return false;
    for (u32 op=KFQ_NtQueryInformationProcess;op<=KFQ_NtQueryObject;op++) {
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || !kwin_vm_check(s->owner,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(s->owner,va,sizeof buf,KWIN_VM_W) ||
            !kwin_vm_read(s->owner,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    *q=(struct kwin_ff_query){s->owner,s};
    return true;
}
static bool live(const struct kwin_ff_query *q) {
    return q && q->owner && registered(q->identity) && q->identity->owner==q->owner;
}
u64 kwin_ff_query_import(const struct kwin_ff_query *q,const char *dll,
                         const char *name,u16 ordinal) {
    if (!live(q) || !dll || !name || ordinal || strcmp(dll,"ntdll.dll")) return 0;
    if (!strcmp(name,"NtQueryInformationProcess")) return kwin_invoke_address(KFQ_NtQueryInformationProcess);
    if (!strcmp(name,"NtQueryObject")) return kwin_invoke_address(KFQ_NtQueryObject);
    return 0;
}
/* Only a verified manifest asset may be named. The logical NT DOS-device
 * path is the same namespace and spelling accepted by our NtOpenFile.
 * No global NT device tree is present or invented. */
static bool text(struct reply *out,u32 header,const char *prefix,const char *name) {
    const char *parts[2]={prefix,name};
    u16 units[MAX_UNITS]={0};
    unsigned used=0;
    for (unsigned j=0;j<2;j++) {
        if (!parts[j]) return false;
        for (const char *p=parts[j];*p;p++) {
            if (*p<32 || *p>126 || used==MAX_UNITS-1) return false;
            units[used++]=(u16)(unsigned char)*p;
        }
    }
    if (!used || (header!=sizeof(struct string64) && header!=TYPE_BYTES)) return false;
    out->header=header;
    out->size=header+2*(used+1);
    memcpy(out->bytes+header,units,2*(used+1));
    return true;
}
static bool file_name(struct reply *out,u16 asset) {
    return asset<KFI_MAX && text(out,sizeof(struct string64),"\\??\\C:\\Mozilla\\",
                                  kfi_assets[asset].name);
}
/* Match the *trusted* serialized ImagePathName, including its length,
 * buffer VA and terminator, against this launch's installed main asset. */
static bool matches(const struct kwin_process *p,const struct reply *path) {
    const struct kwin_startup_layout *l=&p->layout;
    const u32 skip=8; /* NT DOS-device prefix, four UTF-16 units */
    if (path->size<=path->header+skip || l->params<l->teb || l->image_path<l->teb ||
        l->bytes<0x70 || l->bytes>KWIN_STARTUP_MAX_BYTES ||
        l->params-l->teb>l->bytes-0x70) return false;
    struct string64 original;
    memcpy(&original,p->snapshot+(l->params-l->teb)+0x60,sizeof original);
    const u32 bytes=path->size-path->header-skip;
    if (original.buffer!=l->image_path || original.bytes+2u!=bytes ||
        original.capacity!=bytes || bytes>l->bytes || l->image_path-l->teb>l->bytes-bytes)
        return false;
    return !memcmp(p->snapshot+(l->image_path-l->teb),path->bytes+path->header+skip,bytes);
}
static u32 process_info(const struct kwin_ff_identity *s,const struct kwin_process *p,
                         u64 handle,u32 cls,struct reply *out) {
    const u32 error=kwin_ffh_self_access(s->broker,handle,p->pid,0x1000);
    if (error) return error==5?UINT32_C(0xc0000022):Q_BAD_HANDLE;
    if (cls!=PROC_BASIC && cls!=PROC_IMAGE) return Q_BAD_CLASS;
    if (!file_name(out,0) || !matches(p,out)) return Q_UNSUPPORTED;
    if (cls==PROC_IMAGE) return 0;
    /* This standalone process has no Windows parent. Relay has one CPU and
     * only the normal guest priority policy. Never derive any PID from host. */
    const struct info64 basic={LIVE_PROCESS,0,p->layout.peb,1,NORMAL_PRIORITY,0,p->pid,0};
    memcpy(out->bytes,&basic,sizeof basic);
    out->size=sizeof basic;
    out->header=0;
    return 0;
}
static u32 object_info(const struct kwin_ff_identity *s,u64 handle,u32 cls,struct reply *out) {
    if (cls!=OBJ_NAME && cls!=OBJ_TYPE) return Q_BAD_CLASS;
    u16 kind,asset,flags;
    u32 rights;
    if (!kwin_ffh_describe(s->broker,handle,&kind,&asset,&rights,&flags)) return Q_BAD_HANDLE;
    const char *type=NULL;
    switch (kind) {
    case KFFH_EVENT: type="Event"; break;
    case KFFH_TIMER: type="Timer"; break;
    case KFFH_MUTEX: type="Mutant"; break;
    case KFFH_SEMAPHORE: type="Semaphore"; break;
    case KFFH_PORT: type="IoCompletion"; break;
    case KFFH_JOB: type="Job"; break;
    case KFFH_PROCESS: type="Process"; break;
    case KFFH_TOKEN: type="Token"; break;
    case KFFH_THREAD: type="Thread"; break;
    case KFFH_SECTION: type="Section"; break;
    case KFFH_TEMP:
        if (!s->scratch || !s->scratch->name) return Q_BAD_HANDLE;
        type="File";
        break;
    case KFFH_INSTALL_FILE:
        if (asset>=s->count || !s->source[asset]) return Q_BAD_HANDLE;
        type="File";
        break;
    default: return Q_UNSUPPORTED;
    }
    if (cls==OBJ_TYPE) return text(out,TYPE_BYTES,"",type) ? 0 : Q_UNSUPPORTED;
    if (kind==KFFH_INSTALL_FILE) return file_name(out,asset) ? 0 : Q_UNSUPPORTED;
    if (kind==KFFH_TEMP) {
        const u16 *path=s->scratch->name(s->scratch->ctx,asset);
        if (!path) return Q_BAD_HANDLE;
        char name[260];
        for (u32 j=0;j<sizeof name;j++) {
            if (path[j]>127) return Q_UNSUPPORTED;
            name[j]=(char)path[j];
            if (!name[j]) return text(out,sizeof(struct string64),"\\??\\",name) ? 0 : Q_UNSUPPORTED;
        }
        return Q_BAD_HANDLE;
    }
    /* The broker admits anonymous private wait objects and pagefile sections
     * only. The null UNICODE_STRING is the entire name result. */
    out->size=sizeof(struct string64);
    return 0;
}
static u32 publish(struct kwin_process *p,const u64 *a,struct reply *out,bool name) {
    u64 dest=a[2],ret=a[4];
    u32 cap=(u32)a[3],need=out->size;
    if (ret && !kwin_vm_check(p->vm,ret,4,KWIN_VM_W)) return Q_FAULT;
    if (cap>=need && !kwin_vm_check(p->vm,dest,need,KWIN_VM_W)) return Q_FAULT;
    /* Include physical overlap between distinct pagefile-backed views.
     * No partial writes or output-order dependencies when aliases collide. */
    if (ret && dest && kwin_vm_overlap(p->vm,dest,cap<need?cap:need,ret,4))
        return Q_BAD_ARG;
    if (cap<need) {
        if (ret && !kwin_vm_write(p->vm,ret,&need,4)) return Q_FAULT;
        return name ? Q_TOO_SMALL : Q_SHORT;
    }
    if (out->header) {
        const u16 capacity=(u16)(need-out->header);
        const struct string64 str={(u16)(capacity-2),capacity,0,dest+out->header};
        memcpy(out->bytes,&str,sizeof str);
    }
    if (!kwin_vm_write(p->vm,dest,out->bytes,need) ||
        (ret && !kwin_vm_write(p->vm,ret,&need,4))) return Q_FAULT;
    return 0;
}
bool kwin_ff_query_call(const struct kwin_ff_query *q,struct kwin_process *p,
                         struct regs *r) {
    if (!live(q) || !p || p->vm!=q->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3 || !kwin_ff_query_op(r->rax)) return false;
    u64 a[12];
    if (!kwin_invoke_args(p->vm,r,5,a)) return false;
    struct reply out={0};
    bool process=r->rax==KFQ_NtQueryInformationProcess;
    u32 cls=(u32)a[1];
    u32 status=process ? process_info(q->identity,p,a[0],cls,&out) : object_info(q->identity,a[0],cls,&out);
    r->rax=status ? status : publish(p,a,&out,!process && cls==OBJ_NAME);
    return true;
}

