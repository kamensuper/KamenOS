/* Process-local NT user-object handles for the Firefox launch path.
 * See Microsoft NtClose, ZwDuplicateObject, SetHandleInformation, CreateEventW.
 * Explicitly bounded: deny foreign processes, object inheritance, named events,
 * close-source transfers and access escalation. No fallback to a host handle.
 */
#include "kwin_ff_handles.h"
#define ACT(name,id,count) {#name,id,count},
static const struct op { const char *name; u32 id,count; } operations[]={
    KWIN_FFH_APIS(ACT)
};
#undef ACT
enum { EVENT=KFFH_EVENT, INSTALL_FILE=KFFH_INSTALL_FILE, SECTION=KFFH_SECTION, INHERIT=1, PROTECT=2, SAME_ACCESS=2, SAME_ATTR=4,
       NT_PROTECT=1, NT_INHERIT=2, MODIFY=2, SYNCHRONIZE=0x100000,
       EVENT_RIGHTS=0x1f0003, INVALID_HANDLE=6, DENIED=5, UNSUPPORTED=50,
       BAD_PARAM=87, LIMIT=8, NOACCESS=998 };
#define STATUS_INVALID_HANDLE  UINT32_C(0xc0000008)
#define STATUS_NOT_CLOSABLE    UINT32_C(0xc0000235)
#define STATUS_NOT_SUPPORTED   UINT32_C(0xc00000bb)
#define STATUS_DENIED          UINT32_C(0xc0000022)
#define STATUS_INVALID_PARAM   UINT32_C(0xc000000d)
#define STATUS_NO_MEMORY       UINT32_C(0xc0000017)
#define STATUS_ACCESS_FAULT    UINT32_C(0xc0000005)
#define API_HANDLES "api-ms-win-core-handle-l1-1-0.dll"
#define PSEUDO_CURRENT UINT64_MAX
static u32 serial; /* bounded, monotonic over all VMs; NEVER wraps or reuses */
static const struct op *find_op(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(operations);j++) if (operations[j].id==op) return operations+j;
    return NULL;
}
bool kwin_ff_handles_op(u64 op) { return !!find_op(op); }
bool kwin_ff_handles_enable(struct kwin_ff_handles *s,kwin_vm *vm) {
    if (!s || s->owner || s->active || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(operations);j++) {
        const u32 op=operations[j].id;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) || !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    memset(s,0,sizeof *s);
    s->owner=vm;
    return true;
}
void kwin_ff_handles_release(struct kwin_ff_handles *s) {
    /* No object here owns external storage: the VM owns section backing,
     * and quiescent process teardown scrubs it when destroying the VM. */
    if (s) memset(s,0,sizeof *s);
}
u64 kwin_ff_handles_import(const struct kwin_ff_handles *s,const char *dll,
                           const char *name,u16 ordinal) {
    if (!s || !s->owner || !dll || !name || ordinal) return 0;
    for (u32 i=0;i<ARRAY_LEN(operations);i++) {
        const struct op *o=operations+i;
        if (strcmp(o->name,name)) continue;
        const bool nt=(o->id==KFFH_NtClose || o->id==KFFH_NtDuplicateObject);
        if (!strcmp(dll,nt?"ntdll.dll":"kernel32.dll") ||
            ((o->id==KFFH_CloseHandle || o->id==KFFH_DuplicateHandle) && !strcmp(dll,API_HANDLES)))
            return kwin_invoke_address(o->id);
        return 0;
    }
    return 0;
}
static bool sync_kind(u8 type) {
    return type==EVENT || type==KFFH_TIMER || type==KFFH_MUTEX || type==KFFH_SEMAPHORE;
}
static bool type_known(u8 type) { return sync_kind(type) || type==INSTALL_FILE || type==SECTION || type==KFFH_PORT ||
                                        type==KFFH_JOB || type==KFFH_PROCESS || type==KFFH_TOKEN || type==KFFH_THREAD || type==KFFH_TEMP; }
static u32 lookup_index(const struct kwin_ff_handles *s,u64 n) {
    if (!s || !s->owner || n<0x5d000004 || n>0x5dfffffc || (n&3)) return KWIN_FFH_CAP;
    for (u32 i=0;i<KWIN_FFH_CAP;i++) {
        const struct kwin_ffh_handle *h=s->handles+i;
        if (h->number==n && h->slot<KWIN_FFH_CAP && s->objects[h->slot].refs &&
            type_known(s->objects[h->slot].type)) return i;
    }
    return KWIN_FFH_CAP;
}
static struct kwin_ffh_handle *get(struct kwin_ff_handles *s,u64 n) {
    u32 i=lookup_index(s,n);
    return i==KWIN_FFH_CAP?NULL:s->handles+i;
}
static struct kwin_ffh_handle *allocate(struct kwin_ff_handles *s,u16 slot,u32 rights,u16 flags) {
    if (s->active>=KWIN_FFH_CAP || serial>=0x3fffff || slot>=KWIN_FFH_CAP ||
        !type_known(s->objects[slot].type) || s->objects[slot].refs>=KWIN_FFH_CAP) return NULL;
    for (u32 i=0;i<KWIN_FFH_CAP;i++) if (!s->handles[i].number) {
        struct kwin_ffh_handle *h=s->handles+i;
        *h=(struct kwin_ffh_handle){0x5d000000+(++serial)*4,rights,slot,flags};
        s->objects[slot].refs++;
        s->active++;
        return h;
    }
    return NULL;
}
static void unpin_port(struct kwin_ff_handles *s,struct kwin_ffh_object *job) {
    if (!job->port_slot || job->port_slot>KWIN_FFH_CAP) return;
    struct kwin_ffh_object *o=s->objects+(job->port_slot-1u);
    if (o->type!=KFFH_PORT || !o->refs || o->asset>=KWIN_FFH_PORTS) return;
    if (!--o->refs) {
        memset(s->ports+o->asset,0,sizeof *s->ports);
        memset(o,0,sizeof *o);
    }
    job->port_slot=0;
    job->completion_key=0;
}
static void retire(struct kwin_ff_handles *s,struct kwin_ffh_handle *h) {
    struct kwin_ffh_object *o=s->objects+h->slot;
    if (!--o->refs) {
        if (o->type==KFFH_JOB) unpin_port(s,o);
        if (o->type==KFFH_PORT && o->asset<KWIN_FFH_PORTS)
            memset(s->ports+o->asset,0,sizeof *s->ports);
        memset(o,0,sizeof *o);
    }
    memset(h,0,sizeof *h);
    --s->active;
}
static u32 create(struct kwin_ff_handles *s,const u64 *a,u64 *value) {
    if (a[0] || a[3]) return STATUS_NOT_SUPPORTED;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) if (!s->objects[i].refs) {
        struct kwin_ffh_object *o=s->objects+i;
        *o=(struct kwin_ffh_object){.type=EVENT,.manual=!!(u32)a[1],.signaled=!!(u32)a[2]};
        struct kwin_ffh_handle *h=allocate(s,i,EVENT_RIGHTS,0);
        if (!h) { memset(o,0,sizeof *o); return STATUS_NO_MEMORY; }
        *value=h->number;
        return 0;
    }
    return STATUS_NO_MEMORY;
}
static bool install_file(struct kwin_ff_handles *s,u16 asset_index,u32 rights,u64 *handle) {
    if (!s || !s->owner || !handle || asset_index>=5) return false;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) if (!s->objects[i].refs) {
        struct kwin_ffh_object *o=s->objects+i;
        *o=(struct kwin_ffh_object){.asset=asset_index,.type=INSTALL_FILE};
        const struct kwin_ffh_handle *h=allocate(s,i,rights,0);
        if (!h) { memset(o,0,sizeof *o); return false; }
        *handle=h->number;
        return true;
    }
    return false;
}
bool kwin_ffh_file_open(struct kwin_ff_handles *s,u16 asset_index,u32 rights,u64 *handle) {
    /* The native metadata path can never acquire FILE_READ_DATA. */
    return !(rights&~UINT32_C(0x100080)) && install_file(s,asset_index,rights,handle);
}
bool kwin_ffh_file_open_read(struct kwin_ff_handles *s,u16 asset_index,u64 *handle) {
    /* FILE_GENERIC_READ: read data / attrs / EA, READ_CONTROL and SYNCHRONIZE.
     * The caller resolves the asset in its immutable installation first. */
    return install_file(s,asset_index,UINT32_C(0x120089),handle);
}
u32 kwin_ffh_file_access(struct kwin_ff_handles *s,u64 handle,struct kwin_ffh_object **result) {
    const struct kwin_ffh_handle *h=get(s,handle);
    if (!result || !h) return INVALID_HANDLE;
    struct kwin_ffh_object *o=s->objects+h->slot;
    if (o->type!=INSTALL_FILE || o->asset>=5) return INVALID_HANDLE;
    if (!(h->rights&1)) return DENIED;
    *result=o;
    return 0;
}
bool kwin_ffh_file_close_read(struct kwin_ff_handles *s,u64 handle) {
    struct kwin_ffh_object *o;
    if (kwin_ffh_file_access(s,handle,&o)) return false;
    struct kwin_ffh_handle *h=get(s,handle);
    if (!h || h->flags&PROTECT) return false;
    retire(s,h);
    return true;
}
bool kwin_ffh_file_lookup(const struct kwin_ff_handles *s,u64 handle,u16 *index) {
    const u32 i=lookup_index(s,handle);
    if (!index || i==KWIN_FFH_CAP) return false;
    const struct kwin_ffh_object *o=s->objects+s->handles[i].slot;
    if (o->type!=INSTALL_FILE || o->asset>=5) return false;
    *index=o->asset;
    return true;
}
bool kwin_ffh_section_live(const struct kwin_ff_handles *s,u16 section) {
    if (!s || !s->owner || section>=KWIN_VM_SEC_COUNT) return false;
    for (u32 j=0;j<KWIN_FFH_CAP;j++) {
        const struct kwin_ffh_object *o=s->objects+j;
        if (o->refs && o->type==SECTION && o->asset==section) return true;
    }
    return false;
}
bool kwin_ffh_section_open(struct kwin_ff_handles *s,u16 section,u32 rights,u64 *handle) {
    if (!s || !s->owner || !handle || section>=KWIN_VM_SEC_COUNT ||
        (rights!=4 && rights!=6) || kwin_ffh_section_live(s,section)) return false;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) if (!s->objects[i].refs) {
        struct kwin_ffh_object *o=s->objects+i;
        *o=(struct kwin_ffh_object){.asset=section,.type=SECTION};
        const struct kwin_ffh_handle *h=allocate(s,i,rights,0);
        if (!h) { memset(o,0,sizeof *o); return false; }
        *handle=h->number;
        return true;
    }
    return false;
}
bool kwin_ffh_section_lookup(const struct kwin_ff_handles *s,u64 handle,u16 *index,u32 *rights) {
    const u32 i=lookup_index(s,handle);
    if (!index || !rights || i==KWIN_FFH_CAP) return false;
    const struct kwin_ffh_handle *h=s->handles+i;
    const struct kwin_ffh_object *o=s->objects+h->slot;
    if (o->type!=SECTION || o->asset>=KWIN_VM_SEC_COUNT || (h->rights&~UINT32_C(6))) return false;
    *index=o->asset;
    *rights=h->rights;
    return true;
}
u32 kwin_ff_event_access(const struct kwin_ff_handles *s,u64 handle) {
    const u32 i=lookup_index(s,handle);
    if (i==KWIN_FFH_CAP || s->objects[s->handles[i].slot].type!=EVENT) return INVALID_HANDLE;
    return s->handles[i].rights&SYNCHRONIZE ? 0u:DENIED;
}
bool kwin_ff_event_try(struct kwin_ff_handles *s,u64 handle,bool *signaled) {
    if (!s || !s->owner || !signaled) return false;
    struct kwin_ffh_handle *h=get(s,handle);
    if (!h || kwin_ff_event_access(s,handle)) return false;
    struct kwin_ffh_object *o=s->objects+h->slot;
    *signaled=o->signaled;
    if (!o->manual) o->signaled=false;
    return true;
}
/* DuplicateHandle(-1,-2,-1,...) materializes the calling guest thread.
 * Access is only further reducible. Duplicate handles share status and
 * the persistent exit signal even after the scheduler retires a worker. */
static struct kwin_ffh_handle *thread_handle(struct kwin_ff_handles *s,u32 tid,u32 rights,u16 flags) {
    u16 free_slot=KWIN_FFH_CAP;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) {
        struct kwin_ffh_object *o=s->objects+i;
        if (!o->refs) { free_slot=i; continue; }
        if (o->type==KFFH_THREAD && o->holder==tid)
            return o->signaled?NULL:allocate(s,i,rights,flags);
    }
    if (free_slot==KWIN_FFH_CAP) return NULL;
    struct kwin_ffh_object *o=s->objects+free_slot;
    *o=(struct kwin_ffh_object){.type=KFFH_THREAD,.holder=tid,.manual=true,.count=259};
    struct kwin_ffh_handle *h=allocate(s,free_slot,rights,flags);
    if (!h) memset(o,0,sizeof *o);
    return h;
}
u32 kwin_ffh_thread_open(struct kwin_ff_handles *s,u32 tid,u32 rights,u64 *result) {
    if (!s || !s->owner || !tid || !result) return BAD_PARAM;
    if (rights&~KFFH_THREAD_ACCESS) return DENIED;
    struct kwin_ffh_handle *h=thread_handle(s,tid,rights,0);
    if (!h) return LIMIT;
    *result=h->number;
    return 0;
}
u32 kwin_ffh_thread_query(const struct kwin_ff_handles *s,u64 handle,u32 needed,
                          u32 *tid,u32 *status) {
    if (!tid || !status) return BAD_PARAM;
    const u32 i=lookup_index(s,handle);
    if (i==KWIN_FFH_CAP) return INVALID_HANDLE;
    const struct kwin_ffh_handle *h=s->handles+i;
    const struct kwin_ffh_object *o=s->objects+h->slot;
    if (o->type!=KFFH_THREAD || !o->holder) return INVALID_HANDLE;
    const u32 rights=h->rights|((h->rights&0x40u)?0x800u:0);
    if ((rights&needed)!=needed) return DENIED;
    *tid=o->holder;
    *status=o->count;
    return 0;
}
bool kwin_ffh_thread_complete(struct kwin_ff_handles *s,const struct kwin_process *p,u32 status) {
    if (!s || !p || p->vm!=s->owner || !kwin_process_ready(p) || !p->active ||
        !p->active->tid || p->active->tid==p->tid) return false;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) {
        struct kwin_ffh_object *o=s->objects+i;
        if (o->refs && o->type==KFFH_THREAD && o->holder==p->active->tid) {
            if (o->signaled || !o->manual) return false;
            o->count=status;
            o->signaled=true;
            return true;
        }
    }
    return true; /* all handles may have been closed before completion */
}
static u32 duplicate(struct kwin_ff_handles *s,const u64 *a,bool native,u32 tid) {
    /* No handle transfer to another process, no enforcement shortcuts. */
    if (a[0]!=PSEUDO_CURRENT || a[2]!=PSEUDO_CURRENT) return STATUS_INVALID_HANDLE;
    struct kwin_ffh_handle *old=get(s,a[1]);
    const bool current=a[1]==UINT64_MAX-1 && tid;
    if (!old && !current) return STATUS_INVALID_HANDLE;
    const u32 flags=(u32)a[6], attrs=(u32)a[5];
    if (flags&~(u32)(native?(SAME_ACCESS|SAME_ATTR):SAME_ACCESS)) return STATUS_NOT_SUPPORTED;
    u16 result_flags=0;
    if (native && (flags&SAME_ATTR)) result_flags=current?0:old->flags;
    else if (native) {
        if (attrs&~(u32)NT_PROTECT) return STATUS_NOT_SUPPORTED;
        if (attrs&NT_PROTECT) result_flags=PROTECT;
    } else if (attrs) return STATUS_NOT_SUPPORTED;
    const u32 source=current?KFFH_THREAD_ACCESS:old->rights;
    const u32 rights=(flags&SAME_ACCESS)?source:(u32)a[4];
    if (rights&~source) return STATUS_DENIED;
    if (!kwin_vm_check(s->owner,a[3],8,KWIN_VM_W)) return STATUS_ACCESS_FAULT;
    struct kwin_ffh_handle *dst=current?thread_handle(s,tid,rights,result_flags):
                                          allocate(s,old->slot,rights,result_flags);
    if (!dst) return STATUS_NO_MEMORY;
    const u64 output=dst->number;
    if (!kwin_vm_write(s->owner,a[3],&output,8)) { retire(s,dst); return STATUS_ACCESS_FAULT; }
    return 0;
}
static u32 apply(struct kwin_ff_handles *s,u32 op,const u64 *a,u64 *value,u32 tid) {
    *value=1;
    if (op==KFFH_CreateEventW) return create(s,a,value);
    if (op==KFFH_DuplicateHandle || op==KFFH_NtDuplicateObject)
        return duplicate(s,a,op==KFFH_NtDuplicateObject,tid);
    if (op==KFFH_GetProcessHandleCount) {
        if (a[0]!=PSEUDO_CURRENT) return STATUS_INVALID_HANDLE;
        return kwin_vm_write(s->owner,a[1],&s->active,4)?0:STATUS_ACCESS_FAULT;
    }
    struct kwin_ffh_handle *h=get(s,a[0]);
    if (!h) return STATUS_INVALID_HANDLE;
    switch (op) {
    case KFFH_SetEvent:
        if (s->objects[h->slot].type!=EVENT) return STATUS_INVALID_HANDLE;
        if (!(h->rights&MODIFY)) return STATUS_DENIED;
        s->objects[h->slot].signaled=true;
        return 0;
    case KFFH_SetHandleInformation: {
        u32 mask=(u32)a[1],bits=(u32)a[2];
        if (mask&~(u32)(INHERIT|PROTECT)) return STATUS_INVALID_PARAM;
        if (mask&bits&INHERIT) return STATUS_NOT_SUPPORTED;
        h->flags=(u16)((h->flags&~mask)|(bits&mask));
        return 0;
    }
    case KFFH_NtClose: case KFFH_CloseHandle:
        if (h->flags&PROTECT) return STATUS_NOT_CLOSABLE;
        retire(s,h);
        return 0;
    default: return STATUS_NOT_SUPPORTED;
    }
}
bool kwin_ff_handles_call(struct kwin_ff_handles *s,struct kwin_process *p,struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct op *o=find_op(r->rax);
    u64 a[12],value;
    if (!o || !kwin_invoke_args(p->vm,r,o->count,a)) return false;
    if (o->id==KFFH_GetProcessHandleCount && a[0]!=PSEUDO_CURRENT) {
        const u32 error=kwin_ffh_self_access(s,a[0],p->pid,0x1000);
        if (error) { r->rax=0; return kwin_process_write_error(p,error); }
        a[0]=PSEUDO_CURRENT;
    }
    u32 result=apply(s,o->id,a,&value,p->active?p->active->tid:p->tid);
    if (o->id==KFFH_NtClose || o->id==KFFH_NtDuplicateObject) {
        r->rax=result; /* raw NTSTATUS; do not alter TEB LastErrorValue */
        return true;
    }
    r->rax=result?0:value;
    if (!result) return true;
    u32 error;
    switch (result) {
    case STATUS_INVALID_HANDLE: case STATUS_NOT_CLOSABLE: error=INVALID_HANDLE; break;
    case STATUS_DENIED: error=DENIED; break;
    case STATUS_NOT_SUPPORTED: error=UNSUPPORTED; break;
    case STATUS_INVALID_PARAM: error=BAD_PARAM; break;
    case STATUS_NO_MEMORY: error=LIMIT; break;
    case STATUS_ACCESS_FAULT: error=NOACCESS; break;
    default: return false;
    }
    return kwin_process_write_error(p,error);
}

bool kwin_ffh_describe(const struct kwin_ff_handles *s,u64 handle,u16 *kind,
                        u16 *index,u32 *rights,u16 *flags) {
    u32 i=lookup_index(s,handle);
    if (!kind || !index || !rights || !flags || i==KWIN_FFH_CAP) return false;
    const struct kwin_ffh_handle *h=s->handles+i;
    const struct kwin_ffh_object *o=s->objects+h->slot;
    *kind=o->type;
    *index=o->asset;
    *rights=h->rights;
    *flags=h->flags;
    return true;
}

u32 kwin_ffh_sync_open(struct kwin_ff_handles *s,const struct kwin_ffh_object *spec,
                       u32 rights,u64 *result) {
    if (!s || !s->owner || !spec || !result || !sync_kind(spec->type) ||
        spec->refs || spec->asset || spec->armed || spec->due_us || spec->period_us)
        return BAD_PARAM;
    const u32 all=spec->type==KFFH_MUTEX?0x1f0001u:0x1f0003u;
    if (rights&~all) return DENIED;
    if (spec->type==KFFH_MUTEX && (!!spec->holder!=!!spec->count || spec->count>1))
        return BAD_PARAM;
    if (spec->type==KFFH_SEMAPHORE &&
        (!spec->limit || spec->limit>INT32_MAX || spec->count>spec->limit)) return BAD_PARAM;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) if (!s->objects[i].refs) {
        struct kwin_ffh_object *o=s->objects+i;
        *o=*spec;
        const struct kwin_ffh_handle *h=allocate(s,i,rights,0);
        if (!h) { memset(o,0,sizeof *o); return LIMIT; }
        *result=h->number;
        return 0;
    }
    return LIMIT;
}
u32 kwin_ffh_sync_access(struct kwin_ff_handles *s,u64 handle,u32 needed,u8 kind,
                         struct kwin_ffh_object **result) {
    if (!result) return BAD_PARAM;
    *result=NULL;
    const struct kwin_ffh_handle *h=get(s,handle);
    if (!h) return INVALID_HANDLE;
    struct kwin_ffh_object *o=s->objects+h->slot;
    if ((!sync_kind(o->type) && o->type!=KFFH_JOB && o->type!=KFFH_PROCESS &&
         o->type!=KFFH_THREAD) ||
        (kind && kind!=o->type)) return INVALID_HANDLE;
    if ((h->rights&needed)!=needed) return DENIED;
    *result=o;
    return 0;
}

/* Only the current supervisor can create a port or publish a completion.
 * Its queue lives as long as the last duplicated handle to the same object. */
u32 kwin_ffh_port_open(struct kwin_ff_handles *s,u64 *handle) {
    if (!s || !s->owner || !handle) return BAD_PARAM;
    u16 q=0;
    while (q<KWIN_FFH_PORTS && s->ports[q].active) ++q;
    if (q==KWIN_FFH_PORTS) return LIMIT;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) if (!s->objects[i].refs) {
        struct kwin_ffh_object *o=s->objects+i;
        *o=(struct kwin_ffh_object){.type=KFFH_PORT,.asset=q};
        const struct kwin_ffh_handle *h=allocate(s,i,0x1f0003,0);
        if (!h) { memset(o,0,sizeof *o); return LIMIT; }
        s->ports[q].active=true;
        *handle=h->number;
        return 0;
    }
    return LIMIT;
}
u32 kwin_ffh_port_access(struct kwin_ff_handles *s,u64 handle,struct kwin_ffh_port **result) {
    if (!result) return BAD_PARAM;
    *result=NULL;
    const struct kwin_ffh_handle *h=get(s,handle);
    if (!h) return INVALID_HANDLE;
    const struct kwin_ffh_object *o=s->objects+h->slot;
    if (o->type!=KFFH_PORT || o->asset>=KWIN_FFH_PORTS) return INVALID_HANDLE;
    if (!(h->rights&MODIFY)) return DENIED;
    struct kwin_ffh_port *q=s->ports+o->asset;
    if (!q->active || q->head>=KWIN_FFH_PACKETS || q->count>KWIN_FFH_PACKETS)
        return INVALID_HANDLE;
    *result=q;
    return 0;
}
static u32 push_packet(struct kwin_ffh_port *q,u32 bytes,u64 key,u64 over,u64 now) {
    if (q->count>=KWIN_FFH_PACKETS) return LIMIT;
    const u32 tail=(q->head+q->count)%KWIN_FFH_PACKETS;
    q->ring[tail]=(struct kwin_ffh_packet){.bytes=bytes,.key=key,.over=over,.when=now};
    ++q->count;
    return 0;
}
u32 kwin_ffh_port_post(struct kwin_ff_handles *s,u64 handle,u32 bytes,u64 key,u64 over,u64 now) {
    struct kwin_ffh_port *q;
    const u32 e=kwin_ffh_port_access(s,handle,&q);
    return e?e:push_packet(q,bytes,key,over,now);
}

/* Supervisor-only lifecycle pair. No new object is published unless
 * both allocations fit. A final guest close never cancels the child. */
u32 kwin_ffh_child_pair(struct kwin_ff_handles *s,u32 pid,u32 tid,u64 out[2]) {
    if (!s || !s->owner || !pid || !tid || !out || pid==tid) return BAD_PARAM;
    u16 free[2]={0};
    u32 count=0;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) {
        const struct kwin_ffh_object *o=s->objects+i;
        if (!o->refs) { if (count<2) free[count++]=i;continue; }
        if ((o->type==KFFH_PROCESS && o->holder==pid) ||
            (o->type==KFFH_THREAD && o->holder==tid)) return BAD_PARAM;
    }
    if (count!=2 || s->active>KWIN_FFH_CAP-2 || serial>0x3ffffdu) return LIMIT;
    struct kwin_ffh_object *p=s->objects+free[0],*t=s->objects+free[1];
    *p=(struct kwin_ffh_object){.type=KFFH_PROCESS,.holder=pid,.manual=true,.count=259};
    *t=(struct kwin_ffh_object){.type=KFFH_THREAD,.holder=tid,.manual=true,.count=259};
    struct kwin_ffh_handle *hp=allocate(s,free[0],0x101000,0);
    struct kwin_ffh_handle *ht=hp?allocate(s,free[1],0x100802,0):NULL;
    if (!ht) {
        if (hp) retire(s,hp);
        *p=*t=(struct kwin_ffh_object){0};
        return LIMIT;
    }
    out[0]=hp->number;
    out[1]=ht->number;
    return 0;
}
bool kwin_ffh_child_finish(struct kwin_ff_handles *s,u32 pid,u32 tid,u32 status) {
    if (!s || !s->owner || !pid || !tid || pid==tid) return false;
    struct kwin_ffh_object *pair[2]={0};
    for (u16 i=0;i<KWIN_FFH_CAP;i++) {
        struct kwin_ffh_object *o=s->objects+i;
        if (!o->refs) continue;
        u32 slot;
        if (o->type==KFFH_PROCESS && o->holder==pid) slot=0;
        else if (o->type==KFFH_THREAD && o->holder==tid) slot=1;
        else continue;
        if (pair[slot] || !o->manual || o->signaled || o->count!=259) return false;
        pair[slot]=o;
    }
    for (u32 j=0;j<2;j++) if (pair[j]) {
        pair[j]->count=status;
        pair[j]->signaled=true;
    }
    return true;
}

/* Self access is ALWAYS the one attached guest. There is no host PID
 * table. Jobs pin associated ports independently of user handle lifetime.
 * A job with an attached process survives its final user-space CloseHandle
 * until process teardown, as does its association. */
u32 kwin_ffh_self_open(struct kwin_ff_handles *s,u32 pid,u32 rights,u64 *handle) {
    if (!s || !s->owner || !handle || !pid) return BAD_PARAM;
    if (rights&~UINT32_C(0x101501)) return DENIED;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) if (!s->objects[i].refs) {
        struct kwin_ffh_object *o=s->objects+i;
        *o=(struct kwin_ffh_object){.type=KFFH_PROCESS,.holder=pid};
        const struct kwin_ffh_handle *h=allocate(s,i,rights,0);
        if (!h) { memset(o,0,sizeof *o); return LIMIT; }
        *handle=h->number;
        return 0;
    }
    return LIMIT;
}
u32 kwin_ffh_self_access(const struct kwin_ff_handles *s,u64 handle,u32 pid,u32 rights) {
    if (!s || !s->owner || !pid) return INVALID_HANDLE;
    if (handle==PSEUDO_CURRENT) return 0;
    const u32 i=lookup_index(s,handle);
    if (i==KWIN_FFH_CAP) return INVALID_HANDLE;
    const struct kwin_ffh_handle *h=s->handles+i;
    const struct kwin_ffh_object *o=s->objects+h->slot;
    if (o->type!=KFFH_PROCESS || o->holder!=pid) return INVALID_HANDLE;
    u32 available=h->rights;
    if (available&0x400) available|=0x1000; /* full query includes limited */
    return (rights&~available)?DENIED:0;
}
u32 kwin_ffh_job_open(struct kwin_ff_handles *s,u64 *handle) {
    if (!s || !s->owner || !handle) return BAD_PARAM;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) if (!s->objects[i].refs) {
        struct kwin_ffh_object *o=s->objects+i;
        *o=(struct kwin_ffh_object){.type=KFFH_JOB};
        const struct kwin_ffh_handle *h=allocate(s,i,0x1f001f,0);
        if (!h) { memset(o,0,sizeof *o); return LIMIT; }
        *handle=h->number;
        return 0;
    }
    return LIMIT;
}
u32 kwin_ffh_job_access(struct kwin_ff_handles *s,u64 handle,u32 rights,
                         struct kwin_ffh_object **result) {
    if (!result || !s || !s->owner) return BAD_PARAM;
    *result=NULL;
    const struct kwin_ffh_handle *h=get(s,handle);
    if (!handle && rights==4 && s->assigned_job && s->assigned_job<=KWIN_FFH_CAP) {
        struct kwin_ffh_object *o=s->objects+(s->assigned_job-1u);
        if (o->refs && o->type==KFFH_JOB && o->holder) { *result=o; return 0; }
    }
    if (!h || s->objects[h->slot].type!=KFFH_JOB) return INVALID_HANDLE;
    if ((h->rights&rights)!=rights) return DENIED;
    *result=s->objects+h->slot;
    return 0;
}
static u32 job_packet(struct kwin_ff_handles *s,const struct kwin_ffh_object *job,
                       u32 msg,u32 pid,u64 now) {
    if (!job->port_slot) return 0; /* no listener */
    if (job->port_slot>KWIN_FFH_CAP) return INVALID_HANDLE;
    const struct kwin_ffh_object *port=s->objects+(job->port_slot-1u);
    if (!port->refs || port->type!=KFFH_PORT || port->asset>=KWIN_FFH_PORTS)
        return INVALID_HANDLE;
    struct kwin_ffh_port *q=s->ports+port->asset;
    if (!q->active || q->head>=KWIN_FFH_PACKETS) return INVALID_HANDLE;
    return push_packet(q,msg,job->completion_key,pid,now);
}
u32 kwin_ffh_job_bind(struct kwin_ff_handles *s,u64 job_id,u64 port_id,u64 key,u64 now) {
    struct kwin_ffh_object *job;
    u32 e=kwin_ffh_job_access(s,job_id,2,&job);
    if (e) return e;
    if (!port_id) {
        unpin_port(s,job);
        return 0;
    }
    if (job->port_slot) return BAD_PARAM;
    struct kwin_ffh_port *q;
    e=kwin_ffh_port_access(s,port_id,&q);
    if (e) return e;
    const struct kwin_ffh_handle *h=get(s,port_id);
    if (!h || s->objects[h->slot].refs==UINT16_MAX) return LIMIT;
    if (job->holder && (e=push_packet(q,6,key,job->holder,now))) return e;
    ++s->objects[h->slot].refs;
    job->port_slot=(u16)(h->slot+1u);
    job->completion_key=key;
    return 0;
}
u32 kwin_ffh_job_assign(struct kwin_ff_handles *s,u64 job_id,u64 process,u32 pid,u64 now) {
    struct kwin_ffh_object *job;
    u32 e=kwin_ffh_job_access(s,job_id,1,&job);
    if (e) return e;
    e=kwin_ffh_self_access(s,process,pid,0x101);
    if (e) return e;
    if (s->assigned_job || job->holder) return DENIED; /* no nested jobs */
    if (job->refs==UINT16_MAX) return LIMIT;
    e=job_packet(s,job,6,pid,now); /* JOB_OBJECT_MSG_NEW_PROCESS */
    if (e) return e; /* no partial assignment when the queue is full */
    ++job->refs;
    job->holder=pid;
    s->assigned_job=(u16)((job-s->objects)+1);
    return 0;
}

/* Only a read-only primary token for the current private process. Opening
 * does not transfer a host identity or create an impersonation capability. */
u32 kwin_ffh_token_open(struct kwin_ff_handles *s,u64 process,u32 pid,u32 rights,u64 output) {
    u32 e=kwin_ffh_self_access(s,process,pid,0x1000);
    if (e) return e;
    if (rights!=8) return DENIED;
    if (!kwin_vm_check(s->owner,output,8,KWIN_VM_W)) return NOACCESS;
    for (u16 i=0;i<KWIN_FFH_CAP;i++) if (!s->objects[i].refs) {
        struct kwin_ffh_object *o=s->objects+i;
        *o=(struct kwin_ffh_object){.type=KFFH_TOKEN,.holder=pid};
        struct kwin_ffh_handle *h=allocate(s,i,rights,0);
        if (!h) { memset(o,0,sizeof *o); return LIMIT; }
        const u64 handle=h->number;
        if (!kwin_vm_write(s->owner,output,&handle,8)) { retire(s,h); return NOACCESS; }
        return 0;
    }
    return LIMIT;
}
u32 kwin_ffh_token_query(const struct kwin_ff_handles *s,u64 handle,u32 pid) {
    const u32 i=lookup_index(s,handle);
    if (!pid || i==KWIN_FFH_CAP) return INVALID_HANDLE;
    const struct kwin_ffh_handle *h=s->handles+i;
    const struct kwin_ffh_object *o=s->objects+h->slot;
    if (o->type!=KFFH_TOKEN || o->holder!=pid) return INVALID_HANDLE;
    return h->rights==8?0:DENIED;
}

u32 kwin_ffh_temp_open(struct kwin_ff_handles *s,u16 asset,u32 rights,u32 share,u64 *result) {
    if (!s || !s->owner || !result || asset>=256 || (share&~7u) ||
        (rights&~UINT32_C(0x0013019f))) return BAD_PARAM;
    const u32 use=(rights&1u)|((rights&6u)?2u:0u)|((rights&0x10000u)?4u:0u);
    u16 slot=KWIN_FFH_CAP;
    for (u16 j=0;j<KWIN_FFH_CAP;j++) {
        const struct kwin_ffh_object *o=s->objects+j;
        if (!o->refs) { if (slot==KWIN_FFH_CAP) slot=j; continue; }
        if (o->type!=KFFH_TEMP || o->asset!=asset) continue;
        if ((use&~(u32)o->share_mask) || (o->use_mask&~share)) return 32; /* SHARING_VIOLATION */
    }
    if (slot==KWIN_FFH_CAP) return 4;
    struct kwin_ffh_object *o=s->objects+slot;
    *o=(struct kwin_ffh_object){.asset=asset,.type=KFFH_TEMP,.use_mask=(u8)use,
                                 .share_mask=(u8)share};
    struct kwin_ffh_handle *h=allocate(s,slot,rights,0);
    if (!h) { *o=(struct kwin_ffh_object){0}; return 4; }
    *result=h->number;
    return 0;
}
u32 kwin_ffh_temp_access(struct kwin_ff_handles *s,u64 handle,u32 needed,
                          struct kwin_ffh_object **result) {
    const struct kwin_ffh_handle *h=get(s,handle);
    if (!result || !h || s->objects[h->slot].type!=KFFH_TEMP) return INVALID_HANDLE;
    if (needed&~h->rights) return DENIED;
    *result=&s->objects[h->slot];
    return 0;
}
u32 kwin_ffh_temp_close(struct kwin_ff_handles *s,u64 handle) {
    struct kwin_ffh_handle *h=get(s,handle);
    if (!h || s->objects[h->slot].type!=KFFH_TEMP) return INVALID_HANDLE;
    if (h->flags&PROTECT) return DENIED;
    retire(s,h);
    return 0;
}
