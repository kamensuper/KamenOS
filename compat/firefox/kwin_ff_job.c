/* Win64 process and job services, scoped to one real guest address space.
 * See Microsoft jobapi2.h, winnt.h JOBOBJECT_BASIC_LIMIT_INFORMATION,
 * JOBOBJECT_ASSOCIATE_COMPLETION_PORT, Process Security and Access Rights.
 * Limits that cannot actually be enforced are never accepted. Do not treat
 * suspension, termination or sandbox policy requests as successful no-ops. */
#include "kwin_ff_job.h"

enum { NO_ACCESS=998, BAD_PARAM=87, DENIED=5, UNSUPPORTED=50, SHORT=122,
       LIMITED_QUERY=0x1000, PROCESS_TERMINATE=1, STILL_ACTIVE=259,
       SET_ATTR=2, QUERY_JOB=4, END_JOB=8,
       BASIC_LIMIT=2, PIDS=3, ASSOCIATE=7, EXTENDED_LIMIT=9, ACTIVE_LIMIT=8 };
static const struct route { const char *name; u32 op,count; } routes[]={
    {"CreateJobObjectW",KFJ_CreateJobObjectW,2},
    {"AssignProcessToJobObject",KFJ_AssignProcessToJobObject,2},
    {"SetInformationJobObject",KFJ_SetInformationJobObject,4},
    {"QueryInformationJobObject",KFJ_QueryInformationJobObject,5},
    {"TerminateJobObject",KFJ_TerminateJobObject,2},
    {"OpenProcess",KFJ_OpenProcess,3},
    {"GetExitCodeProcess",KFJ_GetExitCodeProcess,2},
    {"TerminateProcess",KFJ_TerminateProcess,2},
    {"InitializeProcThreadAttributeList",KFJ_InitializeProcThreadAttributeList,4},
    {"UpdateProcThreadAttribute",KFJ_UpdateProcThreadAttribute,7},
    {"DeleteProcThreadAttributeList",KFJ_DeleteProcThreadAttributeList,1}
};
_Static_assert(KFJ_TerminateJobObject==0x2d7 && KFJ_TerminateProcess==0x2da,"NT stop ABI");
struct basic_limits {
    u64 per_process,per_job;
    u32 flags,pad0;
    u64 min_set,max_set;
    u32 active,pad1;
    u64 affinity;
    u32 priority,scheduling;
};
_Static_assert(sizeof(struct basic_limits)==64,"Win64 JOBOBJECT_BASIC_LIMIT_INFORMATION");
struct association { u64 key,port; };
struct pids { u32 assigned,listed; u64 pid; };
static const struct route *find_op(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(routes);++j) if (op==routes[j].op) return routes+j;
    return NULL;
}
bool kwin_ff_job_op(u64 op) { return find_op(op)!=NULL; }
static bool live(const struct kwin_ff_job *j) {
    return j && j->owner && j->handles && j->crt && j->crt->bank &&
           j->handles->owner==j->owner && j->crt->owner==j->owner;
}
bool kwin_ff_job_allows_unattached_child(const struct kwin_ff_job *j) {
    return live(j) && !j->handles->assigned_job;
}
bool kwin_ff_job_enable(struct kwin_ff_job *j,struct kwin_ff_handles *h,struct kwin_crtinit *crt) {
    if (!j || j->owner || !h || !h->owner || kwin_vm_cr3(h->owner) || !crt ||
        !crt->bank || crt->owner!=h->owner) return false;
    for (u32 i=0;i<ARRAY_LEN(routes);++i) {
        const u32 op=routes[i].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || find_op(op)!=routes+i ||
            !kwin_vm_check(h->owner,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(h->owner,va,sizeof buf,KWIN_VM_W) ||
            !kwin_vm_read(h->owner,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    memset(j,0,sizeof *j);
    j->owner=h->owner; j->handles=h; j->crt=crt;
    return true;
}
u64 kwin_ff_job_import(const struct kwin_ff_job *j,const char *dll,const char *name,u16 ordinal) {
    if (!live(j) || ordinal || !name || !dll) return 0;
    const bool kernel=!strcmp(dll,"kernel32.dll");
    const bool threads=!strcmp(dll,"api-ms-win-core-processthreads-l1-1-0.dll");
    for (u32 i=0;i<ARRAY_LEN(routes);++i) {
        const struct route *fn=routes+i;
        if ((kernel || (threads && fn->op==KFJ_TerminateProcess)) && !strcmp(fn->name,name))
            return kwin_invoke_address(fn->op);
    }
    return 0;
}
static u32 set_info(struct kwin_ff_job *j,const u64 *a) {
    struct kwin_ffh_object *o;
    u32 e=kwin_ffh_job_access(j->handles,a[0],SET_ATTR,&o);
    if (e) return e;
    const u32 cls=(u32)a[1],size=(u32)a[3];
    if (cls==ASSOCIATE) {
        struct association x;
        if (size!=sizeof x) return BAD_PARAM;
        if (!kwin_vm_read(j->owner,&x,a[2],sizeof x)) return NO_ACCESS;
        return kwin_ffh_job_bind(j->handles,a[0],x.port,x.key,time_ms());
    }
    if (cls!=BASIC_LIMIT && cls!=EXTENDED_LIMIT) return UNSUPPORTED;
    if (size!=(cls==BASIC_LIMIT?64u:144u)) return BAD_PARAM;
    struct basic_limits info;
    if (!kwin_vm_check(j->owner,a[2],size,KWIN_VM_R) ||
        !kwin_vm_read(j->owner,&info,a[2],sizeof info)) return NO_ACCESS;
    if (info.flags&~(u32)ACTIVE_LIMIT) return UNSUPPORTED;
    if (info.flags && !info.active) return BAD_PARAM;
    /* A job can accept only its own process. Once assigned, no independent
     * child can be authorized. Unsupported limits leave the old set intact. */
    o->limit=info.flags?info.active:0;
    return 0;
}
static u32 query_info(struct kwin_ff_job *j,const u64 *a) {
    struct kwin_ffh_object *o;
    u32 e=kwin_ffh_job_access(j->handles,a[0],QUERY_JOB,&o);
    if (e) return e;
    const u32 cls=(u32)a[1],size=(u32)a[3];
    const u64 dest=a[2],ret=a[4];
    u8 output[144]={0};
    u32 need;
    if (cls==PIDS) {
        const u32 n=!!o->holder;
        const struct pids list={n,n,o->holder};
        need=n?16u:8u;
        memcpy(output,&list,need);
    } else if (cls==BASIC_LIMIT || cls==EXTENDED_LIMIT) {
        /* No fabricated peak working set / I/O accounting for a live member. */
        if (cls==EXTENDED_LIMIT && o->holder) return UNSUPPORTED;
        const struct basic_limits info={.flags=o->limit?ACTIVE_LIMIT:0,.active=o->limit};
        need=cls==BASIC_LIMIT?64u:144u;
        memcpy(output,&info,sizeof info);
    } else return UNSUPPORTED;
    if (size<need) return SHORT;
    if (!kwin_vm_check(j->owner,dest,need,KWIN_VM_W) ||
        (ret && !kwin_vm_check(j->owner,ret,4,KWIN_VM_W))) return NO_ACCESS;
    if (ret && kwin_vm_overlap(j->owner,dest,need,ret,4)) return BAD_PARAM;
    if (!kwin_vm_write(j->owner,dest,output,need) ||
        (ret && !kwin_vm_write(j->owner,ret,&need,4))) return NO_ACCESS;
    return 0;
}
_Static_assert(sizeof(struct kwin_ff_attr_mirror)==24u+24u*KWIN_FF_ATTR_ROWS,"private attribute ABI");
/* Extended STARTUPINFOEX lists. Microsoft's API specifies an opaque
 * caller-allocated buffer. Mirror each initialized list in the supervisor
 * and keep a snapshot of every referenced input, not a guest pointer to a
 * policy decision. Recheck both the mirror and active job rights at use.
 * No update can install policy or authorize creation by itself. */
enum { A_MACHINE=0x20019, A_MITIGATION=0x20007, A_CHILD=0x2000e, A_JOB=0x2000d,
       EXISTS=183, NO_SPACE=8, MACHINE_AMD64=0x8664 };
static u64 bytes_for(u32 capacity) {
    return 24u+24u*(u64)capacity;
}
static bool intersects(const struct kwin_ff_job *j,u64 base,u64 length) {
    for (u32 n=0;n<KWIN_FF_ATTR_LISTS;n++) {
        const struct kwin_ff_attr_list *q=j->lists+n;
        if (!q->address) continue;
        if (kwin_vm_overlap(j->owner,base,length,q->address,bytes_for(q->mirror.capacity)))
            return true;
        for (u32 i=0;i<q->mirror.used;++i) {
            const struct kwin_ff_attr_item *row=q->mirror.items+i;
            if (kwin_vm_overlap(j->owner,base,length,row->input,row->bytes)) return true;
        }
    }
    return false;
}
static u32 initialize(struct kwin_ff_job *j,const u64 *a) {
    const u32 capacity=(u32)a[1];
    if (!capacity || capacity>KWIN_FF_ATTR_ROWS || (u32)a[2]) return BAD_PARAM;
    const u64 need=bytes_for(capacity);
    u64 cap=0;
    if (!kwin_vm_check(j->owner,a[3],8,KWIN_VM_W) ||
        (a[0] && !kwin_vm_read(j->owner,&cap,a[3],8))) return NO_ACCESS;
    if (intersects(j,a[3],8)) return BAD_PARAM;
    if (!a[0] || cap<need) {
        if (a[0] && cap && kwin_vm_overlap(j->owner,a[0],cap,a[3],8)) return BAD_PARAM;
        return kwin_vm_write(j->owner,a[3],&need,8)?SHORT:NO_ACCESS;
    }
    if (a[0]&7) return BAD_PARAM;
    if (!kwin_vm_check(j->owner,a[0],need,KWIN_VM_R|KWIN_VM_W)) return NO_ACCESS;
    if (kwin_vm_overlap(j->owner,a[0],need,a[3],8) || intersects(j,a[0],need)) return BAD_PARAM;
    if (j->generation==UINT64_MAX) return NO_SPACE;
    for (u32 n=0;n<KWIN_FF_ATTR_LISTS;n++) if (!j->lists[n].address) {
        struct kwin_ff_attr_mirror x={.capacity=capacity,.generation=j->generation+1};
        if (!kwin_vm_write(j->owner,a[0],&x,need) || !kwin_vm_write(j->owner,a[3],&need,8))
            return NO_ACCESS;
        j->lists[n]=(struct kwin_ff_attr_list){.address=a[0],.mirror=x};
        ++j->generation;
        return 0;
    }
    return NO_SPACE;
}
static struct kwin_ff_attr_list *lookup_list(struct kwin_ff_job *j,u64 addr) {
    if (!addr || !live(j)) return NULL;
    for (u32 n=0;n<KWIN_FF_ATTR_LISTS;n++) {
        struct kwin_ff_attr_list *q=j->lists+n;
        if (q->address!=addr) continue;
        if (!q->mirror.capacity || q->mirror.capacity>KWIN_FF_ATTR_ROWS ||
            q->mirror.used>q->mirror.capacity) return NULL;
        const u64 bytes=bytes_for(q->mirror.capacity);
        struct kwin_ff_attr_mirror actual;
        if (!kwin_vm_check(j->owner,addr,bytes,KWIN_VM_W) ||
            !kwin_vm_read(j->owner,&actual,addr,bytes) ||
            memcmp(&q->mirror,&actual,(size_t)bytes)) return NULL;
        return q;
    }
    return NULL;
}
static u32 validate_input(struct kwin_ff_job *j,const struct kwin_ff_attr_item *row,
                          struct kwin_ff_attr_spec *spec,u64 raw[2]) {
    const u64 count=row->bytes;
    switch (row->key) {
    case A_MACHINE: if (count!=2) return BAD_PARAM; break;
    case A_MITIGATION: if (count!=4 && count!=8 && count!=16) return BAD_PARAM; break;
    case A_CHILD: if (count!=4) return BAD_PARAM; break;
    case A_JOB:
        if (!count || count%8) return BAD_PARAM;
        if (count!=8) return UNSUPPORTED; /* no nested jobs */
        break;
    default: return UNSUPPORTED;
    }
    raw[0]=0; raw[1]=0;
    if (!kwin_vm_read(j->owner,raw,row->input,count)) return NO_ACCESS;
    switch (row->key) {
    case A_MACHINE:
        if (raw[0]!=MACHINE_AMD64) return UNSUPPORTED;
        spec->machine=(u16)raw[0];
        break;
    case A_MITIGATION:
        /* Only the restrictive DEP-enable and dynamic-code prohibition
         * bits have corresponding VM invariants. Never mask off requests. */
        if (!raw[0] || raw[1] || (raw[0]&~(UINT64_C(1)|(UINT64_C(1)<<36))))
            return UNSUPPORTED;
        spec->require_dep=!!(raw[0]&1u);
        spec->require_static_code=!!(raw[0]&(UINT64_C(1)<<36));
        break;
    case A_CHILD:
        if (raw[0]!=1) return UNSUPPORTED; /* restricted, no override */
        spec->deny_children=true;
        break;
    case A_JOB: {
        struct kwin_ffh_object *o;
        u32 error=kwin_ffh_job_access(j->handles,raw[0],1,&o);
        if (error) return error;
        if (o->holder || j->handles->assigned_job) return DENIED;
        spec->job=raw[0];
        break;
    }
    default: return UNSUPPORTED;
    }
    return 0;
}
static u32 read_spec(struct kwin_ff_job *j,struct kwin_ff_attr_list *q,
                     struct kwin_ff_attr_spec *result) {
    struct kwin_ff_attr_spec spec={0};
    for (u32 i=0;i<q->mirror.used;++i) {
        u64 raw[2];
        u32 e=validate_input(j,q->mirror.items+i,&spec,raw);
        if (e) return e;
        if (memcmp(q->raw[i],raw,sizeof raw)) return BAD_PARAM;
    }
    *result=spec;
    return 0;
}
bool kwin_ff_job_attributes(struct kwin_ff_job *j,u64 addr,struct kwin_ff_attr_spec *result) {
    struct kwin_ff_attr_list *q=lookup_list(j,addr);
    return q && result && !read_spec(j,q,result);
}
static u32 update(struct kwin_ff_job *j,const u64 *a) {
    if ((u32)a[1] || a[5] || a[6]) return BAD_PARAM;
    struct kwin_ff_attr_list *q=lookup_list(j,a[0]);
    if (!q) return BAD_PARAM;
    struct kwin_ff_attr_spec spec;
    u32 e=read_spec(j,q,&spec);
    if (e) return e;
    const u32 index=q->mirror.used;
    for (u32 i=0;i<index;++i) if (q->mirror.items[i].key==a[2]) return EXISTS;
    if (index==q->mirror.capacity) return SHORT;
    const struct kwin_ff_attr_item row={a[2],a[3],a[4]};
    u64 raw[2];
    e=validate_input(j,&row,&spec,raw);
    if (e) return e;
    for (u32 n=0;n<KWIN_FF_ATTR_LISTS;n++) {
        const struct kwin_ff_attr_list *other=j->lists+n;
        if (other->address && kwin_vm_overlap(j->owner,row.input,row.bytes,other->address,
                                               bytes_for(other->mirror.capacity))) return BAD_PARAM;
    }
    struct kwin_ff_attr_mirror next=q->mirror;
    next.items[index]=row;
    ++next.used;
    if (!kwin_vm_write(j->owner,q->address,&next,bytes_for(next.capacity))) return NO_ACCESS;
    q->mirror=next;
    memcpy(q->raw[index],raw,sizeof raw);
    return 0;
}
static bool delete_list(struct kwin_ff_job *j,u64 addr,struct regs *r) {
    struct kwin_ff_attr_list *q=lookup_list(j,addr);
    if (!q) return false;
    /* Do not dereference values again on deletion. Referenced handles may
     * have closed, and no policy is consumed or inherited by freeing. */
    const struct kwin_ff_attr_mirror zero={0};
    if (!kwin_vm_write(j->owner,addr,&zero,bytes_for(q->mirror.capacity))) return false;
    *q=(struct kwin_ff_attr_list){0};
    r->rax=0;
    return true;
}
bool kwin_ff_job_call(struct kwin_ff_job *j,struct kwin_process *p,struct regs *r) {
    if (!live(j) || !p || p->vm!=j->owner || !p->pid || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct route *fn=find_op(r->rax);
    u64 a[12],value=1;
    if (!fn || !kwin_invoke_args(p->vm,r,fn->count,a)) return false;
    struct kwin_ff_handles *h=j->handles;
    u32 error=0;
    switch (fn->op) {
    case KFJ_InitializeProcThreadAttributeList: error=initialize(j,a); break;
    case KFJ_UpdateProcThreadAttribute: error=update(j,a); break;
    case KFJ_DeleteProcThreadAttributeList: return delete_list(j,a[0],r);
    case KFJ_CreateJobObjectW:
        error=(a[0] || a[1])?UNSUPPORTED:kwin_ffh_job_open(h,&value);
        break;
    case KFJ_AssignProcessToJobObject:
        error=kwin_ffh_job_assign(h,a[0],a[1],p->pid,time_ms());
        break;
    case KFJ_SetInformationJobObject: error=set_info(j,a); break;
    case KFJ_QueryInformationJobObject: error=query_info(j,a); break;
    case KFJ_TerminateJobObject: {
        struct kwin_ffh_object *o;
        error=kwin_ffh_job_access(h,a[0],END_JOB,&o);
        if (!error && o->holder) {
            if (o->holder!=p->pid) return false;
            return kwin_crtinit_nt_stop(j->crt,p,r,(u32)a[1]);
        }
        break; /* an empty job has no process to terminate */
    }
    case KFJ_OpenProcess:
        if ((u32)a[1]) error=UNSUPPORTED;
        else if (!(u32)a[2]) error=BAD_PARAM;
        else if ((u32)a[2]!=p->pid) error=DENIED;
        else error=kwin_ffh_self_open(h,p->pid,(u32)a[0],&value);
        break;
    case KFJ_GetExitCodeProcess: {
        error=kwin_ffh_self_access(h,a[0],p->pid,LIMITED_QUERY);
        const u32 status=STILL_ACTIVE;
        if (!error && !kwin_vm_write(j->owner,a[1],&status,4)) error=NO_ACCESS;
        break;
    }
    case KFJ_TerminateProcess:
        error=kwin_ffh_self_access(h,a[0],p->pid,PROCESS_TERMINATE);
        if (!error) return kwin_crtinit_nt_stop(j->crt,p,r,(u32)a[1]);
        break;
    default: return false;
    }
    r->rax=error?0:value;
    return !error || kwin_process_write_error(p,error);
}
