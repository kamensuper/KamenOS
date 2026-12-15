/* Microsoft processthreadsapi.h and heapapi.h. The guest cannot change
 * page-table protections through this API. A mitigation is acknowledged
 * only after a live check, and only for an already enforced constraint. */
#include "kwin_ff_policy.h"
enum { DEP=0, DYNAMIC=2, OPTIONS=5, DENIED=5, UNSUPPORTED=50, INVALID=87, FAULT=998 };
static const struct route { const char *name; u32 op,count; } routes[]={
    {"GetProcessMitigationPolicy",KFPL_GetProcessMitigationPolicy,4},
    {"SetProcessMitigationPolicy",KFPL_SetProcessMitigationPolicy,3},
    {"HeapSetInformation",KFPL_HeapSetInformation,4},
    {"SetThreadInformation",KFPL_SetThreadInformation,4}
};
static const struct route *find_op(u64 op) {
    for (u32 i=0;i<ARRAY_LEN(routes);++i) if (op==routes[i].op) return routes+i;
    return NULL;
}
bool kwin_ff_policy_op(u64 op) { return find_op(op)!=NULL; }
static bool live(const struct kwin_ff_policy *s) {
    return s && s->owner && s->handles && s->handles->owner==s->owner;
}
bool kwin_ff_policy_enable(struct kwin_ff_policy *s,struct kwin_ff_handles *h) {
    if (!s || s->owner || !h || !h->owner || kwin_vm_cr3(h->owner)) return false;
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
    *s=(struct kwin_ff_policy){h->owner,h};
    return true;
}
u64 kwin_ff_policy_import(const struct kwin_ff_policy *s,const char *dll,const char *name,u16 ordinal) {
    if (!live(s) || ordinal || !name || !dll || strcmp(dll,"kernel32.dll")) return 0;
    for (u32 i=0;i<ARRAY_LEN(routes);++i)
        if (!strcmp(name,routes[i].name)) return kwin_invoke_address(routes[i].op);
    return 0;
}
static u32 query(struct kwin_ff_policy *s,u32 pid,const u64 *a) {
    const u32 e=kwin_ffh_self_access(s->handles,a[0],pid,0x400);
    if (e) return e;
    u64 data[2]={0};
    switch ((u32)a[1]) {
    case DEP:
        if (a[3]!=8) return INVALID;
        data[0]=UINT64_C(0x100000001); /* Enabled, Permanent */
        break;
    case DYNAMIC:
        if (a[3]!=4) return INVALID;
        data[0]=1; /* ProhibitDynamicCode, no opt-out */
        break;
    case OPTIONS:
        if (a[3]!=8 && a[3]!=16) return INVALID;
        data[0]=1|(UINT64_C(1)<<36); /* only DEP and mandatory dynamic-code prohibition */
        break;
    default: return UNSUPPORTED;
    }
    return kwin_vm_write(s->owner,a[2],data,a[3])?0:FAULT;
}
static u32 strengthen(const kwin_vm *vm,const u64 *a) {
    const u32 cls=(u32)a[0];
    if (cls!=DEP && cls!=DYNAMIC) return UNSUPPORTED;
    if (a[2]!=(cls==DEP?8u:4u)) return INVALID;
    u64 requested=0;
    if (!kwin_vm_read(vm,&requested,a[1],a[2])) return FAULT;
    if (cls==DEP) {
        /* Only the two defined fields count; the last three bytes pad
         * PROCESS_MITIGATION_DEP_POLICY on Win64. */
        const u8 permanent=(u8)(requested>>32);
        return (u32)requested==1 && permanent<=1?0:DENIED;
    }
    return requested==1?0:DENIED;
}
/* Only the current thread's dynamic-code restriction is represented.
 * The process policy always prohibits dynamic code without AllowThreadOptOut.
 * A valid DWORD zero requests the enforced default. A request to opt out
 * never sets a flag, creates an executable mapping or weakens that policy. */
static u32 thread_info(struct kwin_ff_policy *s,const struct kwin_process *p,const u64 *a) {
    enum { SET_INFO=0x20, ACTIVE_CODE=259, THREAD_DYNAMIC=2 };
    if (a[0]!=UINT64_MAX-1) {
        u32 tid=0,code=0;
        const u32 status=kwin_ffh_thread_query(s->handles,a[0],SET_INFO,&tid,&code);
        if (status) return status;
        const u32 current=p->active?p->active->tid:p->tid;
        if (!current || tid!=current || code!=ACTIVE_CODE) return DENIED;
    }
    if ((u32)a[1]!=THREAD_DYNAMIC) return UNSUPPORTED;
    u32 value;
    if ((u32)a[3]!=sizeof value) return INVALID;
    if (!kwin_vm_read(s->owner,&value,a[2],sizeof value)) return FAULT;
    if (value&~UINT32_C(1)) return INVALID;
    return value?DENIED:0;
}
bool kwin_ff_policy_call(struct kwin_ff_policy *s,struct kwin_process *p,
                          struct kwin_memory *memory,struct regs *r) {
    if (!live(s) || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !kwin_memory_owned_by(memory,p) || kwin_memory_heap_failed(memory) ||
        !r || (r->cs&3)!=3) return false;
    const struct route *fn=find_op(r->rax);
    u64 a[12];
    if (!fn || !kwin_invoke_args(p->vm,r,fn->count,a)) return false;
    u32 error=0;
    if (fn->op==KFPL_HeapSetInformation) {
        if ((u32)a[1]!=1) error=UNSUPPORTED;
        else if (a[0] || a[2] || a[3]) error=INVALID;
        else if (!kwin_memory_heap_harden(memory,p)) return false;
    } else {
        /* A broken invariant is a supervisor failure, not a successful
         * response or a downgrade that the guest could keep running under. */
        if (!kwin_vm_code_locked(s->owner)) return false;
        switch (fn->op) {
        case KFPL_GetProcessMitigationPolicy: error=query(s,p->pid,a); break;
        case KFPL_SetProcessMitigationPolicy: error=strengthen(s->owner,a); break;
        case KFPL_SetThreadInformation: error=thread_info(s,p,a); break;
        default: return false;
        }
    }
    r->rax=!error;
    return !error || kwin_process_write_error(p,error);
}
