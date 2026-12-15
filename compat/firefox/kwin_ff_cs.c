/* Exact observed Win64 critical-section imports. See Microsoft "Critical
 * Section Objects" and synchapi.h. The one-CPU policy specifies zero spin.
 * Operations are serialized in the supervisor; the only preemption points
 * are trusted scheduler boundaries. This is not a multiprocessor algorithm.
 *
 * The 40-byte guest record is opaque. Leave the kernel-owned waiting state
 * private; no host address, semaphore, or ownership claim comes from it. */
#include "kwin_ff_cs.h"
#ifdef KWIN_FF_WAIT_SCHEDULER
#include "../threads/kwin_threads.h"
#endif

enum { NO_DEBUG=0x01000000, ERROR_INVALID_ARG=87, ERROR_NO_MEMORY=8 };
enum outcome { INVALID, BUSY, GRANTED, FULL };
enum library { SYNCH=1, KERNEL=2 };
static const struct route {
    const char *symbol;
    u32 op,argc;
    unsigned allowed;
} routes[]={
    {"InitializeCriticalSection",KCS_InitializeCriticalSection,1,SYNCH},
    {"InitializeCriticalSectionAndSpinCount",KCS_InitializeCriticalSectionAndSpinCount,2,SYNCH},
    {"InitializeCriticalSectionEx",KCS_InitializeCriticalSectionEx,3,KERNEL|SYNCH},
    {"EnterCriticalSection",KCS_EnterCriticalSection,1,KERNEL|SYNCH},
    {"TryEnterCriticalSection",KCS_TryEnterCriticalSection,1,SYNCH},
    {"LeaveCriticalSection",KCS_LeaveCriticalSection,1,KERNEL|SYNCH},
    {"DeleteCriticalSection",KCS_DeleteCriticalSection,1,KERNEL}
};
struct guest_cs {
    u64 debug;
    u32 lock_count,recursion;
    u64 tid,semaphore,spin;
};
_Static_assert(sizeof(struct guest_cs)==40,"Win64 critical section footprint");
_Static_assert(ARRAY_LEN(routes)==KCS_DeleteCriticalSection-KCS_InitializeCriticalSection+1,
               "one row per opcode");
bool kwin_ff_cs_op(u64 op) {
    return op>=KCS_InitializeCriticalSection && op<=KCS_DeleteCriticalSection;
}
bool kwin_ff_cs_enable(struct kwin_ff_cs *s,kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    for (unsigned j=0;j<ARRAY_LEN(routes);j++) {
        const u32 op=routes[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (op!=KCS_InitializeCriticalSection+j || !va ||
            !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) ||
            !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    memset(s,0,sizeof *s);
    s->owner=vm;
    return true;
}
void kwin_ff_cs_release(struct kwin_ff_cs *s) {
    if (s) memset(s,0,sizeof *s);
}
u64 kwin_ff_cs_import(const struct kwin_ff_cs *s,const char *dll,
                      const char *name,u16 ordinal) {
    if (!s || !s->owner || ordinal || !dll || !name) return 0;
    unsigned k=!strcmp(dll,"kernel32.dll") ? KERNEL :
               !strcmp(dll,"api-ms-win-core-synch-l1-1-0.dll") ? SYNCH : 0;
    for (unsigned j=0;j<ARRAY_LEN(routes);++j)
        if ((routes[j].allowed&k) && !strcmp(routes[j].symbol,name))
            return kwin_invoke_address(routes[j].op);
    return 0;
}
static struct guest_cs encode(const struct kwin_ff_cs *s,const struct kwin_ff_cs_row *row) {
    struct guest_cs word={0};
    word.debug=row->no_debug ? UINT64_MAX : 0;
    word.lock_count=row->depth ? UINT32_MAX-1u : UINT32_MAX;
    word.recursion=row->depth;
    if (row->owner) word.tid=(u64)s->process->tid+row->owner-1u;
    return word;
}
static bool valid(const struct kwin_ff_cs *s,u64 address) {
    /* Reject every alias-capable pagefile view, including records
     * beginning just before the reserved pool and straddling it. */
    return !(address&7) &&
        (address>=KWIN_VM_SEC_END || address<=KWIN_VM_SEC_BASE-sizeof(struct guest_cs)) &&
        kwin_vm_check(s->owner,address,sizeof(struct guest_cs),KWIN_VM_R|KWIN_VM_W);
}
static enum outcome transition(struct kwin_ff_cs *s,u64 address,unsigned lane,u32 op,u32 flags) {
    if (lane>1 || !valid(s,address)) return INVALID;
    struct kwin_ff_cs_row *row=NULL,*empty=NULL;
    for (u32 j=0;j<KWIN_FF_CS_CAP;j++) {
        struct kwin_ff_cs_row *it=&s->rows[j];
        if (!it->address) {
            if (!empty) empty=it;
            continue;
        }
        if (it->address==address) { row=it; break; }
        /* Distinct virtual addresses cannot alias outside the shared pool,
         * but partially overlapping structures are still invalid. */
        const u64 distance=it->address>address ? it->address-address : address-it->address;
        if (distance<sizeof(struct guest_cs)) return INVALID;
    }
    if (op<=KCS_InitializeCriticalSectionEx) {
        if (row) return INVALID;
        if (!empty) return FULL;
        const struct kwin_ff_cs_row fresh={.address=address,.no_debug=(flags&NO_DEBUG)!=0};
        const struct guest_cs initial=encode(s,&fresh);
        if (!kwin_vm_write(s->owner,address,&initial,sizeof initial)) return INVALID;
        *empty=fresh;
        return GRANTED;
    }
    if (!row) return INVALID;
    const struct guest_cs expected=encode(s,row);
    struct guest_cs user;
    if (!kwin_vm_read(s->owner,&user,address,sizeof user) ||
        memcmp(&user,&expected,sizeof user)) return INVALID;
    const u8 id=(u8)(lane+1);
    struct kwin_ff_cs_row next=*row;
    if (op==KCS_DeleteCriticalSection) {
        if (next.depth || s->pending[0]==address || s->pending[1]==address) return INVALID;
        const struct guest_cs blank={0};
        if (!kwin_vm_write(s->owner,address,&blank,sizeof blank)) return INVALID;
        *row=(struct kwin_ff_cs_row){0};
        return GRANTED;
    }
    if (op==KCS_LeaveCriticalSection) {
        if (next.owner!=id || !next.depth) return INVALID;
        if (!--next.depth) next.owner=0;
        __atomic_thread_fence(__ATOMIC_RELEASE);
    } else if (op==KCS_EnterCriticalSection || op==KCS_TryEnterCriticalSection) {
        if (next.owner && next.owner!=id) return BUSY;
        if (next.depth>=INT32_MAX) return INVALID;
        ++next.depth;
        next.owner=id;
    } else return INVALID;
    const struct guest_cs encoded=encode(s,&next);
    if (!kwin_vm_write(s->owner,address,&encoded,sizeof encoded)) return INVALID;
    *row=next;
    if (op!=KCS_LeaveCriticalSection) __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return GRANTED;
}
#ifdef KWIN_FF_WAIT_SCHEDULER
/* Parked lanes are resumed only after the lock is actually committed.
 * A recursive owner's partial leave is not a handoff. */
static bool retry(void *ctx,u64 cookie,bool *ready,u32 *error) {
    struct kwin_ff_cs *s=ctx;
    if (!s || !s->owner || !s->process || !s->relay || s->process->vm!=s->owner ||
        !s->process->active || !kwin_process_ready(s->process) || cookie<1 ||
        cookie>2 || !ready || !error) return false;
    unsigned lane=(unsigned)cookie-1;
    if (!s->pending[lane]) return false;
    enum outcome state=transition(s,s->pending[lane],lane,KCS_EnterCriticalSection,0);
    if (state!=GRANTED && state!=BUSY) return false;
    *ready=state==GRANTED;
    *error=0;
    if (*ready) s->pending[lane]=0;
    return true;
}
#endif
bool kwin_ff_cs_call(struct kwin_ff_cs *s,struct kwin_process *p,
                     struct kwin_relay *relay,struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3 || !kwin_ff_cs_op(r->rax) ||
        (s->process && (s->process!=p || s->relay!=relay))) return false;
    unsigned lane=0;
    if (relay || p->active) {
#ifdef KWIN_FF_WAIT_SCHEDULER
        if (!kwin_thread_is_running(relay,p) || p->tid==UINT32_MAX ||
            (p->active->tid!=p->tid && p->active->tid!=p->tid+1)) return false;
        lane=(unsigned)(p->active->tid-p->tid);
#else
        return false;
#endif
    }
    const u32 op=(u32)r->rax;
    const struct route *fn=&routes[op-KCS_InitializeCriticalSection];
    u64 a[12];
    if (s->pending[lane] || !kwin_invoke_args(p->vm,r,fn->argc,a)) return false;
    s->process=p;
    s->relay=relay;
    /* Single-processor Windows policy ignores dwSpinCount. Do not mask
     * unrecognized flags into a supposedly successful initialization. */
    const u32 flags=op==KCS_InitializeCriticalSectionEx ? (u32)a[2] : 0;
    if (flags&~(u32)NO_DEBUG) {
        r->rax=0;
        return kwin_process_write_error(p,ERROR_INVALID_ARG);
    }
    const bool init_bool=op==KCS_InitializeCriticalSectionEx ||
                         op==KCS_InitializeCriticalSectionAndSpinCount;
    enum outcome state=transition(s,a[0],lane,op,flags);
    if (state==INVALID) return false;
    if (state==FULL) {
        if (!init_bool) return false;
        r->rax=0;
        return kwin_process_write_error(p,ERROR_NO_MEMORY);
    }
    if (op==KCS_TryEnterCriticalSection || init_bool) {
        r->rax=state==GRANTED;
        return true;
    }
    if (state==GRANTED) { r->rax=0; return true; }
#ifdef KWIN_FF_WAIT_SCHEDULER
    if (relay && op==KCS_EnterCriticalSection) {
        s->pending[lane]=a[0];
        if (kwin_thread_park_event(relay,p,lane+1,time_ms(),UINT32_MAX,retry,s)) return true;
        s->pending[lane]=0;
    }
#endif
    return false;
}

