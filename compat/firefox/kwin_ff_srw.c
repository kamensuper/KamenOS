/* Exact observed Win64 SRW imports only. See Microsoft Slim Reader/Writer
 * Locks and InitializeSRWLock: SRWLOCK_INIT is zero; an idle, unqueued lock
 * can be forgotten. The guest word is opaque. Never trust it for identity.
 *
 * The KamenOS supervisor serializes all access on one CPU. Only at a
 * scheduler boundary can another guest lane run. No host lock or kernel
 * pointer is stored in this process's memory. This is not an SMP algorithm. */
#include "kwin_ff_srw.h"
#include "kwin_ff_deadline.h"
#include "kwin_enter.h"
#ifdef KWIN_FF_WAIT_SCHEDULER
#include "../threads/kwin_threads.h"
#endif

enum outcome { INVALID, BUSY, GRANTED };
enum library { NT=1, SYNCH=2, KERNEL=4, SYNCH2=8 };
static const struct route {
    const char *symbol;
    u32 op;
    unsigned allowed;
} routes[]={
    {"RtlAcquireSRWLockExclusive",KSRW_AcquireSRWLockExclusive,NT},
    {"RtlAcquireSRWLockShared",KSRW_AcquireSRWLockShared,NT},
    {"RtlReleaseSRWLockExclusive",KSRW_ReleaseSRWLockExclusive,NT},
    {"RtlReleaseSRWLockShared",KSRW_ReleaseSRWLockShared,NT},
    {"AcquireSRWLockExclusive",KSRW_AcquireSRWLockExclusive,KERNEL|SYNCH},
    {"AcquireSRWLockShared",KSRW_AcquireSRWLockShared,SYNCH},
    {"ReleaseSRWLockExclusive",KSRW_ReleaseSRWLockExclusive,KERNEL|SYNCH},
    {"ReleaseSRWLockShared",KSRW_ReleaseSRWLockShared,SYNCH},
    {"TryAcquireSRWLockExclusive",KSRW_TryAcquireSRWLockExclusive,KERNEL|SYNCH},
    {"TryAcquireSRWLockShared",KSRW_TryAcquireSRWLockShared,SYNCH},
    {"InitializeSRWLock",KSRW_InitializeSRWLock,SYNCH},
    {"WaitOnAddress",KSRW_WaitOnAddress,SYNCH2},
    {"WakeByAddressSingle",KSRW_WakeByAddressSingle,SYNCH2},
    {"WakeByAddressAll",KSRW_WakeByAddressAll,SYNCH2},
    {"SleepConditionVariableSRW",KSRW_SleepConditionVariableSRW,KERNEL|SYNCH2},
    {"WakeConditionVariable",KSRW_WakeConditionVariable,KERNEL},
    {"WakeAllConditionVariable",KSRW_WakeAllConditionVariable,KERNEL|SYNCH2},
    {"RtlSleepConditionVariableSRW",KSRW_RtlSleepConditionVariableSRW,NT},
    {"RtlWakeAllConditionVariable",KSRW_WakeAllConditionVariable,NT}
};
bool kwin_ff_srw_op(u64 op) {
    return (op>=KSRW_AcquireSRWLockExclusive && op<=KSRW_InitializeSRWLock) ||
           (op>=KSRW_WaitOnAddress && op<=KSRW_RtlSleepConditionVariableSRW);
}
bool kwin_ff_srw_enable(struct kwin_ff_srw *s,kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(routes);++j) {
        const u32 op=routes[j].op;
        if (!kwin_ff_srw_op(op)) return false;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 bytes[KWIN_THUNK_LEN];
        if (!va || !kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_W) ||
            !kwin_vm_read(vm,bytes,va,sizeof bytes) ||
            memcmp(bytes,expected,sizeof bytes)) return false;
    }
    memset(s,0,sizeof *s);
    s->owner=vm;
    return true;
}
void kwin_ff_srw_release(struct kwin_ff_srw *s) {
    if (s) memset(s,0,sizeof *s);
}
u64 kwin_ff_srw_import(const struct kwin_ff_srw *s,const char *dll,
                       const char *name,u16 ordinal) {
    if (!s || !s->owner || ordinal || !dll || !name) return 0;
    unsigned k=!strcmp(dll,"ntdll.dll") ? NT :
               !strcmp(dll,"kernel32.dll") ? KERNEL :
               !strcmp(dll,"api-ms-win-core-synch-l1-1-0.dll") ? SYNCH :
               !strcmp(dll,"api-ms-win-core-synch-l1-2-0.dll") ? SYNCH2 : 0;
    for (unsigned j=0;j<ARRAY_LEN(routes);++j)
        if ((routes[j].allowed&k) && !strcmp(routes[j].symbol,name))
            return kwin_invoke_address(routes[j].op);
    return 0;
}
static u64 opaque(const struct kwin_ff_srw_row *row) {
    if (row->writer) return 1;
    u64 n=(u64)row->readers[0]+row->readers[1];
    return n ? (n<<4)|1 : 0;
}
static bool store(struct kwin_ff_srw *s,struct kwin_ff_srw_row *slot,
                  const struct kwin_ff_srw_row *next,bool releasing) {
    const u64 word=opaque(next);
    if (releasing) __atomic_thread_fence(__ATOMIC_RELEASE);
    if (!kwin_vm_write(s->owner,next->address,&word,sizeof word)) return false;
    *slot=word ? *next : (struct kwin_ff_srw_row){0};
    if (!releasing) __atomic_thread_fence(__ATOMIC_ACQUIRE);
    return true;
}
/* Read, validate, then commit both representations, or neither. Returning
 * BUSY can only mean a genuine live owner prevented this acquisition. */
static enum outcome transition(struct kwin_ff_srw *s,u64 address,unsigned lane,u32 op) {
    u64 word;
    /* Process-local only. Two view addresses can name the same backing
     * store; a VA-keyed lock must never grant independent alias ownership. */
    if (lane>1 || (address&7) ||
        (address>=KWIN_VM_SEC_BASE && address<KWIN_VM_SEC_END) ||
        !kwin_vm_check(s->owner,address,sizeof word,KWIN_VM_R|KWIN_VM_W) ||
        !kwin_vm_read(s->owner,&word,address,sizeof word)) return INVALID;
    struct kwin_ff_srw_row *held=NULL,*empty=NULL;
    for (unsigned i=0;i<ARRAY_LEN(s->rows);i++) {
        struct kwin_ff_srw_row *row=&s->rows[i];
        if (row->address==address) { held=row; break; }
        if (!row->address && !empty) empty=row;
    }
    if (op==KSRW_InitializeSRWLock) {
        if (held || s->pending[0].address==address || s->pending[1].address==address ||
            s->sleeps[0].lock==address || s->sleeps[1].lock==address)
            return INVALID;
        word=0;
        return kwin_vm_write(s->owner,address,&word,sizeof word) ? GRANTED : INVALID;
    }
    if (word!=(held ? opaque(held) : 0) || (!held && !empty)) return INVALID;
    struct kwin_ff_srw_row next=held ? *held : (struct kwin_ff_srw_row){.address=address};
    bool releasing=false;
    const u8 claimant=(u8)(lane+1);
    switch (op) {
    case KSRW_TryAcquireSRWLockExclusive:
    case KSRW_AcquireSRWLockExclusive:
        if (held) {
            /* An exclusive recursion or shared upgrade cannot make
             * progress on this lane. Try returns false; blocking aborts. */
            if (op==KSRW_AcquireSRWLockExclusive &&
                (next.writer==claimant || next.readers[lane])) return INVALID;
            return BUSY;
        }
        next.writer=claimant;
        break;
    case KSRW_TryAcquireSRWLockShared:
    case KSRW_AcquireSRWLockShared:
        if (next.writer)
            return op==KSRW_AcquireSRWLockShared && next.writer==claimant ? INVALID : BUSY;
        /* Count shared entries per owner so another lane cannot release
         * a reader. Bound nesting; never silently wrap an ownership count. */
        if (next.readers[lane]==UINT16_MAX) return INVALID;
        ++next.readers[lane];
        break;
    case KSRW_ReleaseSRWLockExclusive:
        if (next.writer!=claimant) return INVALID;
        next.writer=0;
        releasing=true;
        break;
    case KSRW_ReleaseSRWLockShared:
        if (!next.readers[lane]) return INVALID;
        --next.readers[lane];
        releasing=true;
        break;
    default: return INVALID;
    }
    return store(s,held ? held : empty,&next,releasing) ? GRANTED : INVALID;
}

#ifdef KWIN_FF_WAIT_SCHEDULER
/* Use the alarm/park primitive without an event handle. The cookie is a
 * supervisor-only lane number, never a guest address. A blocked lane is
 * allowed to resume only after its ownership update has committed. */
static bool retry(void *ctx,u64 cookie,bool *ready,u32 *error) {
    struct kwin_ff_srw *s=ctx;
    if (!s || !s->owner || !s->process || !s->relay || s->process->vm!=s->owner ||
        !s->process->active || !kwin_process_ready(s->process) || cookie<1 ||
        cookie>2 || !ready || !error) return false;
    unsigned lane=(unsigned)cookie-1;
    struct kwin_ff_srw_pending *q=&s->pending[lane];
    if (q->set!=s || !q->address) return false;
    u32 op=q->shared ? KSRW_AcquireSRWLockShared : KSRW_AcquireSRWLockExclusive;
    enum outcome state=transition(s,q->address,lane,op);
    if (state==INVALID) return false;
    *ready=state==GRANTED;
    *error=0;
    if (*ready) *q=(struct kwin_ff_srw_pending){0};
    return true;
}
#endif

/* Address waits and SRW condition variables. The supervisor serializes
 * registration, release, wake selection and reacquisition; a timeout
 * records an outcome, NOT permission to return without the caller's lock.
 * Microsoft synchapi.h WaitOnAddress, SleepConditionVariableSRW. */
static bool cv_ok(struct kwin_ff_srw *s,u64 key) {
    u64 word;
    return !(key&7) && (key<KWIN_VM_SEC_BASE || key>=KWIN_VM_SEC_END) &&
           kwin_vm_check(s->owner,key,8,KWIN_VM_R|KWIN_VM_W) &&
           kwin_vm_read(s->owner,&word,key,8) && !word;
}
static bool expired(struct kwin_ff_srw_sleep *q,u64 now) {
    if (!q->notified && q->timeout!=UINT64_MAX && now-q->start>=q->timeout) q->expired=true;
    return q->expired;
}
static bool signal_waiters(struct kwin_ff_srw *s,struct regs *r,u64 key) {
    const bool cv=r->rax==KSRW_WakeConditionVariable || r->rax==KSRW_WakeAllConditionVariable;
    const bool all=r->rax==KSRW_WakeAllConditionVariable || r->rax==KSRW_WakeByAddressAll;
    if (cv && !cv_ok(s,key)) return false;
    struct kwin_ff_srw_sleep *oldest=NULL;
    const u64 now=time_us();
    __atomic_thread_fence(__ATOMIC_RELEASE);
    for (u32 i=0;i<2;++i) {
        struct kwin_ff_srw_sleep *q=s->sleeps+i;
        if (!q->key || q->key!=key || !!q->lock!=cv || q->notified || expired(q,now)) continue;
        if (all) q->notified=true;
        else if (!oldest || q->order<oldest->order) oldest=q;
    }
    if (oldest) oldest->notified=true;
    r->rax=0;
    return true;
}
struct wait_result { u64 value; u32 error; bool ready,expired; };
static bool poll_sleep(struct kwin_ff_srw *s,u32 lane,struct wait_result *out) {
    if (!s || lane>1 || !s->process || !s->owner || s->process->vm!=s->owner ||
        !kwin_process_ready(s->process)) return false;
    struct kwin_ff_srw_sleep *q=s->sleeps+lane;
    if (!q->key) return false;
    if (!q->notified && !expired(q,time_us())) return true;
    if (q->lock) {
        if (!cv_ok(s,q->key)) return false;
        enum outcome state=transition(s,q->lock,lane,q->shared?KSRW_AcquireSRWLockShared:
                                                              KSRW_AcquireSRWLockExclusive);
        if (state==INVALID) return false;
        if (state==BUSY) return true;
    }
    __atomic_thread_fence(__ATOMIC_ACQUIRE);
    out->ready=true;
    out->expired=q->expired;
    out->value=q->native ? (q->expired?0x102u:0u) : (u64)!q->expired;
    out->error=q->expired && !q->native ? 1460u:0u;
    *q=(struct kwin_ff_srw_sleep){0};
    return true;
}
#ifdef KWIN_FF_WAIT_SCHEDULER
static bool poll_parked(void *ctx,u64 cookie,struct kwin_api_result *result) {
    struct kwin_ff_srw *s=ctx;
    struct wait_result out={0};
    if (!s || !s->relay || !result || cookie<1 || cookie>2 ||
        !poll_sleep(s,(u32)cookie-1,&out)) return false;
    *result=(struct kwin_api_result){out.value,out.error,out.ready,out.expired};
    return true;
}
#endif
static bool reject(struct kwin_process *p,struct regs *r,u32 nt,u32 error) {
    if (r->rax==KSRW_RtlSleepConditionVariableSRW) { r->rax=nt; return true; }
    r->rax=0;
    return kwin_process_write_error(p,error);
}
static bool block(struct kwin_ff_srw *s,struct kwin_process *p,u32 lane,
                  struct regs *r,const u64 *a) {
    const bool cv=r->rax!=KSRW_WaitOnAddress;
    const bool native=r->rax==KSRW_RtlSleepConditionVariableSRW;
    struct kwin_ff_srw_sleep q={.key=a[0],.start=time_us(),.native=native};
    const u32 ms=(u32)a[cv?2:3];
    q.timeout=ms==UINT32_MAX ? UINT64_MAX : (u64)ms*1000;
    if (s->sequence==UINT64_MAX) return false;
    if (!cv) {
        const u64 size=a[2];
        if (size!=1 && size!=2 && size!=4 && size!=8) return reject(p,r,0,87);
        u64 left=0,right=0;
        if (!kwin_vm_read(s->owner,&left,a[0],size) ||
            !kwin_vm_read(s->owner,&right,a[1],size)) return reject(p,r,0,998);
        if (left!=right) { __atomic_thread_fence(__ATOMIC_ACQUIRE); r->rax=1; return true; }
    } else {
        if ((u32)a[3]>1u) return reject(p,r,0xc000000du,87);
        if (!cv_ok(s,q.key) || q.key==a[1]) return false;
        q.lock=a[1];
        q.shared=!!(u32)a[3];
        if (native) {
            q.timeout=UINT64_MAX;
            if (a[2]) {
                u64 due;
                if (!kwin_vm_read(s->owner,&due,a[2],8)) return reject(p,r,0xc0000005u,998);
                if (!kwin_ff_interval(due,q.start,&q.timeout)) return false;
            }
        }
        if (q.shared) for (u32 j=0;j<ARRAY_LEN(s->rows);++j)
            if (s->rows[j].address==q.lock && s->rows[j].readers[lane]!=1) return false;
        if (transition(s,q.lock,lane,q.shared?KSRW_ReleaseSRWLockShared:
                                             KSRW_ReleaseSRWLockExclusive)!=GRANTED) return false;
    }
    q.order=++s->sequence;
    s->sleeps[lane]=q;
    for (;;) {
        struct wait_result out={0};
        if (!poll_sleep(s,lane,&out)) return false;
        if (out.ready) {
            r->rax=out.value;
            return !out.error || kwin_process_write_error(p,out.error);
        }
#ifdef KWIN_FF_WAIT_SCHEDULER
        if (s->relay)
            return kwin_thread_park_api(s->relay,p,lane+1,poll_parked,s);
#endif
        if (!kwin_wait_tick()) return false;
    }
}

bool kwin_ff_srw_call(struct kwin_ff_srw *s,struct kwin_process *p,
                      struct kwin_relay *relay,struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3 || !kwin_ff_srw_op(r->rax) ||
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
    u64 a[12];
    const bool sleep=r->rax==KSRW_SleepConditionVariableSRW ||
                     r->rax==KSRW_RtlSleepConditionVariableSRW || r->rax==KSRW_WaitOnAddress;
    if (s->pending[lane].set || s->sleeps[lane].key || !kwin_invoke_args(p->vm,r,sleep?4:1,a))
        return false;
    s->process=p;
    s->relay=relay;
    u32 op=(u32)r->rax;
    if (op>=KSRW_WaitOnAddress && op<=KSRW_RtlSleepConditionVariableSRW)
        return sleep ? block(s,p,lane,r,a) : signal_waiters(s,r,a[0]);
    enum outcome state=transition(s,a[0],lane,op);
    if (state==INVALID) return false;
    if (op==KSRW_TryAcquireSRWLockExclusive || op==KSRW_TryAcquireSRWLockShared) {
        r->rax=state==GRANTED;
        return true;
    }
    if (state==GRANTED) { r->rax=0; return true; }
#ifdef KWIN_FF_WAIT_SCHEDULER
    if (relay) {
        struct kwin_ff_srw_pending *q=&s->pending[lane];
        *q=(struct kwin_ff_srw_pending){s,a[0],op==KSRW_AcquireSRWLockShared};
        if (kwin_thread_park_event(relay,p,lane+1,time_ms(),UINT32_MAX,retry,s)) return true;
        *q=(struct kwin_ff_srw_pending){0};
    }
#endif
    /* No other runnable thread or a broken relay: abort, never claim a lock. */
    return false;
}

