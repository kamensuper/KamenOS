/* One CPU, one admitted Win64 callback worker. The scheduler is the only
 * way to deliver an outstanding callback. No callback runs here or on
 * behalf of a process whose relay, ownership, or target check is absent. */
#include "kwin_ff_pool.h"
#include "kwin_ff_deadline.h"
#include "kwin_crtbytes.h"
#include "../dll/kwin_dll.h"
#include "../threads/kwin_threads.h"
#ifndef KWIN_FF_WAIT_SCHEDULER
#error This provider requires the real two-lane wait scheduler.
#endif

enum { WORK=1,TIMER=2,WAIT=3,REGISTERED=4, TIMEOUT=258,SYNCHRONIZE=0x100000,
       ONCE=8,IO_UNUSED=1,MODIFY_EVENT=2,IO_PENDING=997,NO_ACCESS=998,WOULD_DEADLOCK=1131,
       INVALID_HANDLE=6,
       NO_MEMORY=8,NOT_SUPPORTED=50,INVALID=87 };
#define ROW(name,id,n) {#name,"kernel32.dll",id,n},
static const struct kcrt_contract ops[]={ KWIN_FF_POOL_APIS(ROW) };
#undef ROW

/* Opaque, non-dereferenceable guest identifiers, independent of NT handle
 * values. Never recycle across VMs or turn one into a supervisor pointer.
 * All operations are serialized by the one-CPU Win64 boundary. */
static u64 serial;
static u64 token(void) {
    if (serial>=UINT64_C(0xfffffffff)) return 0;
    return UINT64_C(0x5ba000000000)+(++serial<<4);
}
static bool enabled(const struct kwin_ff_pool *s) {
    return s && s->owner && !s->failed && s->handles && s->handles->owner==s->owner &&
        s->reg && !s->reg->failed && s->count<=KFPOOL_PENDING;
}
static bool bound(const struct kwin_ff_pool *s) {
    return enabled(s) && s->reg->linked && s->reg->count<=KWIN_DLL_MAX_MODULES &&
        s->relay && s->approved && s->guard && kwin_vm_cr3(s->owner);
}
static bool running(const struct kwin_ff_pool *s,const struct kwin_process *p,bool worker) {
    if (!bound(s) || !p || p->vm!=s->owner || !p->active || !kwin_process_ready(p) ||
        !kwin_thread_is_running(s->relay,p) || p->tid==UINT32_MAX) return false;
    const struct kwin_thread_view *t=p->active;
    if (t->tid==p->tid) return !worker && t->teb==p->layout.teb;
    return t->tid==p->tid+1 && t->teb==KWIN_WORKER_TEB;
}
static bool target(const struct kwin_ff_pool *s,u64 fn) {
    return fn && kwin_vm_check(s->owner,fn,1,KWIN_VM_R|KWIN_VM_X) &&
        !kwin_vm_check(s->owner,fn,1,KWIN_VM_W) && s->approved(s->guard,s->owner,fn);
}
bool kwin_ff_pool_enable(struct kwin_ff_pool *s,struct kwin_ff_handles *handles,
                           struct kwin_dll_registry *reg) {
    if (!s || s->owner || s->relay || s->approved || !handles || !handles->owner ||
        kwin_vm_cr3(handles->owner) || !reg || reg->failed) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(handles->owner,ops[j].op)) return false;
    memset(s,0,sizeof *s);
    s->owner=handles->owner;
    s->handles=handles;
    s->reg=reg;
    return true;
}
bool kwin_ff_pool_prepare(struct kwin_ff_pool *s,struct kwin_relay *relay) {
    if (!enabled(s) || kwin_vm_cr3(s->owner) || !relay || s->relay || s->approved) return false;
    s->relay=relay;
    return true;
}
bool kwin_ff_pool_bind(struct kwin_ff_pool *s,kwin_ff_pool_approved approved,void *guard) {
    if (!enabled(s) || !kwin_vm_cr3(s->owner) || !s->reg->linked ||
        s->reg->count>KWIN_DLL_MAX_MODULES || !s->relay || !approved || !guard ||
        s->approved || s->guard) return false;
    s->approved=approved;
    s->guard=guard;
    return true;
}
bool kwin_ff_pool_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_ff_pool_import(const struct kwin_ff_pool *s,const char *dll,const char *name,u16 ordinal) {
    /* Preseal lookup is for the linker. Postseal dynamic lookup is never
     * allowed in the absence of the attached worker and target guard. */
    if (!enabled(s) || (kwin_vm_cr3(s->owner) && !bound(s))) return 0;
    return kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal);
}
static struct kwin_ff_pool_object *lookup(struct kwin_ff_pool *s,u64 key) {
    if (key) for (u32 j=0;j<KFPOOL_CAP;j++) if (s->records[j].token==key) return &s->records[j];
    return NULL;
}
static void retire(struct kwin_ff_pool_object *o) {
    if (o->closing && !o->executing && !o->pending && !o->draining)
        *o=(struct kwin_ff_pool_object){0};
}
bool kwin_ff_pool_drained(const struct kwin_ff_pool *s) {
    if (!bound(s) || s->count || s->executing || s->instance || s->drain || s->release) return false;
    for (u32 j=0;j<KFPOOL_CAP;j++) if (s->records[j].token) return false;
    return true;
}
static bool error(struct kwin_process *p,struct regs *r,u32 reason) {
    r->rax=0;
    return kwin_process_write_error(p,reason);
}
static bool create(struct kwin_ff_pool *s,struct kwin_process *p,struct regs *r,const u64 *a,u8 kind) {
    /* Default environment only; do not silently discard a custom pool,
     * cleanup group, race DLL, callback priority, or activation context. */
    if (a[2]) return error(p,r,NOT_SUPPORTED);
    if (!target(s,a[0])) return error(p,r,INVALID);
    for (u32 i=0;i<KFPOOL_CAP;i++) if (!s->records[i].token) {
        const u64 id=token();
        if (!id) break;
        s->records[i]=(struct kwin_ff_pool_object){.token=id,.fn=a[0],.context=a[1],.kind=kind};
        r->rax=id;
        return true;
    }
    return error(p,r,NO_MEMORY);
}
static bool enqueue(struct kwin_ff_pool *s,struct kwin_ff_pool_object *o,u32 result) {
    if (!o->token || o->closing || s->count>=KFPOOL_PENDING || o->pending>=KFPOOL_PENDING) return false;
    s->pending[s->count++]=(struct kwin_ff_pool_entry){o->token,result};
    o->pending++;
    return true;
}
static void cancel(struct kwin_ff_pool *s,struct kwin_ff_pool_object *o) {
    u32 dest=0;
    for (u32 j=0;j<s->count;j++) if (s->pending[j].token!=o->token) s->pending[dest++]=s->pending[j];
    while (s->count>dest) s->pending[--s->count]=(struct kwin_ff_pool_entry){0};
    o->pending=0;
}
static bool deadline(const struct kwin_ff_pool *s,u64 address,u64 now,u64 *out) {
    u64 stamp,delay;
    if (!kwin_vm_read(s->owner,&stamp,address,sizeof stamp) ||
        !kwin_ff_interval(stamp,now,&delay) || delay>UINT64_MAX-now) return false;
    *out=now+delay;
    return true;
}
/* Record due timer callbacks before replacing or disarming a timer.
 * The current service window always picks the earliest legal instant.
 * Preserve periodic phase. An overfull queue is a hard capacity stop,
 * never a bogus success or an unbounded wait on the supervisor stack. */
static bool expire(struct kwin_ff_pool *s,u64 now) {
    for (;;) {
        struct kwin_ff_pool_object *next=NULL;
        for (u32 j=0;j<KFPOOL_CAP;j++) {
            struct kwin_ff_pool_object *o=s->records+j;
            if (o->kind==TIMER && o->armed && o->due_us<=now && (!next || o->due_us<next->due_us))
                next=o;
        }
        if (!next) return true;
        if (!enqueue(s,next,0)) return false;
        if (!next->period_us) next->armed=false;
        else {
            if (next->period_us>UINT64_MAX-next->due_us) return false;
            next->due_us+=next->period_us;
        }
    }
}
static bool timer_set(struct kwin_ff_pool *s,struct kwin_ff_pool_object *o,const u64 *a,u64 now) {
    u64 due=0;
    if (a[1] && !deadline(s,a[1],now,&due)) return false;
    o->armed=a[1]!=0;
    o->due_us=due;
    o->period_us=o->armed?(u64)(u32)a[2]*1000:0;
    return true;
}
static bool waitable(struct kwin_ff_pool *s,u64 h,struct kwin_ffh_object **result) {
    if (kwin_ffh_sync_access(s->handles,h,SYNCHRONIZE,0,result) || !*result) return false;
    /* A pool wait cannot own a mutex on behalf of its caller. */
    switch ((*result)->type) {
    case KFFH_EVENT: case KFFH_TIMER: case KFFH_SEMAPHORE:
    case KFFH_THREAD: case KFFH_PROCESS: case KFFH_JOB: return true;
    default: return false;
    }
}
static bool wait_set(struct kwin_ff_pool *s,struct kwin_ff_pool_object *o,const u64 *a,u64 now) {
    u64 due=UINT64_MAX;
    struct kwin_ffh_object *v;
    if (a[1] && (!waitable(s,a[1],&v) || (a[2] && !deadline(s,a[2],now,&due)))) return false;
    o->armed=a[1]!=0;
    o->handle=a[1];
    o->due_us=due;
    return true;
}
/* Inspection is non-consuming. Only the worker's validated next() can
 * take the signal. Expired timeouts never clear an unsignaled object. */
static bool wait_probe(struct kwin_ff_pool *s,struct kwin_ff_pool_object *o,u64 now,
                       bool take,bool *ready,u32 *result) {
    struct kwin_ffh_object *v;
    if (!waitable(s,o->handle,&v)) return false;
    const bool due=v->type==KFFH_TIMER && v->armed && now>=v->due_us;
    const bool signal=v->type==KFFH_SEMAPHORE ? v->count!=0 :
        (v->type==KFFH_JOB ? false : v->type==KFFH_PROCESS ? v->manual && v->signaled :
         v->signaled || due);
    *ready=signal || o->due_us<=now;
    *result=signal?0:TIMEOUT;
    if (!take || !signal) return true;
    if (v->type==KFFH_SEMAPHORE) --v->count;
    else {
        if (due) {
            v->signaled=true;
            if (!v->period_us) v->armed=false;
            else {
                const u64 step=v->period_us-(now-v->due_us)%v->period_us;
                if (step>UINT64_MAX-now) v->armed=false;
                else v->due_us=now+step;
            }
        }
        if (!v->manual && v->type!=KFFH_THREAD) v->signaled=false;
    }
    return true;
}
bool kwin_ff_pool_ready(struct kwin_ff_pool *s,bool *ready) {
    if (!ready || !bound(s)) return false;
    const u64 now=time_us();
    *ready=s->count!=0;
    for (u32 j=0;j<KFPOOL_CAP && !*ready;j++) {
        struct kwin_ff_pool_object *o=s->records+j;
        if (!o->armed) continue;
        if (o->kind==TIMER) *ready=now>=o->due_us;
        else if (o->kind==WAIT || o->kind==REGISTERED) {
            u32 result;
            if (!wait_probe(s,o,now,false,ready,&result)) return false;
        } else return false;
    }
    return true;
}
/* Wait only for callbacks outstanding at the time of this request.
 * Subsequent periodic ticks cannot starve this waiter. */
static bool poll_drain(void *ctx,u64 key,struct kwin_api_result *result) {
    struct kwin_ff_pool *s=ctx;
    if (!result || !bound(s) || !key || s->drain!=key) return false;
    struct kwin_ff_pool_object *o=lookup(s,key);
    if (!o || !o->draining) return false;
    *result=(struct kwin_api_result){.ready=!o->awaiting,.value=o->kind==REGISTERED?1u:0u};
    if (result->ready) {
        s->drain=0;
        o->draining=false;
        retire(o);
    }
    return true;
}
static bool timer_drain(struct kwin_ff_pool *s,struct kwin_process *p,
                        struct kwin_ff_pool_object *o,bool cancel_pending) {
    if (o->draining || s->drain) return false;
    if (cancel_pending) cancel(s,o);
    if (!o->pending && !o->executing) return true;
    /* There is exactly one worker; blocking it here could deadlock the
     * pool. No fabricated completion from an unexecuted callback. */
    if (p->active->tid!=p->tid || !kwin_thread_park_api(s->relay,p,o->token,poll_drain,s)) return false;
    o->awaiting=o->pending+(o->executing?1u:0u);
    o->draining=true;
    s->drain=o->token;
    return true;
}
/* RegisterWaitForSingleObject returns an opaque wait registration, NOT
 * a kernel handle. The register output is checked before a handle is
 * minted. No signal is consumed on a malformed registration or query. */
static bool register_wait(struct kwin_ff_pool *s,struct kwin_process *p,struct regs *r,
                          const u64 *a,u64 now) {
    const u32 timeout=(u32)a[4],flags=(u32)a[5];
    if (flags&~(u32)(ONCE|IO_UNUSED)) return error(p,r,NOT_SUPPORTED);
    if (!kwin_vm_check(p->vm,a[0],8,KWIN_VM_W)) return error(p,r,NO_ACCESS);
    if (!target(s,a[2])) return error(p,r,INVALID);
    struct kwin_ffh_object *v=NULL;
    const u32 e=kwin_ffh_sync_access(s->handles,a[1],SYNCHRONIZE,0,&v);
    if (e) return error(p,r,e);
    /* Mutex waits would require an unsupported threadpool exception.
     * Reject them; never acquire the mutex in a supervisor callback. */
    if (!waitable(s,a[1],&v)) return false;
    const u64 delta=timeout==UINT32_MAX?UINT64_MAX:(u64)timeout*1000;
    if (delta!=UINT64_MAX && delta>UINT64_MAX-now) return error(p,r,INVALID);
    for (u32 j=0;j<KFPOOL_CAP;j++) if (!s->records[j].token) {
        const u64 key=token();
        if (!key) break;
        if (!kwin_vm_write(p->vm,a[0],&key,8)) return false;
        s->records[j]=(struct kwin_ff_pool_object){.token=key,.fn=a[2],.context=a[3],
            .handle=a[1],.kind=REGISTERED,.armed=true,.repeat=!(flags&ONCE),
            .period_us=delta,.due_us=delta==UINT64_MAX?UINT64_MAX:now+delta};
        r->rax=1;
        return true;
    }
    return error(p,r,NO_MEMORY);
}
static bool unregister_wait(struct kwin_ff_pool *s,struct kwin_process *p,struct regs *r,
                            u64 registration,u64 event) {
    struct kwin_ff_pool_object *o=lookup(s,registration);
    if (!o || o->kind!=REGISTERED || o->closing) return error(p,r,INVALID_HANDLE);
    const bool outstanding=o->pending || o->executing;
    const bool blocking=event==UINT64_MAX;
    struct kwin_ffh_object *v=NULL;
    if (event && !blocking) {
        const u32 e=kwin_ffh_sync_access(s->handles,event,MODIFY_EVENT,KFFH_EVENT,&v);
        if (e) return error(p,r,e);
        if (!v) return false;
    }
    if (blocking && outstanding) {
        /* A callback may unregister itself asynchronously, never wait
         * for itself or for work requiring this sole worker to return. */
        if (p->active->tid!=p->tid) return error(p,r,WOULD_DEADLOCK);
        if (!timer_drain(s,p,o,false)) return false;
    }
    o->armed=false;
    o->closing=true;
    if (outstanding && !blocking) {
        o->notify=event;
        /* Registration is retired, not still eligible for resubmission.
         * Its already queued callbacks outlive this asynchronous call. */
        return error(p,r,IO_PENDING);
    }
    if (v) v->signaled=true;
    retire(o);
    r->rax=1;
    return true;
}
static struct kwin_dll_module *module(struct kwin_ff_pool *s,u64 base) {
    if (!base) return NULL;
    for (u32 j=0;j<s->reg->count;j++) {
        struct kwin_dll_module *m=s->reg->modules+j;
        if (m->base==base && m->kind!=KWIN_DLL_MAIN && (m->pinned || m->refs)) return m;
    }
    return NULL;
}
static bool service(struct kwin_ff_pool *s,struct kwin_process *p,struct regs *r,const u64 *a,u32 op,u64 now) {
    switch (op) {
    case KFPOOL_RegisterWaitForSingleObject: return register_wait(s,p,r,a,now);
    case KFPOOL_UnregisterWaitEx: return unregister_wait(s,p,r,a[0],a[1]);
    case KFPOOL_CreateThreadpoolWork: return create(s,p,r,a,WORK);
    case KFPOOL_CreateThreadpoolTimer: return create(s,p,r,a,TIMER);
    case KFPOOL_CreateThreadpoolWait: return create(s,p,r,a,WAIT);
    case KFPOOL_FreeLibraryWhenCallbackReturns: {
        const struct kwin_ff_pool_object *active=lookup(s,s->executing);
        if (!active || active->kind==REGISTERED || p->active->tid!=p->tid+1 || !s->instance || a[0]!=s->instance ||
            s->release || !module(s,a[1])) return false;
        s->release=a[1];
        return true;
    }
    default: break;
    }
    struct kwin_ff_pool_object *o=lookup(s,a[0]);
    if (!o || o->closing) return false;
    switch (op) {
    case KFPOOL_SubmitThreadpoolWork: return o->kind==WORK && enqueue(s,o,0);
    case KFPOOL_SetThreadpoolTimer: return o->kind==TIMER && timer_set(s,o,a,now);
    case KFPOOL_SetThreadpoolWait: return o->kind==WAIT && wait_set(s,o,a,now);
    case KFPOOL_WaitForThreadpoolTimerCallbacks:
        return o->kind==TIMER && timer_drain(s,p,o,(u32)a[1]!=0);
    case KFPOOL_CloseThreadpoolWork: if (o->kind!=WORK) return false; break;
    case KFPOOL_CloseThreadpoolTimer: if (o->kind!=TIMER) return false; break;
    case KFPOOL_CloseThreadpoolWait: if (o->kind!=WAIT) return false; break;
    default: return false;
    }
    o->closing=true;
    o->armed=false;
    retire(o);
    return true;
}
bool kwin_ff_pool_call(struct kwin_ff_pool *s,struct kwin_process *p,struct regs *r) {
    if (!running(s,p,false) || !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12];
    if (!e || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    const u64 now=time_us();
    r->rax=0;
    if (!expire(s,now) || !service(s,p,r,a,e->op,now)) {
        s->failed=true;
        return false;
    }
    return true;
}
bool kwin_ff_pool_next(struct kwin_ff_pool *s,struct kwin_process *p,struct kwin_ff_pool_job *job) {
    if (!job || !running(s,p,true) || s->executing || s->instance || s->release) return false;
    *job=(struct kwin_ff_pool_job){0};
    const u64 now=time_us();
    if (!expire(s,now)) { s->failed=true; return false; }
    for (u32 j=0;j<KFPOOL_CAP && s->count<KFPOOL_PENDING;j++) {
        struct kwin_ff_pool_object *o=s->records+j;
        if ((o->kind!=WAIT && o->kind!=REGISTERED) || !o->armed) continue;
        bool ready;
        u32 result;
        if (!target(s,o->fn) || !wait_probe(s,o,now,true,&ready,&result)) {
            s->failed=true;
            return false;
        }
        if (!ready) continue;
        if (!enqueue(s,o,result)) { s->failed=true; return false; }
        o->armed=o->kind==REGISTERED && o->repeat;
        if (o->armed && o->period_us!=UINT64_MAX) {
            if (o->period_us>UINT64_MAX-now) { s->failed=true; return false; }
            o->due_us=now+o->period_us;
        }
    }
    if (!s->count) return true;
    const struct kwin_ff_pool_entry head=s->pending[0];
    struct kwin_ff_pool_object *o=lookup(s,head.token);
    if (!o || !o->pending || o->executing || !target(s,o->fn) || s->cookie==UINT64_MAX)
        return false;
    const u64 instance=token();
    if (!instance) return false;
    for (u32 j=1;j<s->count;j++) s->pending[j-1]=s->pending[j];
    s->pending[--s->count]=(struct kwin_ff_pool_entry){0};
    --o->pending;
    o->executing=true;
    s->executing=o->token;
    s->instance=instance;
    *job=(struct kwin_ff_pool_job){.fn=o->fn,.args={instance,o->context,o->token,head.result},
        .cookie=++s->cookie,.argc=o->kind==WAIT?4u:3u};
    if (o->kind==REGISTERED) {
        job->argc=2;
        job->args[0]=o->context;
        job->args[1]=head.result==TIMEOUT?1:0;
        job->args[2]=job->args[3]=0;
    }
    return true;
}
bool kwin_ff_pool_complete(struct kwin_ff_pool *s,struct kwin_process *p,u64 cookie) {
    if (!running(s,p,true) || !s->instance || !s->executing || !cookie || cookie!=s->cookie)
        return false;
    struct kwin_ff_pool_object *o=lookup(s,s->executing);
    if (!o || !o->executing || !target(s,o->fn)) return false;
    struct kwin_ffh_object *completion=NULL;
    if (o->notify && !o->pending &&
        (kwin_ffh_sync_access(s->handles,o->notify,MODIFY_EVENT,KFFH_EVENT,&completion) ||
         !completion)) return false;
    if (s->release) {
        struct kwin_dll_module *m=module(s,s->release);
        if (!m) return false;
        /* Same lifetime as OP_FreeLibrary. A static dependency stays
         * mapped until process teardown, independent of dynamic refs. */
        if (m->refs) --m->refs;
    }
    if (completion) completion->signaled=true;
    if (o->awaiting) --o->awaiting;
    o->executing=false;
    s->executing=s->instance=s->release=0;
    retire(o);
    return true;
}
