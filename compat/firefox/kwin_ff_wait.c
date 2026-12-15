/* Private Win64 waitable objects. Interruptible single-CPU supervisor,
 * no readiness fabricated when the outer VM execution budget is exhausted.
 * See Microsoft synchapi.h and "Synchronization Object Security and Access
 * Rights". APC delivery, named objects and explicit DACLs are not simulated. */
#include "kwin_ff_wait.h"
#include "kwin_enter.h"
#include "kwin_ff_deadline.h"
#ifdef KWIN_FF_WAIT_SCHEDULER
#include "../threads/kwin_threads.h"
#endif

enum { TIMED_OUT=258, KERNEL=1, SYNCH1=2, SYNCH2=4,
       DENIED=5, BAD_HANDLE=6, NOT_SUPPORTED=50, INVALID=87, NOT_OWNER=288,
       NO_ACCESS=998, SYNCHRONIZE=0x100000, TIMER_MODIFY=2 };
static const struct route { const char *name; u32 op,argc,libs; } routes[]={
    {"WaitForSingleObject",KWIN_FF_WAIT_OP,2,KERNEL|SYNCH1},
    {"CreateWaitableTimerExA",KFWS_CreateWaitableTimerExA,4,KERNEL},
    {"SetWaitableTimerEx",KFWS_SetWaitableTimerEx,7,SYNCH1},
    {"CreateMutexW",KFWS_CreateMutexW,3,KERNEL},
    {"ReleaseMutex",KFWS_ReleaseMutex,1,KERNEL},
    {"CreateSemaphoreExW",KFWS_CreateSemaphoreExW,6,KERNEL},
    {"CreateEventExW",KFWS_CreateEventExW,4,KERNEL},
    {"WaitForSingleObjectEx",KFWS_WaitForSingleObjectEx,3,KERNEL},
    {"Sleep",KFWS_Sleep,1,KERNEL|SYNCH2},
    {"CreateIoCompletionPort",KFWS_CreateIoCompletionPort,4,KERNEL},
    {"PostQueuedCompletionStatus",KFWS_PostQueuedCompletionStatus,4,KERNEL},
    {"GetQueuedCompletionStatus",KFWS_GetQueuedCompletionStatus,5,KERNEL},
    {"GetExitCodeThread",KFWS_GetExitCodeThread,2,KERNEL},
    {"SwitchToThread",KFWS_SwitchToThread,0,KERNEL}
};
static const struct route *find_op(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(routes);++j) if (op==routes[j].op) return routes+j;
    return NULL;
}
bool kwin_ff_wait_op(u64 op) { return find_op(op)!=NULL; }
static bool active(const struct kwin_ff_wait *w) {
    return w && w->owner && w->handles && w->handles->owner==w->owner;
}
bool kwin_ff_wait_enable(struct kwin_ff_wait *w,struct kwin_ff_handles *handles) {
    if (!w || w->owner || w->handles || !handles || !handles->owner ||
        kwin_vm_cr3(handles->owner)) return false;
    for (u32 j=0;j<ARRAY_LEN(routes);++j) {
        const u32 op=routes[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 bytes[KWIN_THUNK_LEN];
        if (!va || find_op(op)!=routes+j ||
            !kwin_vm_check(handles->owner,va,sizeof bytes,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(handles->owner,va,sizeof bytes,KWIN_VM_W) ||
            !kwin_vm_read(handles->owner,bytes,va,sizeof bytes) ||
            memcmp(bytes,expected,sizeof bytes)) return false;
    }
    *w=(struct kwin_ff_wait){.owner=handles->owner,.handles=handles};
    return true;
}
u64 kwin_ff_wait_import(const struct kwin_ff_wait *w,const char *dll,
                        const char *name,u16 ordinal) {
    if (!active(w) || !name || !dll || ordinal) return 0;
    u32 bit=!strcmp(dll,"kernel32.dll") ? KERNEL :
            !strcmp(dll,"api-ms-win-core-synch-l1-1-0.dll") ? SYNCH1 :
            !strcmp(dll,"api-ms-win-core-synch-l1-2-0.dll") ? SYNCH2 : 0;
    for (u32 j=0;j<ARRAY_LEN(routes);++j)
        if ((routes[j].libs&bit) && !strcmp(routes[j].name,name))
            return kwin_invoke_address(routes[j].op);
    return 0;
}
static bool fail(struct kwin_process *p,struct regs *r,u32 value,u32 code) {
    r->rax=value;
    return kwin_process_write_error(p,code);
}
static u32 thread_id(const struct kwin_process *p) {
    return p->active ? p->active->tid : p->tid;
}
static bool create(struct kwin_ff_wait *w,struct kwin_process *p,struct regs *r,const u64 *a) {
    struct kwin_ffh_object spec={0};
    u32 rights=(u32)a[3];
    if (a[0]) return fail(p,r,0,NOT_SUPPORTED);
    switch (r->rax) {
    case KFWS_CreateWaitableTimerExA:
    case KFWS_CreateEventExW: {
        const bool timer=r->rax==KFWS_CreateWaitableTimerExA;
        const u32 flags=(u32)a[2];
        if (a[1]) return fail(p,r,0,NOT_SUPPORTED);
        if (flags&~3u) return fail(p,r,0,INVALID);
        /* No high-resolution kernel deadline programming is available. */
        if (timer && (flags&2)) return fail(p,r,0,NOT_SUPPORTED);
        spec.type=timer?KFFH_TIMER:KFFH_EVENT;
        spec.manual=!!(flags&1);
        spec.signaled=!!(flags&2);
        break;
    }
    case KFWS_CreateMutexW:
        if (a[2]) return fail(p,r,0,NOT_SUPPORTED);
        spec.type=KFFH_MUTEX;
        if ((u32)a[1]) { spec.count=1; spec.holder=thread_id(p); }
        rights=0x1f0001;
        break;
    case KFWS_CreateSemaphoreExW:
        if (a[3]) return fail(p,r,0,NOT_SUPPORTED);
        if ((u32)a[4]) return fail(p,r,0,INVALID);
        spec.type=KFFH_SEMAPHORE;
        spec.count=(u32)a[1]; spec.limit=(u32)a[2];
        rights=(u32)a[5];
        break;
    default: return false;
    }
    u64 handle;
    u32 error=kwin_ffh_sync_open(w->handles,&spec,rights,&handle);
    if (error) return fail(p,r,0,error);
    r->rax=handle;
    return true;
}
static bool release_mutex(struct kwin_ff_wait *w,struct kwin_process *p,struct regs *r,u64 h) {
    struct kwin_ffh_object *o;
    u32 e=kwin_ffh_sync_access(w->handles,h,1,KFFH_MUTEX,&o);
    if (e) return fail(p,r,0,e);
    if (!o->count || o->holder!=thread_id(p)) return fail(p,r,0,NOT_OWNER);
    if (!--o->count) o->holder=0;
    r->rax=1;
    return true;
}
static bool arm(struct kwin_ff_wait *w,struct kwin_process *p,struct regs *r,const u64 *a) {
    struct kwin_ffh_object *o;
    u32 e=kwin_ffh_sync_access(w->handles,a[0],TIMER_MODIFY,KFFH_TIMER,&o);
    if (e) return fail(p,r,0,e);
    if ((u32)a[2]>INT32_MAX) return fail(p,r,0,INVALID);
    if (a[3] || a[4] || a[5]) return fail(p,r,0,NOT_SUPPORTED);
    u64 due;
    if (!kwin_vm_read(w->owner,&due,a[1],8)) return fail(p,r,0,NO_ACCESS);
    const u64 now=time_us();
    u64 us;
    if (!kwin_ff_interval(due,now,&us)) return false;
    if (us>UINT64_MAX-now) return fail(p,r,0,INVALID);
    o->armed=true; o->signaled=false;
    o->due_us=now+us; o->period_us=(u64)(u32)a[2]*1000;
    r->rax=1;
    return true;
}
static void refresh(struct kwin_ffh_object *o,u64 now) {
    if (!o->armed || now<o->due_us) return;
    o->signaled=true;
    if (!o->period_us) { o->armed=false; return; }
    /* Coalesce missed periods without permanently drifting the phase. */
    u64 next=o->period_us-(now-o->due_us)%o->period_us;
    if (next>UINT64_MAX-now) o->armed=false;
    else o->due_us=now+next;
}
/* The high word of cookie is always supervisor-provided. Use the waiting
 * thread's ID, not the thread the scheduler happens to be running. */
static bool probe(void *source,u64 cookie,bool *ready,u32 *error) {
    struct kwin_ff_wait *w=source;
    if (!active(w) || !ready || !error) return false;
    *ready=false;
    struct kwin_ffh_object *o;
    *error=kwin_ffh_sync_access(w->handles,(u32)cookie,SYNCHRONIZE,0,&o);
    if (*error) return true;
    if (o->type==KFFH_PROCESS || o->type==KFFH_JOB) {
        /* Only an admitted, retired guest child has a manual process
         * signal. Self and current-job exits cannot return to this VM. */
        *ready=o->type==KFFH_PROCESS && o->manual && o->signaled;
    } else if (o->type==KFFH_MUTEX) {
        u32 tid=(u32)(cookie>>32);
        if (!tid || o->count==UINT32_MAX) return false;
        if (!o->holder || o->holder==tid) {
            o->holder=tid;
            ++o->count;
            *ready=true;
        }
    } else if (o->type==KFFH_SEMAPHORE) {
        if (o->count) { --o->count; *ready=true; }
    } else {
        if (o->type==KFFH_TIMER) refresh(o,time_us());
        *ready=o->signaled;
        if (!o->manual) o->signaled=false;
    }
    return true;
}
#ifdef KWIN_FF_WAIT_SCHEDULER
static bool idle(void *source,u64 cookie,bool *ready,u32 *error) {
    if (!active(source) || !cookie || !ready || !error) return false;
    *ready=false; *error=0;
    return true;
}
#endif
/* Private Win64 completion ports. The signed launcher's job notifications
 * and manual posts are not file I/O. Only unassociated creation is legal
 * until an actual overlapped file provider exists; synchronous install
 * handles must NOT be made to look asynchronous.
 * See Microsoft ioapiset.h CreateIoCompletionPort, GetQueuedCompletionStatus
 * and PostQueuedCompletionStatus. */
static bool open_port(struct kwin_ff_wait *w,struct kwin_process *p,struct regs *r,const u64 *a) {
    if (a[0]!=UINT64_MAX) {
        u16 kind,asset,flags;
        u32 rights;
        if (!kwin_ffh_describe(w->handles,a[0],&kind,&asset,&rights,&flags) ||
            kind!=KFFH_INSTALL_FILE) return fail(p,r,0,BAD_HANDLE);
        return fail(p,r,0,INVALID); /* synchronous file */
    }
    if (a[1]) return fail(p,r,0,INVALID);
    /* One CPU, serialized guest service. Any positive requested concurrency
     * admits our only executing lane; zero selects the processor count. */
    u64 handle;
    const u32 error=kwin_ffh_port_open(w->handles,&handle);
    if (error) return fail(p,r,0,error);
    r->rax=handle;
    return true;
}
static bool post_packet(struct kwin_ff_wait *w,struct kwin_process *p,struct regs *r,const u64 *a) {
    const u32 error=kwin_ffh_port_post(w->handles,a[0],(u32)a[1],a[2],a[3],time_ms());
    if (error) return fail(p,r,0,error);
    r->rax=1;
    return true;
}
struct port_result { u64 value; u32 error; bool ready,expired; };
static u32 valid_out(const kwin_vm *vm,const struct kwin_ff_dequeue *d) {
    if (!kwin_vm_check(vm,d->bytes,4,KWIN_VM_W) || !kwin_vm_check(vm,d->key,8,KWIN_VM_W) ||
        !kwin_vm_check(vm,d->over,8,KWIN_VM_W)) return NO_ACCESS;
    if (kwin_vm_overlap(vm,d->bytes,4,d->key,8) || kwin_vm_overlap(vm,d->bytes,4,d->over,8) ||
        kwin_vm_overlap(vm,d->key,8,d->over,8)) return INVALID;
    return 0;
}
static bool poll_packet(struct kwin_ff_wait *w,u32 lane,bool initial,struct port_result *out) {
    if (!active(w) || lane>1) return false;
    struct kwin_ff_dequeue *d=w->pending+lane;
    if (!initial && !d->handle) return false;
    u32 e=valid_out(w->owner,d);
    struct kwin_ffh_port *q=NULL;
    if (!e) {
        e=kwin_ffh_port_access(w->handles,d->handle,&q);
        if (!initial && e==BAD_HANDLE) e=735; /* ERROR_ABANDONED_WAIT_0 */
    }
    if (!e) {
        const bool expired=d->delay!=UINT32_MAX && time_ms()-d->start>=d->delay;
        if (!q->count && !expired) return true;
        const struct kwin_ffh_packet *item=q->ring+q->head;
        if (!q->count || (!initial && expired && item->when-d->start>=d->delay))
            e=TIMED_OUT;
        else {
            /* The posted OVERLAPPED value is opaque, including NULL.
             * Never dereference it. Commit only after checking every output
             * (including pagefile aliases) again after a blocked wait. */
            if (!kwin_vm_write(w->owner,d->bytes,&item->bytes,4) ||
                !kwin_vm_write(w->owner,d->key,&item->key,8) ||
                !kwin_vm_write(w->owner,d->over,&item->over,8)) return false;
            q->ring[q->head]=(struct kwin_ffh_packet){0};
            q->head=(q->head+1)%KWIN_FFH_PACKETS;
            --q->count;
            out->value=1;
        }
    }
    if (e && e!=INVALID && e!=NO_ACCESS) {
        const u64 zero=0;
        if (!kwin_vm_write(w->owner,d->over,&zero,8)) return false;
    }
    *d=(struct kwin_ff_dequeue){0};
    out->error=e;
    out->expired=e==TIMED_OUT;
    out->ready=true;
    return true;
}
#ifdef KWIN_FF_WAIT_SCHEDULER
static bool relay_packet(void *ctx,u64 cookie,struct kwin_api_result *result) {
    struct port_result out={0};
    if (!result || cookie<1 || cookie>2 || !poll_packet(ctx,(u32)cookie-1,false,&out)) return false;
    *result=(struct kwin_api_result){out.value,out.error,out.ready,out.expired};
    return true;
}
#endif
static bool get_packet(struct kwin_ff_wait *w,struct kwin_process *p,struct kwin_relay *relay,
                       struct regs *r,const u64 *a) {
    const u32 lane=thread_id(p)-p->tid;
    if (lane>1 || w->pending[lane].handle) return false;
    w->pending[lane]=(struct kwin_ff_dequeue){
        .handle=a[0],.bytes=a[1],.key=a[2],.over=a[3],.start=time_ms(),.delay=(u32)a[4]
    };
    for (bool initial=true;;initial=false) {
        struct port_result out={0};
        if (!poll_packet(w,lane,initial,&out)) return false;
        if (out.ready) {
            r->rax=out.value;
            return !out.error || kwin_process_write_error(p,out.error);
        }
#ifdef KWIN_FF_WAIT_SCHEDULER
        if (relay) return kwin_thread_park_api(relay,p,lane+1,relay_packet,w);
#else
        (void)relay;
#endif
        if (!kwin_wait_tick()) return false;
    }
}
bool kwin_ff_wait_call(struct kwin_ff_wait *w,struct kwin_process *p,
                       struct kwin_relay *relay,struct regs *r) {
    if (!active(w) || !p || p->vm!=w->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    if (relay || p->active) {
#ifdef KWIN_FF_WAIT_SCHEDULER
        if (!kwin_thread_is_running(relay,p)) return false;
#else
        return false;
#endif
    }
    const struct route *fn=find_op(r->rax);
    u64 a[12];
    if (!fn || !kwin_invoke_args(p->vm,r,fn->argc,a)) return false;
    const u64 start=time_ms();
    switch (r->rax) {
    case KFWS_CreateEventExW: case KFWS_CreateWaitableTimerExA:
    case KFWS_CreateSemaphoreExW: case KFWS_CreateMutexW: return create(w,p,r,a);
    case KFWS_SetWaitableTimerEx: return arm(w,p,r,a);
    case KFWS_ReleaseMutex: return release_mutex(w,p,r,a[0]);
    case KFWS_CreateIoCompletionPort: return open_port(w,p,r,a);
    case KFWS_PostQueuedCompletionStatus: return post_packet(w,p,r,a);
    case KFWS_GetQueuedCompletionStatus: return get_packet(w,p,relay,r,a);
    case KFWS_GetExitCodeThread: {
        u32 tid=thread_id(p),status=259;
        if (a[0]!=UINT64_MAX-1) {
            const u32 e=kwin_ffh_thread_query(w->handles,a[0],0x800,&tid,&status);
            if (e) return fail(p,r,0,e);
        }
        if (!tid) return false;
        if (!kwin_vm_write(p->vm,a[1],&status,4)) return fail(p,r,0,NO_ACCESS);
        r->rax=1;
        return true;
    }
    case KFWS_SwitchToThread: {
        bool switched=false;
#ifdef KWIN_FF_WAIT_SCHEDULER
        if (relay && !kwin_thread_yield(relay,p,&switched)) return false;
#endif
        r->rax=switched;
        return true;
    }
    case KFWS_Sleep: {
        const u32 delay=(u32)a[0];
#ifdef KWIN_FF_WAIT_SCHEDULER
        if (relay && delay) return kwin_thread_park_event(relay,p,1,start,delay,idle,w);
        bool switched=false;
        if (relay && !kwin_thread_yield(relay,p,&switched)) return false;
#endif
        while (delay==UINT32_MAX || time_ms()-start<delay) if (!kwin_wait_tick()) return false;
        r->rax=0;
        return true;
    }
    case KFWS_WaitForSingleObjectEx:
        if ((u32)a[2]) return fail(p,r,UINT32_MAX,NOT_SUPPORTED); /* no APC */
        break;
    case KWIN_FF_WAIT_OP: break;
    default: return false;
    }
    if (a[0]>UINT32_MAX) return fail(p,r,UINT32_MAX,BAD_HANDLE);
    const u64 cookie=((u64)thread_id(p)<<32)|a[0];
    const u32 ms=(u32)a[1];
    for (;;) {
        bool ready;
        u32 error;
        if (!probe(w,cookie,&ready,&error)) return false;
        if (error) return fail(p,r,UINT32_MAX,error);
        if (ready) { r->rax=0; return true; }
        if (ms!=UINT32_MAX && time_ms()-start>=ms) { r->rax=TIMED_OUT; return true; }
#ifdef KWIN_FF_WAIT_SCHEDULER
        if (relay) return kwin_thread_park_event(relay,p,cookie,start,ms,probe,w);
#endif
        if (!kwin_wait_tick()) return false;
    }
}
