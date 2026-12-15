#include "kwin_threads.h"
#include "kwin_invoke.h"
#include "kwin_time.h"
#define SELECT_THREAD(name,id,argc) OP_##name = id,
#define SELECT_CORE(name,id) OP_##name = id,
enum ops { KWIN_THREAD_APIS(SELECT_THREAD) KWIN_PROCESS_APIS(SELECT_CORE)
           KWIN_MEMORY_APIS(SELECT_CORE) };
#undef SELECT_THREAD
#undef SELECT_CORE
enum { RW = KWIN_VM_R | KWIN_VM_W, RX = KWIN_VM_R | KWIN_VM_X,
       BAD_HANDLE = 6, NO_MEMORY = 8, NOT_SUPPORTED = 50, INVALID = 87, BUSY = 170,
       NO_ACCESS = 998, TIMED_OUT = 258, ACTIVE = 259, HANDLE_COUNT = 8 };
enum life { EMPTY, RUNNABLE, WAITING, FINISHED };
enum kind { NONE, EVENT, THREAD };
struct lane {
    struct kwin_thread_view view;
    struct regs frame;
    u8 fx[512];
    enum life state;
    u64 waiting, deadline;
#ifdef KWIN_FF_WAIT_SCHEDULER
    u64 since;
    u32 ms;
    kwin_event_poll_fn poll;
    kwin_api_poll_fn api;
    void *source;
#endif
};
struct object {
    enum kind type;
    u32 id;
    bool manual, set;
};
struct kwin_relay {
    struct kwin_process *p;
    struct kwin_memory *memory;
    struct kwin_tls_seed *seed;
    struct lane lane[2];
    struct object handle[HANDLE_COUNT];
    u32 current, generation, image_size;
    struct kwin_switches stats;
#ifdef KWIN_FF_WAIT_SCHEDULER
    bool yield;
    u32 held;
#endif
};

static bool put64(kwin_vm *vm, u64 at, u64 data) { return kwin_vm_write(vm,at,&data,8); }
static bool error(struct kwin_relay *s, struct regs *r, u32 code, u32 value) {
    r->rax = value;
    return kwin_process_write_error(s->p,code);
}
static bool bad_handle(struct kwin_relay *s, struct regs *r, u32 value) {
    ++s->stats.stale;
    return error(s,r,BAD_HANDLE,value);
}

/* No pointer identity in a handle. Retired IDs cannot be recycled during a
 * launch, and the 22-bit generation is checked before it can ever wrap. */
bool kwin_thread_handle_kind(u64 h) {
    return h >= 0x59000000 && h <= 0x59fffffc && !(h & 3);
}
static struct object *lookup(struct kwin_relay *s, u64 h) {
    if (!kwin_thread_handle_kind(h)) return NULL;
    for (unsigned i = 0; i < HANDLE_COUNT; ++i)
        if (s->handle[i].type && s->handle[i].id == h) return &s->handle[i];
    return NULL;
}
static struct object *new_object(struct kwin_relay *s, enum kind k) {
    if (s->generation >= 0x3fffff) return NULL;
    for (unsigned i = 0; i < HANDLE_COUNT; ++i) if (!s->handle[i].type) {
        struct object *o = &s->handle[i];
        *o = (struct object){.type = k, .id = 0x59000000 + 4 * ++s->generation};
        ++s->stats.live_handles;
        return o;
    }
    return NULL;
}
static void retire(struct kwin_relay *s, struct object *o) {
    *o = (struct object){0};
    --s->stats.live_handles;
}

struct kwin_relay *kwin_thread_open(struct kwin_process *p, struct kwin_memory *memory, u32 size) {
    if (!p || !p->vm || !memory || !size || p->active || p->tid == UINT32_MAX ||
        kwin_vm_cr3(p->vm)) return NULL;
    struct kwin_relay *s = kmalloc_try(sizeof *s);
    if (!s) return NULL;
    memset(s,0,sizeof *s);
    s->p = p;
    s->memory = memory;
    s->image_size = size;
    s->lane[0].view = (struct kwin_thread_view){p->layout.teb,p->stack_limit,p->stack_top,p->tid};
    s->lane[0].state = RUNNABLE;
    s->lane[1].view = (struct kwin_thread_view){KWIN_WORKER_TEB,KWIN_WORKER_LOW,KWIN_WORKER_TOP,p->tid+1};
    /* On normal LPTHREAD_START_ROUTINE return, move EAX to ECX, reserve
     * a Win64 return slot + home space and tail-call the ExitThread thunk.
     * Only the trusted user thunk address is embedded. */
    u8 code[] = {0x89,0xc1, 0x48,0x83,0xec,0x28, 0xb8,0,0,0,0, 0xff,0xe0, 0x0f,0x0b};
    u64 fn = kwin_invoke_address(OP_ExitThread);
    memcpy(code+7,&fn,4);
    if (!fn || fn > UINT32_MAX ||
        kwin_vm_check(p->vm,KWIN_WORKER_LOW-1,1,KWIN_VM_R) ||
        !kwin_vm_map(p->vm,KWIN_WORKER_LOW,KWIN_WORKER_STACK,RW,NULL,0) ||
        !kwin_vm_map(p->vm,KWIN_WORKER_TEB,8192,RW,NULL,0) ||
        !kwin_vm_map(p->vm,KWIN_WORKER_RETURN,4096,RX,code,sizeof code)) {
        kfree(s);
        return NULL; /* caller must discard this unsealed VM */
    }
    p->active = &s->lane[0].view;
    return s;
}
bool kwin_thread_enable_tls(struct kwin_relay *s,
                            const struct kwin_tls_module *modules, u32 count) {
    if (!s || s->seed || s->lane[1].state!=EMPTY) return false;
    const struct kwin_thread_view *worker=&s->lane[1].view;
    s->seed=kwin_tls_seed_open(s->p,modules,count,worker->teb,
                               worker->stack_limit,worker->stack_top);
    return s->seed!=NULL;
}
void kwin_thread_close(struct kwin_relay *s) {
    if (!s) return;
    s->p->active = NULL;
    kwin_tls_seed_close(s->seed);
    memset(s,0,sizeof *s);
    kfree(s);
}
void kwin_thread_stats(const struct kwin_relay *s, struct kwin_switches *out) {
    if (s && out) *out = s->stats;
}
static bool initialize_worker(struct kwin_relay *s,u64 pc,u64 context,u64 output,u64 back) {
    struct lane *w=&s->lane[1];
    if (w->state!=EMPTY) return false;
    kwin_vm *vm=s->p->vm;
    u64 t = w->view.teb;
    /* The worker slot is pre-mapped, not trusted to retain zeroes while idle. */
    static const u8 blank[8192];
    for (u64 off = 0; off < KWIN_WORKER_STACK; off += sizeof blank)
        if (!kwin_vm_write(vm,KWIN_WORKER_LOW+off,blank,sizeof blank)) return false;
    if (!kwin_vm_write(vm,t,blank,sizeof blank) ||
        !put64(vm,t+0x08,w->view.stack_top) || !put64(vm,t+0x10,w->view.stack_limit) ||
        !put64(vm,t+0x30,t) || !put64(vm,t+0x40,s->p->pid) ||
        !put64(vm,t+0x48,w->view.tid) || !put64(vm,t+0x60,s->p->layout.peb) ||
        (s->seed && !kwin_tls_seed_start(s->seed,s->p,t)) ||
        !put64(vm,w->view.stack_top-40,back) ||
        (output && !kwin_vm_write(vm,output,&w->view.tid,4))) return false;
    w->frame = (struct regs){.rip=pc, .rcx=context, .rsp=w->view.stack_top-40,
                             .rflags=0x202, .cs=0x23, .ss=0x1b};
    /* Initial FX state: empty x87, normal rounding, exceptions masked. */
    w->fx[0] = 0x7f; w->fx[1] = 0x03; w->fx[24] = 0x80; w->fx[25] = 0x1f;
    w->state = RUNNABLE;
    s->stats.worker_code = ACTIVE;
    return true;
}
static bool create_worker(struct kwin_relay *s, struct regs *r, const u64 *a) {
    struct lane *w = &s->lane[1];
    if (a[0] || a[1] > KWIN_WORKER_STACK || (u32)a[4])
        return error(s,r,NOT_SUPPORTED,0);
    if (w->state != EMPTY) return error(s,r,NO_MEMORY,0);
    kwin_vm *vm = s->p->vm;
    if (a[2] < s->p->image_base || a[2] - s->p->image_base >= s->image_size ||
        !kwin_vm_check(vm,a[2],1,RX)) {
        ++s->stats.invalid_start;
        return error(s,r,NO_ACCESS,0);
    }
    if (a[5] && !kwin_vm_check(vm,a[5],4,KWIN_VM_W)) return error(s,r,NO_ACCESS,0);
    struct object *o = new_object(s,THREAD);
    if (!o) return error(s,r,NO_MEMORY,0);
    if (!initialize_worker(s,a[2],a[3],a[5],KWIN_WORKER_RETURN)) return false;
    r->rax = o->id;
    return true;
}
static bool consume(struct kwin_relay *s, struct object *o) {
    if (o->type == THREAD) return s->lane[1].state == FINISHED;
    if (!o->set) return false;
    if (!o->manual) o->set = false;
    return true;
}
static bool wait_one(struct kwin_relay *s, struct regs *r, struct object *o, u32 ms) {
    if (!o) return bad_handle(s,r,UINT32_MAX);
    if (consume(s,o)) { r->rax = 0; return true; }
    if (!ms) { r->rax = TIMED_OUT; return true; }
    struct lane *who = &s->lane[s->current];
    who->waiting = o->id;
    who->deadline = ms == UINT32_MAX ? UINT64_MAX : time_ms()+ms;
    who->state = WAITING;
    ++s->stats.waits;
    return true;
}
static bool thread_op(struct kwin_relay *s, struct regs *r, const u64 *a) {
    struct object *o = lookup(s,a[0]);
    switch (r->rax) {
    case OP_CreateThread: return create_worker(s,r,a);
    case OP_ExitThread:
        /* Only the worker may exit independently in this bounded lab. */
        if (!s->current) return false;
        s->lane[1].state = FINISHED;
        s->stats.worker_code = (u32)a[0];
        return true;
    case OP_CreateEventW:
        if (a[0] || a[3]) return error(s,r,NOT_SUPPORTED,0);
        o = new_object(s,EVENT);
        if (!o) return error(s,r,NO_MEMORY,0);
        o->manual = !!(u32)a[1];
        o->set = !!(u32)a[2];
        r->rax = o->id;
        return true;
    case OP_ResetEvent: case OP_SetEvent:
        if (!o || o->type != EVENT) return bad_handle(s,r,0);
        o->set = r->rax == OP_SetEvent;
        if (o->set) ++s->stats.signal_count;
        r->rax = 1;
        return true;
    case OP_WaitForSingleObject: return wait_one(s,r,o,(u32)a[1]);
    case OP_GetExitCodeThread:
        if (!o || o->type != THREAD) return bad_handle(s,r,0);
        if (!kwin_vm_write(s->p->vm,a[1],&s->stats.worker_code,4))
            return error(s,r,NO_ACCESS,0);
        r->rax = 1;
        return true;
    case OP_CloseHandle:
        if (!o) return bad_handle(s,r,0);
        for (u32 i = 0; i < 2; ++i)
            if (s->lane[i].waiting == o->id) return error(s,r,BUSY,0);
        retire(s,o);
        r->rax = 1;
        return true;
    default: return false;
    }
}

bool kwin_thread_service(void *ctx, struct regs *r) {
    struct kwin_relay *s = ctx;
    if (!s || !r || s->current > 1 || s->lane[s->current].state != RUNNABLE) return false;
    struct kwin_process *p = s->p;
    u64 op = r->rax, a[12];
    if (!kwin_invoke_args(p->vm,r,op == OP_CreateThread ? 6 : 4,a)) return false;
    if (op == KWIN_TIME_GetTickCount64) {
        u32 error_code = 0;
        return kwin_time_dispatch(p->vm,r,&error_code);
    }
    if (op == OP_VirtualAlloc || op == OP_VirtualFree) return kwin_memory_call(s->memory,r);
    if (op == OP_GetThreadId && a[0] != UINT64_MAX-1) {
        struct object *o = lookup(s,a[0]);
        if (!o || o->type != THREAD) return bad_handle(s,r,0);
        r->rax = s->lane[1].view.tid;
        return true;
    }
    if (op >= 0x200 && op < 0x220) {
        if (!kwin_process_call(p,r)) return false;
        /* Slot occupancy is process-wide. Mirror clearing on allocation
         * and free, never mirror a TlsSetValue into a sibling. */
        if ((op == OP_TlsAlloc && r->rax != UINT32_MAX) || (op == OP_TlsFree && r->rax)) {
            u32 index = op == OP_TlsAlloc ? (u32)r->rax : (u32)a[0];
            u64 other = s->lane[1-s->current].view.teb;
            if (index >= KWIN_PROCESS_TLS_SIZE || !put64(p->vm,other+0x1480+8*index,0)) return false;
        }
        return true;
    }
    return thread_op(s,r,a);
}

#ifdef KWIN_FF_WAIT_SCHEDULER
bool kwin_thread_is_running(const struct kwin_relay *s,const struct kwin_process *p) {
    return s && p && p==s->p && s->current<2 && p->active==&s->lane[s->current].view &&
           s->lane[s->current].state==RUNNABLE && !s->lane[s->current].poll &&
           !s->lane[s->current].api;
}
bool kwin_thread_seed_notifications(struct kwin_relay *s,
                    const struct kwin_tls_module *modules,u32 count,
                    const struct kwin_tls_callbacks *expected) {
    if (!s || s->seed || !expected || s->lane[1].state!=EMPTY) return false;
    const struct kwin_thread_view *t=&s->lane[1].view;
    s->seed=kwin_tls_seed_notifications(s->p,modules,count,t->teb,t->stack_limit,t->stack_top,expected);
    return s->seed!=NULL;
}
bool kwin_thread_arm(struct kwin_relay *s,const struct kwin_process *p,bool suspended) {
    if (!kwin_thread_is_running(s,p) || s->current || s->lane[1].state!=EMPTY ||
        !kwin_vm_check(p->vm,KWIN_THREAD_GATE,1,RX) ||
        kwin_vm_check(p->vm,KWIN_THREAD_GATE,1,KWIN_VM_W)) return false;
    s->held=suspended?1:0;
    return initialize_worker(s,KWIN_THREAD_GATE,0,0,0);
}
bool kwin_thread_finish(struct kwin_relay *s,const struct kwin_process *p,u32 status) {
    if (!kwin_thread_is_running(s,p) || s->current!=1 || s->held || s->yield) return false;
    s->lane[1].state=FINISHED;
    s->stats.worker_code=status;
    return true;
}
u32 kwin_thread_hold(struct kwin_relay *s,const struct kwin_process *p,u32 tid,
                     bool suspend,u32 *previous) {
    if (!previous || !kwin_thread_is_running(s,p) || s->current || tid!=s->lane[1].view.tid)
        return NOT_SUPPORTED;
    if (s->lane[1].state==EMPTY || s->lane[1].state==FINISHED) return BAD_HANDLE;
    if (suspend && s->held>=127) return 156; /* ERROR_SIGNAL_REFUSED */
    *previous=s->held;
    if (suspend) ++s->held;
    else if (s->held) --s->held;
    return 0;
}
u32 kwin_thread_suspended(const struct kwin_relay *s,const struct kwin_process *p,
                          u32 tid,struct regs *user,u8 fx[512]) {
    if (!user || !fx || !kwin_thread_is_running(s,p) || s->current ||
        !kwin_process_ready(p) || tid!=s->lane[1].view.tid) return NOT_SUPPORTED;
    const struct lane *w=&s->lane[1];
    if (w->state==EMPTY || w->state==FINISHED) return BAD_HANDLE;
    if (!s->held || w->state!=RUNNABLE) return BUSY;
    const struct regs *r=&w->frame;
    if (r->cs!=0x23 || r->ss!=0x1b || r->err || (r->rflags&0x202)!=0x202 ||
        (r->rflags&~UINT64_C(0x10ed7)) ||
        r->rsp<w->view.stack_limit || r->rsp>=w->view.stack_top ||
        !kwin_vm_check(p->vm,r->rsp,1,RW) || !kwin_vm_check(p->vm,r->rip,1,RX) ||
        kwin_vm_check(p->vm,r->rip,1,KWIN_VM_W)) return NO_ACCESS;
    *user=*r;
    user->vec=user->err=0;
    /* Same sanitization as kwin_enter_snapshot_fx but applied only to the
     * saved, nonrunning worker. Discard x87 pointers, padding and empty
     * register slots. The active CPU and other thread are never sampled. */
    memset(fx,0,512);
    memcpy(fx,w->fx,5);
    fx[6]=w->fx[6];
    fx[7]=w->fx[7]&7u;
    memcpy(fx+24,w->fx+24,8);
    u32 top=(w->fx[3]>>3)&7u;
    for (u32 j=0;j<8;++j)
        if ((w->fx[4]>>((top+j)&7u))&1u)
            memcpy(fx+32+j*16,w->fx+32+j*16,10);
    memcpy(fx+160,w->fx+160,256);
    return 0;
}
static bool eligible(const struct kwin_relay *s,u32 lane) {
    return s->lane[lane].state==RUNNABLE && (!lane || !s->held);
}
bool kwin_thread_transfer(struct kwin_relay *s,const struct kwin_process *p,u64 handle) {
    if (!kwin_thread_is_running(s,p) || s->current || s->lane[1].state!=RUNNABLE ||
        s->stats.ran_worker || s->stats.worker_code!=ACTIVE) return false;
    struct object *o=lookup(s,handle);
    if (!o || o->type!=THREAD) return false;
    retire(s,o);
    return true;
}
bool kwin_thread_yield(struct kwin_relay *s,const struct kwin_process *p,bool *switched) {
    if (!switched || !kwin_thread_is_running(s,p) || s->yield) return false;
    s->yield=eligible(s,1-s->current);
    *switched=s->yield;
    return true;
}
bool kwin_thread_park_event(struct kwin_relay *s,struct kwin_process *p,
                            u64 handle,u64 start,u32 ms,kwin_event_poll_fn poll,void *source) {
    if (!kwin_thread_is_running(s,p) || !ms || !poll || !source) return false;
    struct lane *w=&s->lane[s->current];
    w->waiting=handle; w->since=start; w->ms=ms;
    w->poll=poll; w->source=source;
    w->state=WAITING;
    ++s->stats.waits;
    return true;
}
bool kwin_thread_park_api(struct kwin_relay *s,struct kwin_process *p,
                          u64 cookie,kwin_api_poll_fn poll,void *source) {
    if (!kwin_thread_is_running(s,p) || !cookie || !poll || !source) return false;
    struct lane *w=&s->lane[s->current];
    w->waiting=cookie; w->api=poll; w->source=source;
    w->state=WAITING;
    ++s->stats.waits;
    return true;
}
static bool poll_api(struct kwin_relay *s,struct lane *w) {
    struct kwin_api_result out={0};
    if (!w->api(w->source,w->waiting,&out)) return false;
    if (!out.ready) return true;
    if (out.error) {
        const struct kwin_thread_view *saved=s->p->active;
        s->p->active=&w->view;
        bool ok=kwin_process_write_error(s->p,out.error);
        s->p->active=saved;
        if (!ok) return false;
    }
    w->frame.rax=out.value;
    if (out.expired) ++s->stats.expirations;
    else ++s->stats.wakes;
    w->waiting=0; w->api=NULL; w->source=NULL;
    w->state=RUNNABLE;
    return true;
}
static bool poll_event(struct kwin_relay *s,struct lane *w,u64 now) {
    bool ready=false;
    u32 code=0;
    if (!w->poll(w->source,w->waiting,&ready,&code)) return false;
    if (code) {
        /* Closing a waited handle is undefined on Windows. Here, fail
         * deterministically in the WAITER'S TEB, never in the closer's. */
        const struct kwin_thread_view *saved=s->p->active;
        s->p->active=&w->view;
        bool ok=kwin_process_write_error(s->p,code);
        s->p->active=saved;
        if (!ok) return false;
        w->frame.rax=UINT32_MAX;
        ++s->stats.stale;
    } else if (ready) {
        w->frame.rax=0;
        ++s->stats.wakes;
    } else if (w->ms!=UINT32_MAX && now-w->since>=w->ms) {
        w->frame.rax=TIMED_OUT;
        ++s->stats.expirations;
    } else return true;
    w->waiting=0; w->since=0; w->ms=0;
    w->poll=NULL; w->source=NULL;
    w->state=RUNNABLE;
    return true;
}
#else
static bool eligible(const struct kwin_relay *s,u32 lane) {
    return s->lane[lane].state==RUNNABLE;
}
#endif

/* Called with interrupts disabled. No blocking on a kernel lock; if both
 * lanes are asleep an interruptible bounded wait services the PIT. */
bool kwin_thread_schedule(void *ctx, struct regs *r, u8 *fx, struct kwin_resume *next) {
    struct kwin_relay *s = ctx;
    if (!s || !r || !fx || !next || s->current > 1) return false;
    u32 i = s->current, j = 1-i;
    struct lane *from = &s->lane[i], *to = &s->lane[j];
    bool timer = r->vec == 32;
    bool rotate = timer;
#ifdef KWIN_FF_WAIT_SCHEDULER
    if (s->yield) {
        if (from->state!=RUNNABLE || to->state!=RUNNABLE || timer) return false;
        rotate=true;
        s->yield=false;
    }
#endif
    if (from->state == RUNNABLE && to->state != WAITING &&
        !(rotate && eligible(s,j))) return true;
    from->frame = *r;
    for (;;) {
        u64 now = time_ms();
        for (u32 k=0; k<2; ++k) {
            struct lane *w = &s->lane[k];
            if (w->state != WAITING) continue;
#ifdef KWIN_FF_WAIT_SCHEDULER
            if (w->api) {
                if (!poll_api(s,w)) return false;
                continue;
            }
            if (w->poll) {
                if (!poll_event(s,w,now)) return false;
                continue;
            }
#endif
            struct object *o = lookup(s,w->waiting);
            if (!o) return false;
            if (consume(s,o)) {
                w->frame.rax = 0;
                ++s->stats.wakes;
            } else if (now >= w->deadline) {
                w->frame.rax = TIMED_OUT;
                ++s->stats.expirations;
            } else continue;
            w->state = RUNNABLE;
            w->waiting = 0;
        }
        if (from->state == RUNNABLE && (!rotate || !eligible(s,j))) {
            r->rax = from->frame.rax;
            return true;
        }
        if (eligible(s,j)) break;
        if (!kwin_wait_tick()) return false;
    }
    memcpy(from->fx,fx,512);
    memcpy(fx,to->fx,512);
    *r = to->frame;
    s->current = j;
    s->p->active = &to->view;
    next->teb = to->view.teb;
    next->vm = s->p->vm;
    ++s->stats.switches;
    if (timer && from->state == RUNNABLE) ++s->stats.preemptions;
    if (j) s->stats.ran_worker = 1;
    return true;
}
