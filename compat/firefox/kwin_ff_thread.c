/* Supervised Win64 worker. A staged service does NOT grant permission to
 * start a thread. Mapping, linking, launch policy, active TEB and exact
 * callback authorities are checked independently. No host threads. */
#include "kwin_ff_thread.h"
#include "kwin_ff_unwind.h" /* Shared Windows AMD64 CONTEXT layout */
#include "kwin_guest_overlap.h"
#ifdef KWIN_FF_POOL_ENABLED
#include "kwin_ff_pool.h"
#endif
#ifndef KWIN_FF_WAIT_SCHEDULER
#error This provider requires a real scheduled profile
#endif
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define BACK (KFT_GATE+16)
#define CHILD_FRAME (KWIN_WORKER_TOP-88)
#define CURRENT (UINT64_MAX-1)
enum { KERNEL=1, PROC=2, LIB=4, CRT=8, CTX=16, MAX_CALLS=KWIN_DLL_MAX_MODULES+KWIN_TLS_MAX_CALLBACKS };
enum { DENIED=5, BAD_HANDLE=6, LIMIT=8, NOT_READY=21, UNSUPPORTED=50, INVALID=87, FAULT=998 };
enum state { FRESH, NEW_THREAD, ATTACH, BODY, CLEANUP, DETACH, DONE };
enum purpose { NONE, DLL, TLS, USER, FLS, POOL };
struct event { u64 base,fn; u32 index; enum purpose kind; };
struct kwin_ff_thread_bank {
    struct kwin_process *p;
    const struct kwin_dll_registry *reg;
    const struct kwin_thread_view *main;
    struct event attach[MAX_CALLS],detach[MAX_CALLS],current;
    u32 count,cursor,disabled,static_tls,status,destructors;
    enum state state;
    u64 fn,parameter,fls_argument;
    void *guard;
    kwin_ff_local_target approved;
    kwin_ff_thread_notify notify;
    bool prepared,bound,activated,entered,crt;
#ifdef KWIN_FF_POOL_ENABLED
    struct kwin_ff_pool *pool;
    u64 reap_value,pool_cookie; /* never given to the guest */
    bool pool_worker,parked,wake,reaping;
#endif
};
static const struct route { const char *name; u32 op,argc,dll; } routes[]={
    {"GetThreadContext",KFT_GetThreadContext,2,CTX|KERNEL},
    {"CreateThread",KFT_CreateThread,6,KERNEL|PROC},
    {"ResumeThread",KFT_ResumeThread,1,KERNEL|PROC},
    {"SuspendThread",KFT_SuspendThread,1,PROC},
    {"DisableThreadLibraryCalls",KFT_DisableThreadLibraryCalls,1,LIB},
    {"_beginthreadex",KFT_beginthreadex,6,CRT},
    {"_endthreadex",KFT_endthreadex,1,CRT},
    {"ExitThread",KFT_ExitThread,1,KERNEL}
};
static const struct route *route(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(routes);++j) if (op==routes[j].op) return routes+j;
    return NULL;
}
static const u8 gate[]={
    0xb8,0x13,4,0,0,0xcd,0x80,0x0f,0x0b,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,0xcc,
    0x41,0x89,0xc2,0xb8,0x13,4,0,0,0xcd,0x80,0x0f,0x0b
};
_Static_assert(KFT_GATE_OP==0x413 && KWIN_THREAD_GATE==KFT_GATE,"worker ABI");
bool kwin_ff_thread_op(u64 op) { return op==KFT_GATE_OP || route(op)!=NULL; }
static bool mapped(const struct kwin_ff_thread *s) {
    u8 buf[sizeof gate];
    return s && s->owner && s->handles && s->owner==s->handles->owner &&
        s->local && s->local->owner==s->owner && s->crt && s->crt->owner==s->owner &&
        s->bank && kwin_vm_check(s->owner,KFT_GATE,sizeof gate,RX) &&
        !kwin_vm_check(s->owner,KFT_GATE,sizeof gate,KWIN_VM_W) &&
        kwin_vm_read(s->owner,buf,KFT_GATE,sizeof buf) && !memcmp(buf,gate,sizeof buf);
}
bool kwin_ff_thread_enable(struct kwin_ff_thread *s,struct kwin_ff_handles *h,
                           struct kwin_ff_local *l,struct kwin_crtstrings *c) {
    if (!s || s->owner || s->bank || !h || !h->owner || kwin_vm_cr3(h->owner) ||
        !l || !l->bank || l->owner!=h->owner || !c || c->owner!=h->owner) return false;
    for (u32 j=0;j<ARRAY_LEN(routes);++j) {
        const u32 op=routes[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 want[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || route(op)!=routes+j || !kwin_vm_check(h->owner,va,sizeof buf,RX) ||
            kwin_vm_check(h->owner,va,sizeof buf,KWIN_VM_W) ||
            !kwin_vm_read(h->owner,buf,va,sizeof buf) || memcmp(buf,want,sizeof buf)) return false;
    }
    struct kwin_ff_thread_bank *b=kmalloc_try(sizeof *b);
    if (!b) return false;
    if (!kwin_vm_map(h->owner,KFT_GATE,KWIN_VM_PAGE_SIZE,RX,gate,sizeof gate)) {
        kfree(b);return false;
    }
    memset(b,0,sizeof *b);
    *s=(struct kwin_ff_thread){.owner=h->owner,.handles=h,.local=l,.crt=c,.bank=b};
    return true;
}
u64 kwin_ff_thread_import(const struct kwin_ff_thread *s,const char *dll,
                           const char *name,u16 ordinal) {
    if (!mapped(s) || !dll || !name || ordinal) return 0;
    const u32 bit=!strcmp(dll,"kernel32.dll")?KERNEL:
        !strcmp(dll,"api-ms-win-core-processthreads-l1-1-0.dll")?PROC:
        !strcmp(dll,"api-ms-win-core-processthreads-l1-1-1.dll")?CTX:
        !strcmp(dll,"api-ms-win-core-libraryloader-l1-2-0.dll")?LIB:
        !strcmp(dll,"api-ms-win-crt-runtime-l1-1-0.dll")?CRT:0;
    for (u32 j=0;j<ARRAY_LEN(routes);++j)
        if ((routes[j].dll&bit) && !strcmp(routes[j].name,name))
            return kwin_invoke_address(routes[j].op);
    return 0;
}
static bool executable(const kwin_vm *vm,u64 pc) {
    return pc && (pc<KFT_GATE || pc>=KFT_GATE+KWIN_VM_PAGE_SIZE) &&
        (pc<KWIN_THUNK_VA || pc>=KWIN_THUNK_VA+KWIN_THUNK_BYTES) &&
        kwin_vm_check(vm,pc,1,RX) && !kwin_vm_check(vm,pc,1,KWIN_VM_W);
}
static bool notifications(struct kwin_ff_thread *s,const struct kwin_tls_callbacks *tls) {
    struct kwin_ff_thread_bank *b=s->bank;
    const struct kwin_dll_registry *r=b->reg;
    struct kwin_tls_module mods[KWIN_DLL_MAX_MODULES];
    u32 n=0,dlls=0,seen=0;
    if (r->count<1 || r->count>KWIN_DLL_MAX_MODULES || r->order_count>=r->count ||
        (tls && tls->count>KWIN_TLS_MAX_CALLBACKS)) return false;
    for (u32 j=0;j<r->count;j++) {
        const struct kwin_dll_module *m=r->modules+j;
        if (!m->base || !m->image_size || (!j && (m->kind!=KWIN_DLL_MAIN ||
            m->base!=b->p->image_base))) return false;
        if (m->kind==KWIN_DLL_BUILTIN) continue;
        if (j && m->kind!=KWIN_DLL_PRIVATE) return false;
        if (!j && !m->image && !m->plan && !m->entry_rva) continue; /* sealed driver */
        if (!m->plan || !m->image || !m->pinned || m->image_size!=m->plan->image_size ||
            m->entry_rva!=m->plan->entry_rva || m->entry_rva>=m->image_size ||
            (!!j!=!!(m->plan->characteristics&0x2000u))) return false;
        if (m->plan->directory_mask&(1u<<9)) b->static_tls|=1u<<j;
        mods[n++]=(struct kwin_tls_module){m->base,m->plan};
        if (j) ++dlls;
    }
    if (r->order_count!=dlls) return false;
    if (b->static_tls) {
        if (!tls || !kwin_thread_seed_notifications(s->relay,mods,n,tls)) return false;
    } else if (tls && tls->count) return false;
    /* Preserve TLS array order for a given module. Reverse the module
     * order on detach, not the PE's individual callback array. */
    u32 matched=0;
    for (u32 pass=0;pass<2;pass++) {
        struct event *dst=pass?b->detach:b->attach;
        u32 used=0;
        for (u32 j=0;j<=dlls;j++) {
            const u32 seq=pass?dlls-j:j;
            const u32 index=seq==dlls?0:r->order[seq];
            if (index>=r->count || (seq!=dlls && !index)) return false;
            const struct kwin_dll_module *m=r->modules+index;
            if (index && m->kind!=KWIN_DLL_PRIVATE) return false;
            if (!pass) {
                if (seen&(1u<<index)) return false;
                seen|=1u<<index;
            }
            if (tls) for (u32 k=0;k<tls->count;++k) {
                const struct kwin_tls_callback *c=tls->entries+k;
                if (c->image_base!=m->base) continue;
                if (!(b->static_tls&(1u<<index)) || c->callback<m->base ||
                    c->callback-m->base>=m->image_size || !executable(s->owner,c->callback) ||
                    used>=MAX_CALLS) return false;
                dst[used++]=(struct event){m->base,c->callback,index,TLS};
                if (!pass) ++matched;
            }
            if (index && m->entry_rva) {
                u64 pc=m->base+m->entry_rva;
                if (!executable(s->owner,pc) || used>=MAX_CALLS) return false;
                dst[used++]=(struct event){m->base,pc,index,DLL};
            }
        }
        if (pass && b->count!=used) return false;
        b->count=used;
    }
    return matched==(tls?tls->count:0);
}
bool kwin_ff_thread_prepare(struct kwin_ff_thread *s,struct kwin_process *p,
         struct kwin_memory *memory,const struct kwin_dll_registry *r,const struct kwin_tls_callbacks *tls) {
    if (!mapped(s) || !p || p->active || !p->tid || p->tid==UINT32_MAX ||
        p->vm!=s->owner || kwin_vm_cr3(p->vm) || !kwin_memory_owned_by(memory,p) ||
        !r || !r->count || !r->linked || r->failed || s->relay || s->bank->p) return false;
    struct kwin_ff_thread_bank *b=s->bank;
    s->relay=kwin_thread_open(p,memory,r->modules[0].image_size);
    if (!s->relay || !kwin_thread_is_running(s->relay,p)) return false;
    b->main=p->active;
    p->active=NULL;
    b->p=p;
    b->reg=r;
    b->prepared=notifications(s,tls);
    return b->prepared;
}
bool kwin_ff_thread_bind(struct kwin_ff_thread *s,void *guard,
                         kwin_ff_local_target approved,kwin_ff_thread_notify notify) {
    if (!mapped(s) || !s->relay || !guard || !approved || !notify ||
        !s->bank->prepared || !kwin_process_ready(s->bank->p) || s->bank->bound ||
        !s->local->approved || !s->local->policy ||
        (s->locale && s->locale->owner!=s->owner)) return false;
    struct kwin_ff_thread_bank *b=s->bank;
    b->guard=guard;
    b->approved=approved;
    b->notify=notify;
    b->bound=true;
    return true;
}
bool kwin_ff_thread_activate(struct kwin_ff_thread *s) {
    if (!mapped(s) || !s->bank->bound || s->bank->activated ||
        s->bank->state!=FRESH || s->bank->reg->initializing) return false;
    s->bank->activated=true;
    return true;
}
bool kwin_ff_thread_enter(struct kwin_ff_thread *s) {
    if (!mapped(s) || !s->bank->bound || !s->relay || s->bank->entered ||
        s->bank->p->active || !s->bank->reg->linked || s->bank->reg->failed) return false;
    struct kwin_ff_thread_bank *b=s->bank;
    b->p->active=b->main;
    b->entered=kwin_thread_is_running(s->relay,b->p);
    if (!b->entered) b->p->active=NULL;
    return b->entered;
}
bool kwin_ff_thread_drained(const struct kwin_ff_thread *s) {
    return mapped(s) && s->bank->bound && !s->bank->current.kind &&
#ifdef KWIN_FF_POOL_ENABLED
        (!s->bank->pool || (kwin_ff_pool_drained(s->bank->pool) && !s->bank->pool_cookie &&
         !s->bank->parked && !s->bank->wake && !s->bank->reaping)) &&
#endif
        (s->bank->state==FRESH || s->bank->state==DONE) && !kwin_ff_local_pending(s->local);
}
bool kwin_ff_thread_leave(struct kwin_ff_thread *s) {
    if (!kwin_ff_thread_drained(s) || !s->bank->entered ||
        !kwin_thread_is_running(s->relay,s->bank->p) ||
        s->bank->p->active!=s->bank->main) return false;
    s->bank->p->active=NULL;
    s->bank->entered=false;
    return true;
}
void kwin_ff_thread_release(struct kwin_ff_thread *s) {
    if (!s) return;
    if (s->relay) kwin_thread_close(s->relay);
    if (s->bank) {
        volatile u8 *wipe=(volatile u8 *)s->bank;
        for (size_t j=0;j<sizeof *s->bank;++j) wipe[j]=0;
        kfree(s->bank);
    }
    *s=(struct kwin_ff_thread){0};
}
static bool permitted(const struct kwin_ff_thread *s,struct event e) {
    const struct kwin_ff_thread_bank *b=s->bank;
    if (!executable(s->owner,e.fn)) return false;
    if (e.kind==DLL || e.kind==TLS)
        return b->notify(b->guard,s->owner,e.base,e.fn,e.kind==TLS);
    if (e.kind==FLS && (!s->local->approved ||
        !s->local->approved(s->local->policy,s->owner,e.fn))) return false;
#ifdef KWIN_FF_POOL_ENABLED
    if (e.kind==POOL && b->pool_worker && b->pool && b->pool->approved &&
        b->pool->guard && b->pool->owner==s->owner && b->pool->relay==s->relay &&
        b->pool->approved(b->pool->guard,s->owner,e.fn))
        return b->approved(b->guard,s->owner,e.fn);
#endif
    return (e.kind==USER || e.kind==FLS) && b->approved(b->guard,s->owner,e.fn);
}
static bool issue(struct kwin_ff_thread *s,struct regs *r,struct event e,u64 arg,u64 reason) {
    struct kwin_ff_thread_bank *b=s->bank;
    if (b->current.kind || !permitted(s,e)) return false;
    const u64 frame[5]={BACK,0,0,0,0};
    if (!kwin_vm_write(s->owner,CHILD_FRAME,frame,sizeof frame)) return false;
    b->current=e;
    b->fls_argument=e.kind==FLS?arg:0;
    /* A new leaf starts on the same thread, not a nested host call. All
     * previous volatile state is discarded; no kernel address is exported. */
    *r=(struct regs){.rip=e.fn,.rcx=arg,.rdx=reason,.rsp=CHILD_FRAME,
                     .rflags=0x202,.cs=0x23,.ss=0x1b,.vec=0x80};
    return true;
}
/* The two pinned VCRUNTIME FLS destructors tail-dispatch free rather
 * than calling it. It therefore still has our callback return slot, not
 * an ordinary DLL caller PC. Authorize only this one transition, once,
 * with the same argument, active callback and bound read-only IAT slot. */
bool kwin_ff_thread_fls_free(struct kwin_ff_thread *s,const struct kwin_process *p,
                              const struct regs *r) {
    if (!mapped(s) || !p || p!=s->bank->p || !s->bank->entered || !r ||
        !kwin_thread_is_running(s->relay,p) || p->active->tid!=p->tid+1 ||
        p->active->teb!=KWIN_WORKER_TEB || r->rax!=KCRT_free || r->rsp!=CHILD_FRAME ||
        s->bank->state!=CLEANUP || s->bank->current.kind!=FLS ||
        !s->bank->fls_argument ||
        !permitted(s,s->bank->current)) return false;
    const u64 fn=s->bank->current.fn;
    const u64 slot=fn==UINT64_C(0x182005850)?UINT64_C(0x1820200f0):
                   fn==UINT64_C(0x1830035e0)?UINT64_C(0x1830050c8):0;
    if (!slot) return false;
    u64 args[12],ret=0,dest=0;
    if (!kwin_invoke_args(p->vm,r,1,args) || args[0]!=s->bank->fls_argument ||
        !kwin_vm_read(p->vm,&ret,r->rsp,8) || ret!=BACK ||
        kwin_vm_check(p->vm,slot,8,KWIN_VM_W) || kwin_vm_check(p->vm,slot,8,KWIN_VM_X) ||
        !kwin_vm_read(p->vm,&dest,slot,8) || dest!=kwin_invoke_address(KCRT_free))
        return false;
    s->bank->fls_argument=0;
    return true;
}
#ifdef KWIN_FF_POOL_ENABLED
static bool pool_original(const struct kwin_ff_thread *s,const struct kwin_ff_pool *q) {
    return q && !q->failed && q->owner==s->owner && q->reg==s->bank->reg &&
        q->handles==s->handles && s->relay && q->relay==s->relay;
}
bool kwin_ff_thread_pool(struct kwin_ff_thread *s,struct kwin_ff_pool *q) {
    if (!mapped(s) || kwin_vm_cr3(s->owner) || !s->bank->prepared ||
        s->bank->bound || s->bank->pool || !pool_original(s,q) ||
        q->guard || q->approved || q->count || q->instance || q->executing ||
        q->release || q->cookie || q->drain) return false;
    for (u32 j=0;j<KFPOOL_CAP;++j) if (q->records[j].token) return false;
    s->bank->pool=q;
    return true;
}
static bool pool_bound(const struct kwin_ff_thread *s) {
    const struct kwin_ff_thread_bank *b=s->bank;
    return b->entered && b->bound && pool_original(s,b->pool) &&
        b->pool->approved && b->pool->guard && b->reg->linked && !b->reg->failed;
}
/* Polling does not consume any job and does not run guest code. In
 * particular, closing an unarmed object must wake the parked worker. */
static bool pool_poll(void *ctx,u64 key,struct kwin_api_result *result) {
    struct kwin_ff_thread *s=ctx;
    if (!s || !s->bank || !result || !pool_bound(s) || !s->bank->pool_worker) return false;
    struct kwin_ff_thread_bank *b=s->bank;
    bool ready=false;
    if (key==1) {
        if (b->state!=BODY || b->current.kind || !b->parked || b->wake ||
            b->pool_cookie || !kwin_ff_pool_ready(b->pool,&ready)) return false;
        ready=ready || kwin_ff_pool_drained(b->pool);
        if (ready) b->wake=true;
    } else if (key==2) {
        if (!b->reaping) return false;
        ready=b->state==DONE;
        if (ready) b->reaping=false;
    } else return false;
    *result=(struct kwin_api_result){.ready=ready,.value=key==2?b->reap_value:0};
    return true;
}
bool kwin_ff_thread_service_tail(struct kwin_ff_thread *s,struct regs *r) {
    if (!mapped(s) || !r || !pool_bound(s)) return false;
    struct kwin_ff_thread_bank *b=s->bank;
    const bool drained=kwin_ff_pool_drained(b->pool);
    if (!b->pool_worker) {
        if (drained) return true;
        /* Only creation/registration from the primary reaches the first
         * non-empty state. Never promise two simultaneous secondaries. */
        if (!b->activated || b->reg->initializing || b->state!=FRESH ||
            b->p->active!=b->main || !kwin_thread_arm(s->relay,b->p,false)) return false;
        b->pool_worker=true;
        b->state=NEW_THREAD;
        return true;
    }
    if (!drained) return b->state==NEW_THREAD || b->state==ATTACH || b->state==BODY;
    if (b->state==DONE || b->p->active!=b->main ||
        !kwin_thread_is_running(s->relay,b->p)) return true;
    /* The final close retires the idle worker before the driver can
     * return to its caller. No callback or posted job remains pending. */
    if (b->reaping || !kwin_thread_park_api(s->relay,b->p,2,pool_poll,s)) return false;
    b->reaping=true;
    /* The saved API result might not be zero (UnregisterWaitEx). */
    b->reap_value=r->rax;
    return true;
}
static bool issue_pool(struct kwin_ff_thread *s,struct regs *r) {
    struct kwin_ff_thread_bank *b=s->bank;
    struct kwin_ff_pool_job j;
    if (!pool_bound(s) || b->current.kind || b->pool_cookie || b->parked || b->wake ||
        !kwin_ff_pool_next(b->pool,b->p,&j)) return false;
    if (j.fn) {
        if (!j.cookie || j.argc<2 || j.argc>4 ||
            !issue(s,r,(struct event){0,j.fn,0,POOL},j.args[0],j.args[1])) return false;
        b->pool_cookie=j.cookie;
        r->r8=j.argc>=3?j.args[2]:0;
        r->r9=j.argc>=4?j.args[3]:0;
        return true;
    }
    if (kwin_ff_pool_drained(b->pool)) {
        b->state=CLEANUP;
        return true;
    }
    if (!kwin_thread_park_api(s->relay,b->p,1,pool_poll,s)) return false;
    b->parked=true;
    *r=(struct regs){.rip=KFT_GATE,.rsp=KWIN_WORKER_TOP-40,
                     .rflags=0x202,.cs=0x23,.ss=0x1b,.vec=0x80};
    return true;
}
#endif
static bool advance(struct kwin_ff_thread *s,struct regs *r) {
    struct kwin_ff_thread_bank *b=s->bank;
    for (;;) {
#ifdef KWIN_FF_POOL_ENABLED
        if (b->state==BODY && b->pool_worker) {
            if (!issue_pool(s,r)) return false;
            if (b->state==CLEANUP) continue;
            return true;
        }
#endif
        if (b->state==ATTACH || b->state==DETACH) {
            if (b->cursor<b->count) {
                const bool attach=b->state==ATTACH;
                struct event e=(attach?b->attach:b->detach)[b->cursor++];
                if (b->disabled&(1u<<e.index)) continue;
                return issue(s,r,e,e.base,attach?2:3);
            }
            if (b->state==ATTACH) {
                b->state=BODY;
#ifdef KWIN_FF_POOL_ENABLED
                if (b->pool_worker) continue;
#endif
                return issue(s,r,(struct event){0,b->fn,0,USER},b->parameter,0);
            }
            if (!kwin_ff_local_worker_empty(s->local,b->p) ||
                (s->locale && !kwin_crtlocale_drop_thread(s->locale,b->p)) ||
                !kwin_crtstrings_drop_thread(s->crt,b->p) ||
                !kwin_ffh_thread_complete(s->handles,b->p,b->status) ||
                !kwin_thread_finish(s->relay,b->p,b->status)) return false;
            b->state=DONE;
            return true;
        }
        if (b->state!=CLEANUP) return false;
        u64 fn=0,value=0;
        if (!kwin_ff_local_worker_pop(s->local,b->p,&fn,&value)) return false;
        if (fn) {
            if (++b->destructors>4*KWIN_LOCAL_FLS) return false;
            return issue(s,r,(struct event){0,fn,0,FLS},value,0);
        }
        b->state=DETACH;
        b->cursor=0;
    }
}
static bool terminate(struct kwin_ff_thread *s,struct regs *r,u32 code) {
    struct kwin_ff_thread_bank *b=s->bank;
    if (b->state!=BODY || b->current.kind!=USER || !permitted(s,b->current)) return false;
    b->status=code;
    b->current=(struct event){0};
    b->state=CLEANUP;
    return advance(s,r);
}
static bool gateway(struct kwin_ff_thread *s,struct regs *r) {
    struct kwin_ff_thread_bank *b=s->bank;
    const struct kwin_thread_view *v=b->p->active;
    if (v->tid!=b->p->tid+1 || v->teb!=KWIN_WORKER_TEB ||
        v->stack_limit!=KWIN_WORKER_LOW || v->stack_top!=KWIN_WORKER_TOP ||
        r->rbx || r->rbp || r->rsi || r->rdi || r->r12 || r->r13 || r->r14 || r->r15)
        return false;
#ifdef KWIN_FF_POOL_ENABLED
    if (b->state==BODY && b->pool_worker && b->parked) {
        if (!b->wake || b->current.kind || b->pool_cookie || !pool_bound(s) ||
            r->rip!=KFT_GATE+7 || r->rsp!=KWIN_WORKER_TOP-40) return false;
        b->parked=b->wake=false;
        return advance(s,r);
    }
#endif
    if (b->state==NEW_THREAD) {
        if (r->rip!=KFT_GATE+7 || r->rsp!=KWIN_WORKER_TOP-40 || b->current.kind) return false;
#ifdef KWIN_FF_POOL_ENABLED
        if (b->pool_worker) {
            if (!pool_bound(s) || b->parked || b->wake || b->pool_cookie) return false;
        } else
#endif
        if (!permitted(s,(struct event){0,b->fn,0,USER})) return false;
        b->state=ATTACH;
        return advance(s,r);
    }
    u64 ret=0;
    if (r->rip!=BACK+10 || r->rsp!=CHILD_FRAME+8 ||
        !kwin_vm_read(s->owner,&ret,CHILD_FRAME,8) || ret!=BACK ||
        !permitted(s,b->current)) return false;
    if (b->current.kind==USER) return terminate(s,r,(u32)r->r10);
#ifdef KWIN_FF_POOL_ENABLED
    if (b->current.kind==POOL) {
        if (!pool_bound(s) || !b->pool_cookie ||
            !kwin_ff_pool_complete(b->pool,b->p,b->pool_cookie)) return false;
        b->pool_cookie=0;
    }
#endif
    b->current=(struct event){0};
    return advance(s,r);
}
static bool fail(struct kwin_ff_thread *s,struct regs *r,u32 code) {
    const u64 op=r->rax;
    r->rax=(op==KFT_SuspendThread || op==KFT_ResumeThread)?UINT32_MAX:0;
    if (op==KFT_beginthreadex)
        return kwin_crtstrings_error(s->crt,s->bank->p,code==LIMIT?11:code==DENIED?13:22);
    return kwin_process_write_error(s->bank->p,code);
}
static bool overlap(u64 output,u64 va,u64 bytes) {
    return output>=va?output-va<bytes:va-output<4;
}
static bool start(struct kwin_ff_thread *s,struct regs *r,const u64 *a) {
    struct kwin_ff_thread_bank *b=s->bank;
    struct kwin_process *p=b->p;
    const bool crt=r->rax==KFT_beginthreadex;
    const u64 size=crt?(u32)a[1]:a[1];
    const u32 flags=(u32)a[4];
    if (!b->activated || b->reg->initializing) return fail(s,r,NOT_READY);
    if (b->state!=FRESH || p->active!=b->main) return fail(s,r,LIMIT);
    if (a[0]) return fail(s,r,UNSUPPORTED);
    if (!a[2] || (flags&~UINT32_C(0x10004))) return fail(s,r,INVALID);
    if (size>KWIN_WORKER_STACK) return fail(s,r,LIMIT);
    if (a[5] && (!kwin_vm_check(s->owner,a[5],4,KWIN_VM_W) ||
        overlap(a[5],KWIN_WORKER_LOW,KWIN_WORKER_STACK) ||
        overlap(a[5],KWIN_WORKER_TEB,8192) ||
        overlap(a[5],KWIN_TLS_WORKER_BASE,KWIN_TLS_WORKER_BYTES))) return fail(s,r,FAULT);
    if (!permitted(s,(struct event){0,a[2],0,USER})) return fail(s,r,DENIED);
    u64 handle=0;
    u32 error=kwin_ffh_thread_open(s->handles,p->tid+1,KFFH_THREAD_ACCESS,&handle);
    if (error) return fail(s,r,error);
    if (!kwin_thread_arm(s->relay,p,!!(flags&4)) ||
        (a[5] && !kwin_vm_write(s->owner,a[5],&(u32){p->tid+1},4))) return false;
    b->state=NEW_THREAD;
    b->crt=crt;b->fn=a[2];b->parameter=a[3];
    r->rax=handle;
    return true;
}
/* https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getthreadcontext
 * AMD64 only. The signed MOZGLUE requests 0x10000b (control, integer,
 * floating-point). Do not manufacture hardware debug or XSTATE state. */
static bool get_context(struct kwin_ff_thread *s,struct regs *r,u64 h,u64 dest) {
    _Static_assert(sizeof(struct ku_ctx)==1232 &&
        __builtin_offsetof(struct ku_ctx,flags)==48 &&
        __builtin_offsetof(struct ku_ctx,gpr)==120 &&
        __builtin_offsetof(struct ku_ctx,fx)==256,"AMD64 thread context ABI");
    struct kwin_process *p=s->bank->p;
    const kwin_vm *vm=s->owner;
    u32 tid,code;
    if (h==CURRENT || p->active!=s->bank->main) return fail(s,r,UNSUPPORTED);
    u32 e=kwin_ffh_thread_query(s->handles,h,KFFH_THREAD_CONTEXT,&tid,&code);
    if (e) return fail(s,r,e);
    if (tid!=p->tid+1 || code!=259) return fail(s,r,BAD_HANDLE);
    if (dest&15) return fail(s,r,INVALID);
    struct ku_ctx c;
    if (!kwin_vm_check(vm,dest,sizeof c,RW) ||
        kwin_guest_intersects(vm,dest,sizeof c,r->rsp,40) ||
        kwin_guest_intersects(vm,dest,sizeof c,KWIN_WORKER_LOW,KWIN_WORKER_STACK) ||
        kwin_guest_intersects(vm,dest,sizeof c,KWIN_WORKER_TEB,8192) ||
        kwin_guest_intersects(vm,dest,sizeof c,KWIN_TLS_WORKER_BASE,KWIN_TLS_WORKER_BYTES) ||
        !kwin_vm_read(vm,&c,dest,sizeof c)) return fail(s,r,FAULT);
    const u32 fields=c.flags&15u;
    if (!fields || (c.flags&~15u)!=0x100000u) return fail(s,r,INVALID);
    struct regs u;
    u8 fx[512];
    e=kwin_thread_suspended(s->relay,p,tid,&u,fx);
    if (e) return fail(s,r,e);
    if (fields&1) {
        c.cs=0x23;c.ss=0x1b;c.eflags=(u32)u.rflags;
        c.ip=u.rip;c.gpr[4]=u.rsp;
    }
    if (fields&2) {
        const u64 gpr[16]={u.rax,u.rcx,u.rdx,u.rbx,c.gpr[4],u.rbp,u.rsi,u.rdi,
                           u.r8,u.r9,u.r10,u.r11,u.r12,u.r13,u.r14,u.r15};
        memcpy(c.gpr,gpr,sizeof gpr);
    }
    if (fields&4) c.ds=c.es=c.fs=c.gs=0x1b;
    if (fields&8) {
        memcpy(c.fx,fx,sizeof c.fx);
        memcpy(&c.mxcsr,c.fx+24,sizeof c.mxcsr);
    }
    if (!kwin_vm_write(s->owner,dest,&c,sizeof c)) return false;
    r->rax=1;
    return true;
}
bool kwin_ff_thread_call(struct kwin_ff_thread *s,struct kwin_process *p,struct regs *r) {
    if (!mapped(s) || !s->bank->entered || !s->bank->bound || s->bank->p!=p ||
        p->vm!=s->owner || !kwin_process_ready(p) || !kwin_thread_is_running(s->relay,p) ||
        !s->bank->reg->linked || s->bank->reg->failed ||
        !r || r->vec!=0x80 || r->cs!=0x23 || r->ss!=0x1b || r->err ||
        /* x86 IRQ restart may set RF before this one guest gate executes.
         * Under TCG a MOV + INT in the same block can retain it. Consume
         * only this transient bit at our exact supervisor-started gate;
         * no API caller or return gate may change its flags contract. */
        ((r->rflags&~UINT64_C(0x8d5))!=0x202 &&
         !(r->rax==KFT_GATE_OP && r->rip==KFT_GATE+7 && r->rflags==0x10202 &&
           (s->bank->state==NEW_THREAD
#ifdef KWIN_FF_POOL_ENABLED
            || (s->bank->state==BODY && s->bank->pool_worker &&
                s->bank->parked && s->bank->wake)
#endif
           ))) ||
        r->rsp<p->active->stack_limit || r->rsp>p->active->stack_top-40) return false;
    if (r->rax==KFT_GATE_OP) return gateway(s,r);
    const struct route *fn=route(r->rax);
    u64 a[12];
    if (!fn || !kwin_invoke_args(p->vm,r,fn->argc,a)) return false;
    switch (fn->op) {
    case KFT_GetThreadContext: return get_context(s,r,a[0],a[1]);
    case KFT_CreateThread: case KFT_beginthreadex: return start(s,r,a);
    case KFT_ExitThread: case KFT_endthreadex:
        if (p->active==s->bank->main || (fn->op==KFT_endthreadex && !s->bank->crt))
            return false;
        return terminate(s,r,(u32)a[0]);
    case KFT_DisableThreadLibraryCalls: {
        const struct kwin_dll_registry *reg=s->bank->reg;
        for (u32 k=1;k<reg->count;++k) {
            const struct kwin_dll_module *m=reg->modules+k;
            if (m->kind!=KWIN_DLL_PRIVATE || m->base!=a[0]) continue;
            if ((s->bank->static_tls&(1u<<k)) || s->bank->state!=FRESH)
                return fail(s,r,INVALID);
            s->bank->disabled|=1u<<k;
            r->rax=1;
            return true;
        }
        return fail(s,r,BAD_HANDLE);
    }
    case KFT_SuspendThread: case KFT_ResumeThread: {
        if (a[0]==CURRENT) return fail(s,r,UNSUPPORTED);
        u32 tid,code,previous;
        u32 e=kwin_ffh_thread_query(s->handles,a[0],2,&tid,&code);
        if (!e) e=kwin_thread_hold(s->relay,p,tid,fn->op==KFT_SuspendThread,&previous);
        if (e) return fail(s,r,e);
        r->rax=previous;
        return true;
    }
    default: return false;
    }
}
