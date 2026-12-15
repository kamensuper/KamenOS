/* Separate opt-in exercise of the general signed worker provider with both
 * signed runtime DLLs and a fixed (non-PE) KamenOS application callback. */
#include "kwin_ff_worker.h"
#include "kwin_ff_duo.h"
#define MARKER UINT64_C(0x40027124)
#define RX (KWIN_VM_R|KWIN_VM_X)
extern const u8 kwin_ff_duo_driver[4096];
#define LABEL(x) extern const u8 kwin_ff_w_##x[]
LABEL(start); LABEL(spawn); LABEL(resume); LABEL(wait); LABEL(query); LABEL(close);
LABEL(return); LABEL(entry); LABEL(tid); LABEL(end); LABEL(context);
#undef LABEL
static u64 label(const u8 *ptr) {
    u64 off=(uintptr_t)ptr-(uintptr_t)kwin_ff_duo_driver;
    return off<4096?KFP_DRIVER+off:0;
}
#define PC(x) label(kwin_ff_w_##x)
static bool approved(void *ctx,const kwin_vm *owner,u64 dest) {
    const struct kwin_ff_worker *w=ctx;
    if (!w || !w->running || owner!=w->p->vm ||
        !kwin_ff_live_image(w->guard,owner,KFP_BASE)) return false;
    if (dest!=PC(entry)) return kwin_ff_live_target(w->guard,owner,dest);
    /* Only the protected KamenOS driver's exact callback, never a generic
     * RX permission or authority conferred on the signed DLLs. */
    u8 bytes[96];
    return dest==KFP_DRIVER+0x200 && kwin_vm_check(owner,dest,sizeof bytes,RX) &&
        !kwin_vm_check(owner,dest,sizeof bytes,KWIN_VM_W) &&
        kwin_vm_read(owner,bytes,dest,sizeof bytes) &&
        !memcmp(bytes,kwin_ff_duo_driver+0x200,sizeof bytes);
}
static bool notify(void *ctx,const kwin_vm *owner,u64 module,u64 dest,bool is_tls) {
    struct kwin_ff_worker *w=ctx;
    if (!w || !w->running || !w->p->active || w->p->active->tid!=2003 ||
        w->p->active->teb!=KWIN_WORKER_TEB || owner!=w->p->vm || is_tls ||
        !kwin_ff_live_image(w->guard,owner,module)) return false;
    const u32 j=module==KFR_BASE?0:1;
    const struct kwin_dll_module *m=w->n->reg.modules+2+j;
    u64 entry=0;
    return m->base==module && m->entry_rva==(j?0x44a0u:0x1ba60u) &&
        dest==m->base+m->entry_rva &&
        kwin_vm_read(owner,&entry,KFP_DRIVER+4096+8*j,8) && entry==dest &&
        kwin_vm_check(owner,dest,1,RX) && !kwin_vm_check(owner,dest,1,KWIN_VM_W);
}
bool kwin_ff_worker_prepare(struct kwin_ff_worker *w,struct kwin_ff_namespace *n,
                struct kwin_ff_live *g,struct kwin_process *p,struct kwin_memory *m) {
    if (!w || w->n || !n || !g || !p || p->active || p->pid!=1001 || p->tid!=2002 ||
        !p->vm || !m || kwin_vm_cr3(p->vm) || !kwin_memory_owned_by(m,p) ||
        PC(start)!=KFP_DRIVER+0x100 || PC(entry)!=KFP_DRIVER+0x200) return false;
    *w=(struct kwin_ff_worker){.n=n,.p=p,.guard=g};
    if (!kwin_ff_handles_enable(&n->handles,p->vm) ||
        !kwin_ff_wait_enable(&n->wait,&n->handles) ||
        !kwin_ff_thread_enable(&w->t,&n->handles,&n->local,&n->crtstrings) ||
        !kwin_ff_thread_prepare(&w->t,p,m,&n->reg,NULL)) return false;
    w->relay=w->t.relay;
    return true;
}
void kwin_ff_worker_close(struct kwin_ff_worker *w) {
    if (!w) return;
    kwin_ff_thread_release(&w->t);
    if (w->n) kwin_ff_handles_release(&w->n->handles);
    *w=(struct kwin_ff_worker){0};
}
bool kwin_ff_worker_service(struct kwin_ff_worker *w,struct regs *r,bool *claimed) {
    if (!w || !w->running || !r || !claimed || !w->n || !w->p || !w->guard ||
        !kwin_thread_is_running(w->relay,w->p) || !kwin_ff_live_image(w->guard,w->p->vm,KFP_BASE) ||
        r->cs!=0x23 || r->ss!=0x1b || r->vec!=0x80 || r->err) return false;
    struct kwin_process *p=w->p;
    const struct kwin_thread_view *t=p->active;
    if (r->rsp<t->stack_limit || r->rsp>t->stack_top-40) return false;
    const bool main=t==w->primary;
    const u64 op=r->rax;
    *claimed=true;
    if (op==KFT_GATE_OP || op==KFT_endthreadex) {
        if (main) return false;
        if (op==KFT_endthreadex) {
            u64 ret;
            if (r->rcx!=MARKER || r->rsp!=KWIN_WORKER_TOP-136 ||
                !kwin_vm_read(p->vm,&ret,r->rsp,8) || ret!=PC(end)) return false;
        }
        if (!kwin_ff_thread_call(&w->t,p,r)) return false;
        const u64 pc[]={KFR_BASE+0x1ba60,KFP_BASE+0x44a0,KFP_BASE+0x44a0,KFR_BASE+0x1ba60};
        if (r->rip==pc[0] || r->rip==pc[1]) {
            if (w->events>=4 || r->rip!=pc[w->events] || r->rdx!=(w->events<2?2u:3u) ||
                r->r8 || r->rcx!=(r->rip==pc[0]?KFR_BASE:KFP_BASE)) return false;
            ++w->events;
        }
        return true;
    }
    if (op!=KFT_beginthreadex && op!=KFT_GetThreadContext && op!=KFT_ResumeThread && op!=KWIN_FF_WAIT_OP &&
        op!=KFWS_GetExitCodeThread && op!=KFFH_CloseHandle && op!=0x201) {
        *claimed=false; return true;
    }
    u64 args[12],ret=0;
    if (!kwin_invoke_args(p->vm,r,op==KFT_beginthreadex?6:2,args) ||
        !kwin_vm_read(p->vm,&ret,r->rsp,8)) return false;
    if (op==0x201) {
        if (ret!=PC(tid)) { *claimed=false; return true; }
        return !main && w->events==2 && r->rsp==KWIN_WORKER_TOP-136 &&
            kwin_process_call(p,r) && r->rax==p->tid+1;
    }
    if (op==KFT_GetThreadContext) {
        if (!main || ret!=PC(context) || w->stage!=1 || args[0]!=w->public_handle ||
            r->rsp!=p->layout.rsp-96-1280 || args[1]!=r->rsp+40 ||
            !kwin_ff_thread_call(&w->t,p,r) || r->rax!=1) return false;
        w->stage=6;
        return true;
    }
    if (!main || r->rsp!=p->layout.rsp-96) return false;
    switch (op) {
    case KFT_beginthreadex:
        if (ret!=PC(spawn) || w->stage || args[0] || args[1] ||
            args[2]!=PC(entry) || args[3]!=0x7124 || args[4]!=4 || args[5]!=r->rsp+64 ||
            !kwin_ff_thread_call(&w->t,p,r) || !r->rax) return false;
        w->public_handle=r->rax;
        w->stage=1;
        return true;
    case KFT_ResumeThread:
        if (ret!=PC(resume) || w->stage!=6 || args[0]!=w->public_handle ||
            !kwin_ff_thread_call(&w->t,p,r) || r->rax!=1) return false;
        w->stage=2;
        return true;
    case KWIN_FF_WAIT_OP:
        if (ret!=PC(wait) || w->stage!=2 || args[0]!=w->public_handle || args[1]!=1500 ||
            !kwin_ff_wait_call(&w->n->wait,p,w->relay,r)) return false;
        w->stage=3;
        return true;
    case KFWS_GetExitCodeThread:
        if (ret!=PC(query) || w->stage!=3 || w->events!=4 || args[0]!=w->public_handle ||
            args[1]!=r->rsp+68 || !kwin_ff_wait_call(&w->n->wait,p,w->relay,r) ||
            r->rax!=1) return false;
        w->stage=4;
        return true;
    case KFFH_CloseHandle:
        if (ret!=PC(close) || w->stage!=4 || args[0]!=w->public_handle ||
            !kwin_ff_handles_call(&w->n->handles,p,r) || r->rax!=1) return false;
        w->stage=5;
        return true;
    }
    return false;
}
struct run { kwin_service_fn service; void *ctx; struct kwin_ff_worker *w; };
static bool call(void *ctx,struct regs *r) {
    struct run *u=ctx;
    const u64 op=r->rax;
    const bool ok=u->service(u->ctx,r);
    if (!ok) klog("KWIN-SPAWN: refused=%lx rip=%lx rsp=%lx flags=%lx tid=%u stage=%u events=%u",
        op,r->rip,r->rsp,r->rflags,u->w->p->active->tid,u->w->stage,u->w->events);
    return ok;
}
static bool schedule(void *ctx,struct regs *r,u8 *fx,struct kwin_resume *next) {
    struct run *u=ctx;
    if (!u || !u->w || !u->w->running || !kwin_thread_schedule(u->w->relay,r,fx,next))
        return false;
    const struct kwin_thread_view *t=u->w->p->active;
    if (!t || !kwin_thread_is_running(u->w->relay,u->w->p) ||
        (next->vm && (next->vm!=u->w->p->vm || next->teb!=t->teb)) ||
        r->rsp<t->stack_limit || r->rsp>=t->stack_top) return false;
    return true;
}
bool kwin_ff_worker_run(struct kwin_ff_worker *w,kwin_service_fn service,void *ctx) {
    if (!w || !service || !ctx || !w->relay || w->primary ||
        w->p->active || w->running || w->complete || w->stage || w->events ||
        !w->guard->duo || w->guard->duo_active || w->guard->duo_relay ||
        w->n->cs.relay || w->n->cs.pending[0] || w->n->cs.pending[1] ||
        kwin_ff_local_pending(&w->n->local) || kwin_crtinit_pending(&w->n->crtinit)) return false;
    if (!kwin_ff_thread_bind(&w->t,w,approved,notify) ||
        !kwin_ff_thread_activate(&w->t) || !kwin_ff_thread_enter(&w->t)) return false;
    w->primary=w->p->active;
    w->running=true;
    w->n->cs.relay=w->relay;
    w->guard->duo_active=2;
    w->guard->duo_relay=w->relay;
    struct run u={service,ctx,w};
    const struct kwin_enter_options opt={
        .service=call,.schedule=schedule,.teb=w->p->layout.teb,.tick_limit=300,.call_limit=2048
    };
    kwin_result out={0};
    int status=kwin_enter_ex(kwin_vm_cr3(w->p->vm),PC(start),w->p->layout.rsp,NULL,&u,&out,&opt);
    struct kwin_switches counts={0};
    kwin_thread_stats(w->relay,&counts);
    const bool success=status==KWIN_EXIT && !out.error && out.cs==0x23 && out.vector==0x80 &&
        out.rip==PC(return) && out.exit_code==MARKER && w->p->active==w->primary &&
        w->events==4 && w->stage==5 && kwin_ff_thread_drained(&w->t) && !w->n->handles.active && !counts.live_handles &&
        counts.switches>=2 && counts.ran_worker && !counts.stale && counts.worker_code==MARKER &&
        !kwin_ff_local_pending(&w->n->local) && !kwin_crtinit_pending(&w->n->crtinit) &&
        !w->n->unwind.event.awaiting && !w->n->unwind.terminal &&
        !w->n->cs.pending[0] && !w->n->cs.pending[1];
    klog("KWIN-SPAWN: status=%u cs=%lx vector=%lx rip=%lx result=%lx calls=%lu events=%u switches=%u waits=%u wakes=%u handles=%u success=%u",
        (u32)status,out.cs,out.vector,out.rip,out.exit_code,out.calls,w->events,
        counts.switches,counts.waits,counts.wakes,w->n->handles.active,(u32)success);
    if (!kwin_ff_thread_leave(&w->t)) return false;
    w->n->cs.relay=NULL;
    w->guard->duo_active=0;
    w->guard->duo_relay=NULL;
    w->running=false;
    w->complete=success;
    return success;
}
