/* One guarded worker in the opt-in paired runtime process. No changes to
 * the ordinary provider allowlist or to the five-image entry policy.
 * All new callsites are in the immutable driver, not a PE or guest table. */
#include "kwin_ff_worker.h"
#include "kwin_ff_duo.h"
#include "../dll/kwin_bytes.h"

#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define MARKER UINT64_C(0x40027124)
extern const u8 kwin_ff_duo_driver[4096];
#define LABEL(x) extern const u8 kwin_ff_w_##x[]
LABEL(start); LABEL(spawn); LABEL(wait); LABEL(query); LABEL(close); LABEL(return);
LABEL(entry); LABEL(tid); LABEL(check_a); LABEL(check_b); LABEL(check_c); LABEL(check_d);
LABEL(notify_a); LABEL(notify_b); LABEL(notify_c); LABEL(notify_d);
#undef LABEL
static u64 label(const u8 *ptr) {
    u64 off=(uintptr_t)ptr-(uintptr_t)kwin_ff_duo_driver;
    return off<4096?KFP_DRIVER+off:0;
}
#define PC(x) label(kwin_ff_w_##x)
static bool valid_duo(const struct kwin_ff_worker *w) {
    if (!w || !w->n || !w->p || !w->guard || w->n->owner!=w->p->vm ||
        w->n->reg.count!=4 || !w->n->reg.linked || w->n->reg.failed ||
        w->p->image_base!=KFP_DRIVER || w->p->tid!=2002 || w->p->pid!=1001) return false;
    /* Neither of these two exact DLLs has static TLS. Do not silently
     * omit static TLS setup when a different image is proposed. */
    for (u32 j=0;j<2;j++) {
        const struct kwin_dll_module *m=w->n->reg.modules+2+j;
        if (m->base!=(j?KFP_BASE:KFR_BASE) || !m->image || !m->plan ||
            m->image_size!=(j?KFP_SIZE:KFR_SIZE)) return false;
        const u32 pe=kd32(m->image+0x3c);
        if (!kdspan(pe,24+112+16*8,m->image_size) || kd64(m->image+pe+24+112+9*8))
            return false;
        u64 entry=0;
        if (!kwin_vm_read(w->p->vm,&entry,KFP_DRIVER+4096+8*j,8) ||
            entry!=m->base+m->entry_rva || !kwin_vm_check(w->p->vm,entry,1,RX)) return false;
    }
    return true;
}
bool kwin_ff_worker_prepare(struct kwin_ff_worker *w,struct kwin_ff_namespace *n,
                struct kwin_ff_live *g,struct kwin_process *p,struct kwin_memory *m) {
    if (!w || w->n || !n || !g || !p || p->active || !p->vm || !m ||
        kwin_vm_cr3(p->vm) || !kwin_memory_owned_by(m,p) ||
        PC(start)!=KFP_DRIVER+0x100 || PC(entry)!=KFP_DRIVER+0x200) return false;
    *w=(struct kwin_ff_worker){.n=n,.p=p,.guard=g};
    if (!valid_duo(w) || !kwin_ff_handles_enable(&n->handles,p->vm) ||
        !kwin_ff_wait_enable(&n->wait,&n->handles)) return false;
    w->relay=kwin_thread_open(p,m,8192);
    if (!w->relay || !kwin_thread_is_running(w->relay,p)) return false;
    w->primary=p->active;
    p->active=NULL; /* primary-only seal, guard bind and process attach */
    return true;
}
void kwin_ff_worker_close(struct kwin_ff_worker *w) {
    if (!w) return;
    if (w->relay) kwin_thread_close(w->relay);
    if (w->n) kwin_ff_handles_release(&w->n->handles);
    *w=(struct kwin_ff_worker){0};
}
static bool event(struct kwin_ff_worker *w,struct regs *r) {
    const u64 labels[]={PC(check_a),PC(check_b),PC(check_c),PC(check_d)};
    const u64 calls[]={PC(notify_a),PC(notify_b),PC(notify_c),PC(notify_d)};
    const u32 i=w->events;
    if (i>=4 || r->rip!=labels[i] || r->rsp!=KWIN_WORKER_TOP-80 ||
        r->r10!=i+1 || !r->r11 || !w->stage || w->stage>2) return false;
    const u32 module=(i==1 || i==2);
    u8 inst[6];
    const u64 ret=calls[i];
    if (!kwin_vm_read(w->p->vm,inst,ret-6,6) || inst[0]!=0xff || inst[1]!=0x15 ||
        ret+(int64_t)(int32_t)kd32(inst+2)!=KFP_DRIVER+4096+module*8 ||
        !valid_duo(w)) return false;
    ++w->events;
    klog("KWIN-WORKER: notify=%u module=%u reason=%u tid=%u teb=%lx result=%lx",
         i+1,3+module,i<2?2:3,w->p->active->tid,w->p->active->teb,r->r11);
    return true;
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
    if (op==0x412) return !main && event(w,r);
    if (op==0x341) {
        if (main || w->events!=4 || r->rsp!=KWIN_WORKER_TOP-72 || r->rcx!=MARKER ||
            !kwin_ff_local_worker_empty(&w->n->local,p) ||
            !kwin_crtstrings_drop_thread(&w->n->crtstrings,p) ||
            !kwin_ffh_thread_complete(&w->n->handles,p,(u32)r->rcx)) return false;
        return kwin_thread_service(w->relay,r);
    }
    if (op!=0x340 && op!=KWIN_FF_WAIT_OP && op!=KFWS_GetExitCodeThread &&
        op!=KFFH_CloseHandle && op!=0x201) {
        *claimed=false; return true;
    }
    u64 args[12],ret=0;
    if (!kwin_invoke_args(p->vm,r,op==0x340?6:2,args) ||
        !kwin_vm_read(p->vm,&ret,r->rsp,8)) return false;
    if (op==0x201) {
        if (ret!=PC(tid)) { *claimed=false; return true; }
        return !main && w->events==2 && r->rsp==KWIN_WORKER_TOP-88 &&
            kwin_process_call(p,r) && r->rax==p->tid+1;
    }
    if (!main || r->rsp!=p->layout.rsp-96) return false;
    switch (op) {
    case 0x340:
        if (ret!=PC(spawn) || w->stage || args[0] || args[1] ||
            args[2]!=PC(entry) || args[3]!=0x7124 || args[4] || args[5]!=r->rsp+64 ||
            !kwin_thread_service(w->relay,r) || !kwin_thread_transfer(w->relay,p,r->rax) ||
            kwin_ffh_thread_open(&w->n->handles,p->tid+1,KFFH_THREAD_ACCESS,&w->public_handle))
            return false;
        r->rax=w->public_handle;
        w->stage=1;
        return true;
    case KWIN_FF_WAIT_OP:
        if (ret!=PC(wait) || w->stage!=1 || args[0]!=w->public_handle || args[1]!=1500 ||
            !kwin_ff_wait_call(&w->n->wait,p,w->relay,r)) return false;
        w->stage=2;
        return true;
    case KFWS_GetExitCodeThread:
        if (ret!=PC(query) || w->stage!=2 || w->events!=4 || args[0]!=w->public_handle ||
            args[1]!=r->rsp+68 || !kwin_ff_wait_call(&w->n->wait,p,w->relay,r) ||
            r->rax!=1) return false;
        w->stage=3;
        return true;
    case KFFH_CloseHandle:
        if (ret!=PC(close) || w->stage!=3 || args[0]!=w->public_handle ||
            !kwin_ff_handles_call(&w->n->handles,p,r) || r->rax!=1) return false;
        w->stage=4;
        return true;
    }
    return false;
}
struct run { kwin_service_fn service; void *ctx; struct kwin_ff_worker *w; };
static bool call(void *ctx,struct regs *r) {
    struct run *u=ctx;
    const u64 op=r->rax;
    const bool ok=u->service(u->ctx,r);
    if (!ok) klog("KWIN-WORKER: refused=%lx rip=%lx rsp=%lx tid=%u stage=%u events=%u",
        op,r->rip,r->rsp,u->w->p->active->tid,u->w->stage,u->w->events);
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
    if (!w || !service || !ctx || !valid_duo(w) || !w->relay || !w->primary ||
        w->p->active || w->running || w->complete || w->stage || w->events ||
        !w->guard->duo || w->guard->duo_active || w->guard->duo_relay ||
        w->n->cs.relay || w->n->cs.pending[0] || w->n->cs.pending[1] ||
        kwin_ff_local_pending(&w->n->local) || kwin_crtinit_pending(&w->n->crtinit)) return false;
    w->running=true;
    w->p->active=w->primary;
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
        w->events==4 && w->stage==4 && !w->n->handles.active && !counts.live_handles &&
        counts.switches>=2 && counts.ran_worker && !counts.stale && counts.worker_code==MARKER &&
        !kwin_ff_local_pending(&w->n->local) && !kwin_crtinit_pending(&w->n->crtinit) &&
        !w->n->unwind.event.awaiting && !w->n->unwind.terminal &&
        !w->n->cs.pending[0] && !w->n->cs.pending[1];
    klog("KWIN-WORKER: status=%u cs=%lx vector=%lx rip=%lx result=%lx calls=%lu events=%u switches=%u waits=%u wakes=%u handles=%u success=%u",
        (u32)status,out.cs,out.vector,out.rip,out.exit_code,out.calls,w->events,
        counts.switches,counts.waits,counts.wakes,w->n->handles.active,(u32)success);
    w->p->active=NULL;
    w->n->cs.relay=NULL;
    w->guard->duo_active=0;
    w->guard->duo_relay=NULL;
    w->running=false;
    w->complete=success;
    return success;
}
