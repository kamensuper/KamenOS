/* Probe only. Two fixed KamenOS drivers. No extra PE admissions. */
#include "kwin_ff_childproof.h"
#include "kwin_ff_namespace.h"
#include "kwin_ff_duo.h"
#include "kwin_ff_thread.h"
#define MARKER UINT64_C(0x00c41234)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define PROCESS_TOP UINT64_C(0x70000000)
#define PRIVATE UINT64_C(0x6fffdb00)
extern const u8 kwin_ff_duo_driver[4096],kwin_fc_page[4096];
#define LABEL(x) extern const u8 kwin_fc_##x[]
LABEL(parent); LABEL(create); LABEL(peek); LABEL(resume); LABEL(wait); LABEL(status);
LABEL(close_thread); LABEL(close_process); LABEL(return);
LABEL(child); LABEL(pid); LABEL(tid); LABEL(exit);
#undef LABEL
static u64 label(const u8 *ptr,const u8 *start) {
    u64 off=(uintptr_t)ptr-(uintptr_t)start;
    return off<4096?KFP_DRIVER+off:0;
}
#define PC(x) label(kwin_fc_##x,kwin_ff_duo_driver)
#define CHILD(x) label(kwin_fc_##x,kwin_fc_page)
static bool permit(void *ctx,const struct kwin_process *c,u64 entry,const struct regs *terminal) {
    struct kwin_ff_childproof *w=ctx;
    if (!w || !c || c!=&w->child || c->vm!=w->vm || entry!=KFP_DRIVER+0x800 ||
        c->image_base!=KFP_DRIVER || c->pid!=1002 || c->tid!=2004 ||
        !kwin_vm_check(w->vm,KFP_DRIVER,4096,RX) || kwin_vm_check(w->vm,KFP_DRIVER,4096,KWIN_VM_W) ||
        !kwin_vm_read(w->vm,w->page,KFP_DRIVER,4096) || memcmp(w->page,kwin_fc_page,4096)) return false;
    if (!terminal) return true;
    u64 ret;
    return w->stage[1]==2 && terminal->rax==KFC_ExitProcess && terminal->rcx==MARKER &&
        terminal->rsp==c->layout.rsp-48 && kwin_vm_read(w->vm,&ret,terminal->rsp,8) && ret==CHILD(exit);
}
bool kwin_ff_childproof_prepare(struct kwin_ff_childproof *w,struct kwin_process *p,
          struct kwin_ff_namespace *n,const struct kwin_startup_request *base) {
    if (!w || w->slot || w->vm || !p || !n || !base || n->owner!=p->vm ||
        p->stack_top!=PROCESS_TOP || p->pid!=1001 || p->tid!=2002 ||
        PC(parent)!=KFP_DRIVER+0x400 || CHILD(child)!=KFP_DRIVER+0x800) return false;
    w->parent=p;w->n=n;
    w->vm=kwin_vm_create();
    struct kwin_startup_request child=*base;
    child.pid=1002;child.tid=2004;
    child.image_path="C:\\KamenOS\\childcheck.exe";
    child.image_bytes=4096;
    child.stack_limit=PROCESS_TOP-65536;
    const struct kwin_startup_module mod={child.image_path,KFP_DRIVER,4096,0x800};
    child.modules=&mod;child.module_count=1;
    if (!w->vm || !kwin_invoke_map(w->vm) || !kwin_vm_map(w->vm,KFP_DRIVER,4096,RX,kwin_fc_page,4096) ||
        !kwin_vm_map(w->vm,child.stack_limit,65536,RW,NULL,0) ||
        !kwin_process_map(&w->child,w->vm,&child) || !kwin_vm_seal(w->vm) ||
        !kwin_ff_handles_enable(&n->handles,p->vm) ||
        !kwin_ff_job_enable(&n->job,&n->handles,&n->crtinit)) return false;
    w->slot=kwin_ff_child_open(&n->job,p,&w->child,CHILD(child),permit,w);
    return w->slot && kwin_ff_child_import(w->slot,"kernel32.dll","CreateProcessW",0)==
        kwin_invoke_address(KFC_CreateProcessW);
}
void kwin_ff_childproof_release(struct kwin_ff_childproof *w) {
    if (!w) return;
    if (w->slot) kwin_ff_child_close(w->slot,NULL);
    if (w->n) kwin_ff_handles_release(&w->n->handles);
    kwin_process_release(&w->child);
    if (w->vm) kwin_vm_destroy(w->vm);
    *w=(struct kwin_ff_childproof){0};
}
static bool service(void *ctx,struct regs *r) {
    struct kwin_ff_childproof *w=ctx;
    struct kwin_process *p=kwin_ff_child_current(w->slot);
    if (!p || !r || r->cs!=0x23 || r->ss!=0x1b || r->vec!=0x80 || r->err) return false;
    const u32 lane=p==&w->child?1:0, stage=w->stage[lane];
    const u64 parent[]={PC(create),PC(peek),PC(resume),PC(wait),PC(status),PC(close_thread),PC(close_process)};
    const u64 child[]={CHILD(pid),CHILD(tid),CHILD(exit)};
    const u64 pops[]={KFC_CreateProcessW,KWIN_FF_WAIT_OP,KFT_ResumeThread,KWIN_FF_WAIT_OP,
                      KFJ_GetExitCodeProcess,KFFH_CloseHandle,KFFH_CloseHandle};
    const u64 cops[]={0x200,0x201,KFC_ExitProcess};
    u64 ret;
    if (stage>=(lane?ARRAY_LEN(child):ARRAY_LEN(parent)) ||
        r->rsp!=p->layout.rsp-(lane?48u:352u) || !kwin_vm_read(p->vm,&ret,r->rsp,8) ||
        ret!=(lane?child:parent)[stage] || r->rax!=(lane?cops:pops)[stage]) return false;
    bool claimed=false;
    if (!kwin_ff_child_call(w->slot,p,r,&claimed)) return false;
    if (!claimed && !((lane && stage<2 && kwin_process_call(p,r)) ||
                      (!lane && stage>=5 && kwin_ff_handles_call(&w->n->handles,p,r)))) return false;
    ++w->stage[lane];
    return true;
}
static bool schedule(void *ctx,struct regs *r,u8 *fx,struct kwin_resume *next) {
    struct kwin_ff_childproof *w=ctx;
    return kwin_ff_child_schedule(w->slot,r,fx,next);
}
bool kwin_ff_childproof_run(struct kwin_ff_childproof *w) {
    if (!w || !w->slot || !kwin_ff_child_bind(w->slot)) return false;
    const struct kwin_enter_options opt={
        .service=service,.schedule=schedule,.teb=w->parent->layout.teb,.tick_limit=300,.call_limit=32
    };
    kwin_result out={0};
    int status=kwin_enter_ex(kwin_vm_cr3(w->parent->vm),PC(parent),w->parent->layout.rsp,NULL,w,&out,&opt);
    struct kwin_ff_child_stats stats={0};
    bool clean=kwin_ff_child_drained(w->slot);
    kwin_ff_child_close(w->slot,&stats);w->slot=NULL;
    u32 parent=0,child=0;
    bool isolated=kwin_vm_read(w->parent->vm,&parent,PRIVATE,4) && parent==0x152467 &&
                  kwin_vm_read(w->child.vm,&child,PRIVATE,4) && child==0x216574;
    const bool success=clean && isolated && status==KWIN_EXIT && !out.error && out.cs==0x23 &&
        out.vector==0x80 && out.rip==PC(return) && out.exit_code==MARKER && out.calls==11 &&
        stats.status==MARKER && stats.retired && stats.resumes==1 && stats.waits==stats.wakes &&
        w->stage[0]==7 && w->stage[1]==3 && !w->n->handles.active;
    klog("KWIN-CHILD: status=%u cs=%lx vector=%lx rip=%lx result=%lx calls=%lu stages=%u,%u switches=%u observed=%u waits=%u wakes=%u handles=%u isolated=%u success=%u",
        (u32)status,out.cs,out.vector,out.rip,out.exit_code,out.calls,w->stage[0],w->stage[1],
        stats.switches,stats.observed,stats.waits,stats.wakes,w->n->handles.active,(u32)isolated,(u32)success);
    return success;
}
