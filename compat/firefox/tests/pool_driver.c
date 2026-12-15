/* One opt-in, fixed, import-checked PE. No user-controlled image, module,
 * target set, memory, or filesystem. Not a launcher and not proof of Firefox. */
#include "../kwin_ff_thread.h"
#include "../kwin_ff_pool.h"
#include "../kwin_ff_wait.h"
#include "../../dll/kwin_dll_vm.h"
#include "kwin_bind.h"
#include "kwin_usage.h"
#include "kwin-pool/fixture.h"

#define IMAGE UINT64_C(0x400000)
#define MAIN_TOP UINT64_C(0x70000000)
#define MAIN_BYTES UINT64_C(65536)
#define MAIN_LOW (MAIN_TOP - MAIN_BYTES)
enum { RW=KWIN_VM_R|KWIN_VM_W, RX=KWIN_VM_R|KWIN_VM_X,
       MODULE_EX=0x249, THREAD_ID=0x201, LAST_ERROR=0x204 };
struct probe {
    kwin_vm *vm;
    struct kwin_pe_plan plan;
    u8 *image;
    struct kwin_link_workspace workspace;
    struct kwin_process p;
    struct kwin_memory *memory;
    struct kwin_ff_handles handles;
    struct kwin_ff_wait wait;
    struct kwin_ff_local local;
    struct kwin_crtstrings crt;
    struct kwin_ff_thread thread;
    struct kwin_ff_pool pool;
    struct kwin_usage usage;
    u32 samples;
    struct kwin_dll_registry reg;
    u32 stage,mask,denied,targets,jobs,drains;
    bool got_ref,deferred;
};

static u64 builtin(void *ctx,const char *dll,const char *name,u16 ordinal) {
    struct probe *s=ctx;
    if (!name || ordinal || strcmp(dll,"kernel32.dll")) return 0;
    if (!strcmp(name,"ExitProcess")) return KWIN_BRIDGE_VA+KWIN_EXITPROCESS_OFF;
    if (!strcmp(name,"GetCurrentThreadId")) return kwin_invoke_address(THREAD_ID);
    if (!strcmp(name,"GetLastError")) return kwin_invoke_address(LAST_ERROR);
    if (!strcmp(name,"GetModuleHandleExW")) return kwin_invoke_address(MODULE_EX);
    if (!strcmp(name,"GetProcessTimes")) return kwin_usage_import(&s->usage,dll,name,ordinal);
    u64 pc=kwin_ff_pool_import(&s->pool,dll,name,ordinal);
    if (!pc) pc=kwin_ff_handles_import(&s->handles,dll,name,ordinal);
    if (!pc) pc=kwin_ff_wait_import(&s->wait,dll,name,ordinal);
    return pc;
}
/* Real guest code symbols measured from the exact object that is stripped
 * and embedded. Not an arbitrary executable-page allowlist. */
static bool approved(void *ctx,const kwin_vm *vm,u64 pc) {
    struct probe *s=ctx;
    if (!s || vm!=s->vm || !kwin_vm_cr3(vm) || pc<IMAGE ||
        pc>=IMAGE+s->plan.image_size || !kwin_vm_check(vm,pc,1,RX) ||
        kwin_vm_check(vm,pc,1,KWIN_VM_W)) return false;
    for (u32 j=0;j<ARRAY_LEN(pool_targets);j++) if (pool_targets[j]==pc) {
        s->targets|=1u<<j;
        return true;
    }
    if (pc==pool_rejected) ++s->denied;
    return false;
}
static bool no_dll(void *ctx,const kwin_vm *vm,u64 base,u64 pc,bool tls) {
    (void)ctx; (void)vm; (void)base; (void)pc; (void)tls;
    return false;
}
static bool dispatch(struct probe *s,struct regs *r) {
    u64 op=r->rax,args[12];
    struct kwin_process *p=&s->p;
    const struct kwin_thread_view *t=p->active;
    if ((r->cs&3)!=3 || !t || !kwin_thread_is_running(s->thread.relay,p) ||
        r->rsp<t->stack_limit || r->rsp>=t->stack_top) return false;
    if (op==KFT_GATE_OP) return kwin_ff_thread_call(&s->thread,p,r);
    if (kwin_ff_pool_op(op)) {
        if (!kwin_ff_pool_call(&s->pool,p,r)) return false;
        s->mask|=1u<<(op-KFPOOL_CreateThreadpoolWork);
        if (op==KFPOOL_FreeLibraryWhenCallbackReturns)
            s->deferred=s->got_ref && s->reg.modules[1].refs==1 &&
                        s->pool.release==KWIN_BRIDGE_VA;
        if (s->pool.drain) ++s->drains;
        return true;
    }
    if (op==KFFH_SetEvent || op==KFFH_CreateEventW || op==KFFH_CloseHandle)
        return kwin_ff_handles_call(&s->handles,p,r);
    if (op==KWIN_FF_WAIT_OP || op==KFWS_Sleep)
        return kwin_ff_wait_call(&s->wait,p,s->thread.relay,r);
    if (op==THREAD_ID || op==LAST_ERROR) {
        if (!kwin_invoke_args(s->vm,r,0,args) || !kwin_process_call(p,r)) return false;
        if (op==THREAD_ID && t->tid==p->tid+1 && s->pool.executing &&
            s->pool.instance && r->rax==t->tid) ++s->jobs;
        return true;
    }
    if (kwin_usage_op(op)) {
        u8 fx[512];
        /* Enabling accounting must never extend raw FX access to a scheduler. */
        if (kwin_enter_snapshot_fx(r,fx) || r->rcx!=UINT64_MAX ||
            !kwin_usage_call(&s->usage,p,r,0)) return false;
        s->samples = 2*s->samples + (t->tid==p->tid ? 1u : 0u);
        return true;
    }
    if (op==MODULE_EX) {
        u32 error;
        if (s->got_ref || !kwin_invoke_args(s->vm,r,3,args) ||
            !kwin_process_read_error(p,&error) ||
            !kwin_dll_call(&s->reg,s->vm,MODULE_EX,args,&r->rax,&error) ||
            !kwin_process_write_error(p,error)) return false;
        s->got_ref=r->rax==1 && s->reg.modules[1].refs==1;
        return true;
    }
    return false;
}
static bool service(void *ctx,struct regs *r) {
    struct probe *s=ctx;
    const u64 op=r->rax;
    bool accepted=dispatch(s,r);
    if (accepted && kwin_ff_thread_service_tail(&s->thread,r)) return true;
    klog("KWIN-POOL: refused op=%lx rip=%lx accepted=%u",op,r->rip,(u32)accepted);
    return false;
}
static bool schedule(void *ctx,struct regs *r,u8 *fx,struct kwin_resume *next) {
    struct probe *s=ctx;
    if (!kwin_thread_schedule(s->thread.relay,r,fx,next)) return false;
    const struct kwin_thread_view *t=s->p.active;
    return t && kwin_thread_is_running(s->thread.relay,&s->p) &&
        (!next->vm || (next->vm==s->vm && next->teb==t->teb)) &&
        r->rsp>=t->stack_limit && r->rsp<t->stack_top;
}
static bool map_pe(struct probe *s) {
    const struct kwin_pe_plan *p=&s->plan;
    if (!kwin_vm_map(s->vm,IMAGE,p->headers_size,KWIN_VM_R,s->image,p->headers_size)) return false;
    for (u32 j=0;j<p->section_count;j++) {
        const struct kwin_pe_section *v=p->sections+j;
        u32 perm=KWIN_VM_R | ((v->flags&KWIN_PE_W)?KWIN_VM_W:0u) |
            ((v->flags&KWIN_PE_X)?KWIN_VM_X:0u);
        if (!kwin_vm_map(s->vm,IMAGE+v->rva,v->size,perm,s->image+v->rva,v->size)) return false;
    }
    return true;
}
static bool prepare(struct probe *s,u32 run) {
    struct kwin_pe_plan *plan=&s->plan;
    const char *path="C:\\KamenOS\\PoolCheck.exe";
    s->stage=1;
    if (kwin_pe_parse(pool_pe,sizeof pool_pe,plan) || kwin_pe_check_start(plan,true) ||
        plan->image_base!=IMAGE || plan->image_size>1u<<20 || !plan->import_size ||
        (plan->directory_mask&(1u<<9))) return false;
    s->stage=2;
    kwin_vm *vm=s->vm=kwin_vm_create();
    s->image=kmalloc_try(plan->image_size);
    if (!vm || !s->image || kwin_pe_stage(pool_pe,sizeof pool_pe,plan,IMAGE,s->image,plan->image_size) ||
        !kwin_vm_map(vm,KWIN_BRIDGE_VA,4096,RX,kwin_bridge_page,4096) ||
        !kwin_invoke_map(vm) || !kwin_vm_map(vm,MAIN_LOW,MAIN_BYTES,RW,NULL,0) ||
        kwin_dll_init(&s->reg,path,IMAGE,plan->image_size,plan->entry_rva,builtin,s) ||
        kwin_dll_builtin(&s->reg,"C:\\Windows\\System32\\kernel32.dll",KWIN_BRIDGE_VA,3*4096)) return false;
    s->stage=3;
    if (!kwin_usage_enable(&s->usage,vm) || !kwin_ff_handles_enable(&s->handles,vm) ||
        !kwin_ff_wait_enable(&s->wait,&s->handles) || !kwin_ff_local_enable(&s->local,vm) ||
        !kwin_crtstrings_enable(&s->crt,vm) ||
        !kwin_ff_thread_enable(&s->thread,&s->handles,&s->local,&s->crt) ||
        !kwin_ff_pool_enable(&s->pool,&s->handles,&s->reg)) return false;
    s->stage=4;
    s->reg.modules[0].plan=plan;
    s->reg.modules[0].image=s->image;
    s->reg.modules[0].pinned=true; /* static image, never unmapped */
    if (kwin_dll_link(&s->reg,&s->workspace) ||
        kwin_link_bind(plan,s->image,plan->image_size,kwin_dll_resolve,&s->reg,&s->workspace) ||
        !map_pe(s)) return false;
    s->stage=5;
    const struct kwin_startup_module mod={path,IMAGE,plan->image_size,plan->entry_rva};
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=IMAGE,.image_bytes=plan->image_size,
        .stack_limit=MAIN_LOW,.stack_top=MAIN_TOP,.pid=5101+run,.tid=6101+2*run,
        .image_path=path,.directory="C:\\KamenOS",.modules=&mod,.module_count=1
    };
    if (!kwin_process_map(&s->p,vm,&req)) return false;
    s->memory=kwin_memory_open(&s->p,plan->image_size);
    if (!s->memory || !kwin_ff_thread_prepare(&s->thread,&s->p,s->memory,&s->reg,NULL) ||
        !kwin_ff_pool_prepare(&s->pool,s->thread.relay) ||
        !kwin_ff_thread_pool(&s->thread,&s->pool)) return false;
    s->stage=6;
    if (!kwin_vm_seal(vm) || !kwin_process_ready(&s->p) ||
        !kwin_vm_check(vm,IMAGE+plan->entry_rva,1,RX) ||
        kwin_vm_check(vm,KWIN_WORKER_LOW-1,1,KWIN_VM_R) ||
        !kwin_ff_local_guard(&s->local,s,approved) ||
        !kwin_ff_thread_bind(&s->thread,s,approved,no_dll) ||
        !kwin_ff_pool_bind(&s->pool,approved,s) || !kwin_ff_thread_activate(&s->thread) ||
        !kwin_ff_thread_enter(&s->thread) || !kwin_ff_pool_drained(&s->pool)) return false;
    s->stage=7;
    return true;
}
static bool one(u32 run) {
    const u64 before=mm_used_bytes;
    struct probe *s=kmalloc_try(sizeof *s);
    if (!s) return false;
    memset(s,0,sizeof *s);
    struct kwin_switches stats={0};
    kwin_result r={0};
    int rc=KWIN_INVALID;
    bool ok=false,drained=false;
    if (prepare(s,run)) {
        struct kwin_enter_options opt={.service=service,.schedule=schedule,.teb=s->p.layout.teb,
                                             .usage=&s->usage,
                                             .tick_limit=1500,.call_limit=2048};
        /* Explicit process ownership is mandatory for scheduled accounting. */
        const int rejected=kwin_enter_ex(kwin_vm_cr3(s->vm),IMAGE+s->plan.entry_rva,
                                          s->p.layout.rsp,NULL,s,&r,&opt);
        opt.usage_process=&s->p;
        if (rejected==KWIN_INVALID && !s->usage.scheduled && !s->usage.teb)
            rc=kwin_enter_ex(kwin_vm_cr3(s->vm),IMAGE+s->plan.entry_rva,s->p.layout.rsp,NULL,s,&r,&opt);
        kwin_thread_stats(s->thread.relay,&stats);
        drained=kwin_ff_pool_drained(&s->pool) && kwin_ff_thread_drained(&s->thread);
        ok=(r.cs&3)==3 && rc==KWIN_EXIT && r.exit_code==42 && r.vector==128 &&
           s->samples==5 && s->usage.user_us && s->usage.kernel_us &&
           !s->usage.fault && s->usage.phase==KUS_STOPPED && !s->usage.scheduled &&
           stats.ran_worker && stats.switches>=2 && !stats.live_handles && !stats.stale &&
           !s->handles.active && !s->p.tls_allocated && s->denied==1 && s->targets==15 &&
           s->jobs==4 && s->mask==0x1fff && s->pool.cookie==4 && s->deferred &&
           !s->reg.modules[1].refs && drained && kwin_ff_thread_leave(&s->thread);
    }
    klog("KWIN-POOL: stage=%u mask=%x jobs=%u targets=%x denied=%u ref=%u release=%u refs=%u drains=%u drained=%u handles=%u switches=%u",
         s->stage,s->mask,s->jobs,s->targets,s->denied,(u32)s->got_ref,(u32)s->deferred,
         s->reg.modules[1].refs,s->drains,(u32)drained,s->handles.active,stats.switches);
    klog("KWIN-POOL: samples=%u primary-worker-primary user-us=%lu kernel-us=%lu",
         s->samples,s->usage.user_us,s->usage.kernel_us);
    kwin_usage_release(&s->usage);
    kwin_ff_thread_release(&s->thread);
    kwin_ff_handles_release(&s->handles);
    kwin_ff_local_release(&s->local);
    kwin_memory_close(s->memory);
    kwin_process_release(&s->p);
    kwin_vm_destroy(s->vm);
    if (s->image) kfree(s->image);
    kfree(s);
    bool reclaimed=before==mm_used_bytes;
    klog("KWIN-POOL: run=%u %s cpl=%u rc=%d code=%lu vec=%lu err=%lx cr2=%lx rip=%lx calls=%lu reclaimed=%u",
         run,ok&&reclaimed?"pass":"FAIL",(u32)(r.cs&3),rc,r.exit_code,r.vector,r.error,r.cr2,r.rip,
         r.calls,(u32)reclaimed);
    return ok&&reclaimed;
}
void kwin_thread_lab(void) {
    u32 pass=0;
    for (u32 j=0;j<2;j++) pass+=one(j);
    klog("KWIN-POOL: summary pass=%u fail=%u",pass,2-pass);
}
