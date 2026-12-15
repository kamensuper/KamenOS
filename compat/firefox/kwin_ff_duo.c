/* Private diagnostic: the first two authenticated runtimes in the DLL order.
 * This is intentionally a different process and boot profile from Firefox.
 * Only the pinned VCRUNTIME140 and VCRUNTIME140_1 PE images are mapped. */
#include "k.h"
#include "kwin_enter.h"
#include "kwin_ff_duo.h"
#include "kwin_ff_namespace.h"
#ifdef KWIN_FF_CHILD_SCHEDULER
#include "kwin_ff_childproof.h"
#endif
#include "kwin_ff_live.h"
#include "kwin_ff_runtime.h"
#include "kwin_crt_exports.h"
#include "../dll/kwin_bytes.h"
#ifdef KWIN_FF_DUO_WORKER
#include "kwin_ff_worker.h"
#endif

#define DUO_STACK UINT64_C(0x70000000)
#define DUO_COMMIT UINT64_C(0x100000)
#define DUO_IMAGE "C:\\KamenOS\\crtpair.exe"
#define RO KWIN_VM_R
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
extern const u8 kwin_ff_duo_driver[4096],kwin_ff_duo_return0[],kwin_ff_duo_exit0[],
                kwin_ff_duo_return1[],kwin_ff_duo_exit1[];
struct duo {
    struct kwin_ff_namespace n;
#ifdef KWIN_FF_CHILD_SCHEDULER
    struct kwin_ff_childproof child;
#endif
#ifdef KWIN_FF_DUO_WORKER
    struct kwin_ff_worker worker;
#endif
    struct kwin_ff_pair proof;
    struct kwin_link_workspace workspace;
    struct kwin_process p;
    struct kwin_ff_live active;
    struct kwin_crt_exports exports;
    struct kwin_memory *memory;
    struct kwin_profile *profile;
    u32 count,guard,refused,attached;
    u8 stage[KFR_SIZE+KFP_SIZE],shadow[KFR_SIZE+KFP_SIZE];
};
static bool lookup(void *ctx,const char *dll,const char *name,u16 ordinal,u64 *result) {
    struct kwin_ff_namespace *n=ctx;
    if (!n || !n->owner || !dll || !name || ordinal || !result) return false;
    /* Subset of the same namespace. Never let a resolved table expose all
     * kernel services, even when a wider profile owns the same thunk page. */
    const u64 candidates[FF_OWNERS]={
        [FF_OWNER_CORE]=kwf_builtin(NULL,dll,name,ordinal),
        [FF_OWNER_CS]=kwin_ff_cs_import(&n->cs,dll,name,ordinal),
        [FF_OWNER_BOOT]=kwin_ff_boot_import(&n->boot,dll,name,ordinal),
        [FF_OWNER_UNWIND]=kwin_ff_unwind_import(&n->unwind,dll,name,ordinal),
        [FF_OWNER_LOCAL]=kwin_ff_local_import(&n->local,dll,name,ordinal),
        [FF_OWNER_CRT]=kwin_crtstrings_import(&n->crtstrings,dll,name,ordinal),
        [FF_OWNER_CRTARGS]=kwin_crtargs_import(&n->crtargs,dll,name,ordinal),
        [FF_OWNER_CRTINIT]=kwin_crtinit_import(&n->crtinit,dll,name,ordinal),
        [FF_OWNER_CRTFMT]=kwin_crtfmt_import(&n->crtfmt,dll,name,ordinal)
    };
    u64 found=0;
    for (u32 j=1;j<ARRAY_LEN(candidates);++j) {
        const u64 va=candidates[j];
        if (!va) continue;
        if (found || va<KWIN_THUNK_VA || va-KWIN_THUNK_VA>=KWIN_THUNK_BYTES ||
            (va-KWIN_THUNK_VA)%KWIN_THUNK_LEN ||
            !kwin_vm_check(n->owner,va,KWIN_THUNK_LEN,RX) ||
            kwin_vm_check(n->owner,va,KWIN_THUNK_LEN,KWIN_VM_W) ||
            (u32)kwin_ff_owner_for(KWIN_OP_LOW+(va-KWIN_THUNK_VA)/KWIN_THUNK_LEN)!=j)
            return false;
        found=va;
    }
    *result=found;
    return true;
}
static bool open_duo(struct kwin_ff_namespace *n) {
    kwin_vm *vm=n->owner=kwin_vm_create();
    return vm && kwin_invoke_map(vm) && kwin_ff_live_map(vm) &&
        kwin_ff_cs_enable(&n->cs,vm) && kwin_ff_boot_enable(&n->boot,vm) &&
        kwin_ff_unwind_open(&n->unwind,vm) && kwin_ff_local_enable(&n->local,vm) &&
        kwin_crtstrings_enable(&n->crtstrings,vm) && kwin_crtargs_enable(&n->crtargs,vm) &&
        kwin_crtinit_enable(&n->crtinit,vm) && kwin_crtfmt_enable(&n->crtfmt,vm);
}
static bool bind_duo(struct duo *s,const struct kwin_guard_input *input,
                      const struct kwin_guard_copy *copy) {
    struct kwin_dll_registry *r=&s->n.reg;
    if (kwin_dll_init(r,DUO_IMAGE,KFP_DRIVER,8192,0,kwin_ff_runtime_service,
                      &s->proof.first)!=KWIN_DLL_OK ||
        kwin_dll_builtin(r,"C:\\Windows\\System32\\kernel32.dll",
                         KWIN_THUNK_VA,8192)!=KWIN_DLL_OK ||
        !kwin_dll_route(r,kwin_ff_runtime_contract) || r->count!=2) return false;
    /* Separate fixed signed-image path. No monkey-patching a generic PE
     * loader or ignoring unsupported directories. Recheck all exports,
     * cookies, sizes, IATs, metadata, actual owner and mapped bytes. */
    for (u32 j=0;j<2;++j) {
        const u32 n=j?KFP_SIZE:KFR_SIZE,cookie_rva=j?0x8040:0x26040,slot=j?0x5100:0x20148;
        const u32 at=j?KFR_SIZE:0;
        const u64 cookie=kd64(copy[j].image+cookie_rva);
        const char *name=j?"vcruntime140_1.dll":"vcruntime140.dll";
        const char *path=j?"C:\\Mozilla\\vcruntime140_1.dll":"C:\\Mozilla\\vcruntime140.dll";
        const struct kwin_pe_plan *plan=input[j].plan;
        struct kwin_crt_exports *x=&s->exports;
        if (!cookie || cookie>>48 || cookie==kd64(input[j].image+cookie_rva) ||
            memcmp(input[j].image,copy[j].image,cookie_rva) ||
            memcmp(input[j].image+cookie_rva+8,copy[j].image+cookie_rva+8,n-cookie_rva-8) ||
            !kwin_crt_exports_inspect(plan,input[j].image,n,name,x) ||
            !kdspan(x->directory,40,n) || plan->entry_rva!=(j?0x44a0u:0x1ba60u)) return false;
        u8 *stage=s->stage+at,*shadow=s->shadow+at;
        memcpy(stage,copy[j].image,n);
        kdput64(shadow+cookie_rva,cookie);
        kdput64(stage+slot,KFF_CHECK_VA);
        kdput64(stage+slot+16,KFF_DISPATCH_VA);
        kdput64(shadow+slot,KFF_CHECK_VA);
        kdput64(shadow+slot+16,KFF_DISPATCH_VA);
        const u8 *e=stage+x->directory;
        struct kwin_dll_module *m=r->modules+2+j;
        *m=(struct kwin_dll_module){
            .base=input[j].base,.entry_rva=plan->entry_rva,.image_size=n,
            .kind=KWIN_DLL_PRIVATE,.refs=1,.pinned=true,.plan=plan,.image=stage,
            .directory=x->directory,.directory_bytes=x->directory_size,
            .first_ordinal=kd32(e+16),.functions=kd32(e+20),.names=kd32(e+24),
            .eat=kd32(e+28),.npt=kd32(e+32),.ordinal_table=kd32(e+36)
        };
        strlcpy(m->name,name,sizeof m->name);
        strlcpy(m->path,path,sizeof m->path);
        ++r->count;
    }
    return kwin_dll_link(r,&s->workspace)==KWIN_DLL_OK &&
        r->linked && !r->failed && r->order_count==2 && r->order[0]==2 && r->order[1]==3 &&
        !r->modules[2].dependencies && r->modules[3].dependencies==4 &&
        !memcmp(s->stage,s->shadow,KFR_SIZE+KFP_SIZE);
}
static bool mapped(struct duo *s,const struct kwin_dll_module *m) {
    const struct kwin_pe_plan *plan=m->plan;
    const kwin_vm *vm=s->n.owner;
    for (u32 i=0;i<=plan->section_count;i++) {
        const struct kwin_pe_section *part=i?&plan->sections[i-1]:NULL;
        const u32 offset=part?part->rva:0, bytes=part?part->size:plan->headers_size;
        const u32 mode=RO|(part&&part->flags&KWIN_PE_W?KWIN_VM_W:0)|
                          (part&&part->flags&KWIN_PE_X?KWIN_VM_X:0);
        if (!kdspan(offset,bytes,m->image_size) || ((mode&RX)==RX && (mode&KWIN_VM_W)) ||
            !kwin_vm_read(vm,s->shadow+offset,m->base+offset,bytes) ||
            memcmp(s->shadow+offset,m->image+offset,bytes)) return false;
        for (u32 pos=0;pos<bytes;pos+=KWIN_VM_PAGE_SIZE) {
            struct kwin_vm_view view;
            if (!kwin_vm_query(vm,m->base+offset+pos,&view) || view.access!=mode ||
                view.arena || view.section) return false;
        }
    }
    return true;
}
static bool map_duo(struct duo *s) {
    const struct kwin_dll_registry *r=&s->n.reg;
    kwin_vm *vm=s->n.owner;
    const u64 entry[]={KFR_BASE+r->modules[2].entry_rva,KFP_BASE+r->modules[3].entry_rva};
    if ((uintptr_t)kwin_ff_duo_return0-(uintptr_t)kwin_ff_duo_driver!=0x40 ||
        (uintptr_t)kwin_ff_duo_return1-(uintptr_t)kwin_ff_duo_driver!=0x90 ||
        !kwin_vm_map(vm,KFP_DRIVER,4096,RX,kwin_ff_duo_driver,4096) ||
        !kwin_vm_map(vm,KFP_DRIVER+4096,4096,RO,entry,sizeof entry) ||
        !kwin_vm_map(vm,DUO_STACK-DUO_COMMIT,DUO_COMMIT,RW,NULL,0) ||
        !kwin_dll_map(r,vm)) return false;
    struct kwin_startup_module modules[4];
    for (u32 j=0;j<4;++j) {
        const struct kwin_dll_module *m=r->modules+j;
        modules[j]=(struct kwin_startup_module){m->path,m->base,m->image_size,m->entry_rva};
    }
    static const char *const env[]={
        "KAMENOS=1","PROCESSOR_ARCHITECTURE=AMD64","SystemRoot=C:\\Windows",
        "TEMP=C:\\KamenOS\\Temp","TMP=C:\\KamenOS\\Temp","USERPROFILE=C:\\KamenOS"
    };
    const struct kwin_startup_request request={
        .base=KWIN_PROCESS_BASE,.image_base=KFP_DRIVER,.image_bytes=8192,
        .stack_limit=DUO_STACK-DUO_COMMIT,.stack_top=DUO_STACK,.pid=1001,.tid=2002,
        .image_path=DUO_IMAGE,.directory="C:\\KamenOS",.env=env,.env_count=ARRAY_LEN(env),
        .modules=modules,.module_count=ARRAY_LEN(modules)
    };
    if (!kwin_process_map(&s->p,vm,&request) ||
        !kwin_ff_personality_peb(&s->p,true)) return false;
#ifdef KWIN_FF_CHILD_SCHEDULER
    if (!kwin_ff_childproof_prepare(&s->child,&s->p,&s->n,&request)) return false;
#endif
    s->profile=kwin_profile_open(&s->p,&request);
    s->memory=kwin_memory_open(&s->p,8192);
#ifdef KWIN_FF_DUO_WORKER
    if (!s->profile || !s->memory || !kwin_ff_worker_prepare(&s->worker,&s->n,
            &s->active,&s->p,s->memory)) return false;
#endif
    return s->profile && s->memory && kwin_vm_seal(vm) && kwin_process_ready(&s->p) &&
        kwin_ff_personality_peb(&s->p,false) && mapped(s,r->modules+2) && mapped(s,r->modules+3);
}
static bool dispatch(struct duo *s,struct regs *r) {
    struct kwin_ff_namespace *n=&s->n;
    struct kwin_process *p=&s->p;
    const u64 op=r->rax;
    if (!kwin_ff_live_image(&s->active,n->owner,KFR_BASE)) return false;
#ifdef KWIN_FF_DUO_WORKER
    if (s->worker.running) {
        bool claimed=false;
        if (!kwin_ff_worker_service(&s->worker,r,&claimed)) return false;
        if (claimed) return true;
    }
#endif
    if (op==KFF_CHECK_OP || op==KFF_DISPATCH_OP) {
        ++s->guard;
        return kwin_ff_live_call(&s->active,r);
    }
    if (op==KFLO_RETURN && kwin_ff_local_pending(&n->local))
        return kwin_ff_local_call(&n->local,p,r);
    if (op==0x3cf && r->rip==0x4e2f0009 && n->unwind.event.awaiting)
        return kwin_ff_unwind_call(&n->unwind,p,r);
    u64 args[12],ret=0;
    if (!kwin_ff_runtime_permits(&s->proof.first,op) || !kwin_invoke_args(n->owner,r,4,args) ||
        !kwin_vm_read(n->owner,&ret,r->rsp,8) ||
        !((ret>=KFR_BASE && ret-KFR_BASE<KFR_SIZE && kwin_vm_check(n->owner,ret,1,RX)) ||
          (s->active.duo_active==2 && ret>=KFP_BASE && ret-KFP_BASE<KFP_SIZE &&
           kwin_vm_check(n->owner,ret,1,RX)) ||
#ifdef KWIN_FF_CRT_WORKER
          (s->worker.running && kwin_ff_thread_fls_free(&s->worker.t,p,r)) ||
#endif
          ret==(s->active.duo_active==1?KFP_RETURN0:KFP_RETURN1))) return false;
    ++s->count;
    switch (kwin_ff_owner_for(op)) {
    case FF_OWNER_CORE: {
        if (op<0x240) return kwin_profile_call(s->profile,r);
        u32 error,before;
        if (!kwin_process_read_error(p,&before)) return false;
        error=before;
        if (op>=0x300) {
            if (!kwin_time_dispatch(n->owner,r,&error)) return false;
        } else if (!kwin_dll_call(&n->reg,n->owner,(u32)op,args,&r->rax,&error)) return false;
        return error==before || kwin_process_write_error(p,error);
    }
    case FF_OWNER_CS:
#ifdef KWIN_FF_DUO_WORKER
        if (s->worker.running) return kwin_ff_cs_call(&n->cs,p,s->worker.relay,r);
#endif
        return kwin_ff_cs_call(&n->cs,p,NULL,r);
    case FF_OWNER_BOOT: return kwin_ff_boot_call(&n->boot,p,s->memory,r);
    case FF_OWNER_UNWIND: return kwin_ff_unwind_call(&n->unwind,p,r);
    case FF_OWNER_LOCAL: return kwin_ff_local_call(&n->local,p,r);
    case FF_OWNER_CRT: return kwin_crtstrings_call(&n->crtstrings,p,s->memory,r);
    case FF_OWNER_CRTARGS: return kwin_crtargs_call(&n->crtargs,p,&n->crtstrings,r);
    case FF_OWNER_CRTINIT: return kwin_crtinit_call(&n->crtinit,p,r);
    case FF_OWNER_CRTFMT: return kwin_crtfmt_call(&n->crtfmt,p,&n->crtstrings,r);
    default: return false;
    }
}
static bool service(void *ctx,struct regs *r) {
    struct duo *s=ctx;
    if (!s || !r || (r->cs&3)!=3) return false;
    const u64 op=r->rax;
    if (dispatch(s,r)) return true;
    s->refused=(u32)op;
    return false;
}
static bool invoke(struct duo *s,u32 module,bool attach) {
    const struct kwin_enter_options opt={
        .service=service,.teb=s->p.layout.teb,.tick_limit=300,.call_limit=2048
    };
    kwin_result out={0};
    const u64 start=KFP_DRIVER+(module?0x50:0);
    const u64 exit_rip=KFP_DRIVER+(uintptr_t)(module?kwin_ff_duo_exit1:kwin_ff_duo_exit0)-
                       (uintptr_t)kwin_ff_duo_driver;
    if (module>1 || exit_rip!=start+0x4d || s->active.duo_active ||
        !kwin_process_ready(&s->p) || !kwin_vm_check(s->p.vm,s->p.layout.rsp,40,RW) ||
        s->attached!=(attach?module:module+1)) return false;
    s->guard=s->count=s->refused=0;
    s->active.duo_active=module+1;
    int status=kwin_enter_ex(kwin_vm_cr3(s->p.vm),start+(attach?0:0x10),
                             s->p.layout.rsp,NULL,s,&out,&opt);
    s->active.duo_active=0;
    const bool success=status==KWIN_EXIT && out.cs==0x23 && out.vector==0x80 &&
        !out.error && out.rip==exit_rip && out.exit_code &&
        !s->refused && !s->n.unwind.event.awaiting && !s->n.unwind.terminal &&
        !kwin_ff_unwind_exited(&s->n.unwind,s->n.owner,out.rip,out.exit_code) &&
        !kwin_crtinit_exited(&s->n.crtinit,s->n.owner,out.rip,out.exit_code) &&
        !kwin_ff_local_pending(&s->n.local) && !kwin_crtinit_pending(&s->n.crtinit) &&
        (module || attach || kwin_ff_local_drained(&s->n.local));
    if (success) s->attached=attach?module+1:module;
    klog("KWIN-DUO: %s index=%u status=%u cs=%lx vector=%lx rip=%lx result=%lx calls=%lu services=%u cfg=%u refused=%x ok=%u",
         attach?"attach":"detach",module+3,(u32)status,out.cs,out.vector,out.rip,out.exit_code,
         out.calls,s->count,s->guard,s->refused,(u32)success);
    return success;
}
bool kwin_ff_duo_run(const struct kwin_guard_input input[2],
                     const struct kwin_guard_copy copy[2],const struct kwin_five_guard *g,
                     const u8 *a,size_t na,const u8 *b,size_t nb) {
    if (!input || input[0].base!=KFR_BASE || input[1].base!=KFP_BASE || !copy ||
        !g || !g->seeded || !g->indexed || !g->pair.seeded || !g->pair.indexed ||
        !a || !b || na!=KFR_RAW || nb!=KFP_RAW) return false;
    struct kwin_ff_pair_input items[2];
    for (u32 j=0;j<2;++j) {
        if (!input[j].plan || !input[j].image || input[j].bytes!=(j?KFP_SIZE:KFR_SIZE) ||
            !copy[j].image || copy[j].bytes!=input[j].bytes) return false;
        items[j]=(struct kwin_ff_pair_input){input[j].plan,j?b:a,input[j].image,
                                            j?nb:na,input[j].bytes};
    }
    struct duo *s=kmalloc_try(sizeof *s);
    if (!s) return false;
    memset(s,0,sizeof *s);
    struct kwin_ff_namespace *n=&s->n;
    bool ok=false;
    const char *why="providers";
    if (!open_duo(n)) goto done;
    why="audit";
    if (!kwin_ff_pair_bind(n->owner,items,&s->workspace,lookup,n,
            s->shadow,KFR_SIZE,s->shadow+KFR_SIZE,KFP_SIZE,&s->proof)) goto done;
    why="bind";
    if (!bind_duo(s,input,copy)) goto done;
    why="map";
    if (!map_duo(s)) goto done;
    why="guard";
    if (!kwin_ff_live_duo(&s->active,&s->p,g,&s->proof,&n->reg)) goto done;
    why="callbacks";
    if (!kwin_ff_unwind_bind_duo(&n->unwind,&s->p,&n->reg,g) ||
        !kwin_ff_unwind_arm(&n->unwind,&s->active,kwin_ff_live_image) ||
        !kwin_crtinit_guard(&n->crtinit,&s->active,kwin_ff_live_target) ||
        !kwin_ff_local_guard(&n->local,&s->active,kwin_ff_live_target)) goto done;
    klog("KWIN-DUO: admitted=3,4 entries=%lx,%lx services=57 direct=5 sealed=1 other-pe=0",
         (u64)(KFR_BASE+input[0].plan->entry_rva),(u64)(KFP_BASE+input[1].plan->entry_rva));
    why="attach-first";
    if (!invoke(s,0,true)) goto done;
    why="attach-second";
    if (!invoke(s,1,true)) goto done;
#ifdef KWIN_FF_DUO_WORKER
    why="thread";
    if (s->attached!=2 || !kwin_ff_worker_run(&s->worker,service,s)) goto done;
#endif
#ifdef KWIN_FF_CHILD_SCHEDULER
    why="child";
    if (s->attached!=2 || !kwin_ff_childproof_run(&s->child)) goto done;
#endif
    why="detach-second";
    if (!invoke(s,1,false)) goto done;
    why="detach-first";
    if (!invoke(s,0,false)) goto done;
    why="complete";
    ok=!s->attached;
done:
    klog("KWIN-DUO: phase=%s attached=%u complete=%u browser=0",why,s->attached,(u32)ok);
#ifdef KWIN_FF_DUO_WORKER
    kwin_ff_worker_close(&s->worker);
#endif
#ifdef KWIN_FF_CHILD_SCHEDULER
    kwin_ff_childproof_release(&s->child);
#endif
    if (s->profile) kwin_profile_close(s->profile);
    if (s->memory) kwin_memory_close(s->memory);
    kwin_process_release(&s->p);
    kwin_crtfmt_release(&n->crtfmt);
    kwin_crtinit_release(&n->crtinit);
    kwin_ff_local_release(&n->local);
    kwin_ff_boot_release(&n->boot);
    kwin_ff_cs_release(&n->cs);
    if (n->owner) kwin_vm_destroy(n->owner);
    volatile u8 *bytes=(volatile u8 *)s;
    for (size_t j=0;j<sizeof *s;++j) bytes[j]=0;
    kfree(s);
    return ok;
}
