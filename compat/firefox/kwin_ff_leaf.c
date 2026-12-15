/* Private diagnostic: the first authenticated runtime in the DLL order.
 * This is intentionally a different process and boot profile from Firefox.
 * The only executable PE mapping is the pinned VCRUNTIME140 image. */
#include "k.h"
#include "kwin_enter.h"
#include "kwin_ff_leaf.h"
#include "kwin_ff_namespace.h"
#include "kwin_ff_live.h"
#include "kwin_ff_runtime.h"
#include "kwin_crt_exports.h"
#include "../dll/kwin_bytes.h"

#define LEAF_STACK UINT64_C(0x70000000)
#define LEAF_COMMIT UINT64_C(0x100000)
#define LEAF_IMAGE "C:\\KamenOS\\crtcheck.exe"
#define RO KWIN_VM_R
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
extern const u8 kwin_ff_leaf_driver[4096],kwin_ff_leaf_return[],kwin_ff_leaf_exit[];
struct leaf {
    struct kwin_ff_namespace n;
    struct kwin_ff_runtime proof;
    struct kwin_link_workspace workspace;
    struct kwin_process p;
    struct kwin_ff_live active;
    struct kwin_crt_exports exports;
    struct kwin_memory *memory;
    struct kwin_profile *profile;
    u32 count,guard,refused;
    u8 stage[KFR_SIZE],shadow[KFR_SIZE];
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
static bool open_leaf(struct kwin_ff_namespace *n) {
    kwin_vm *vm=n->owner=kwin_vm_create();
    return vm && kwin_invoke_map(vm) && kwin_ff_live_map(vm) &&
        kwin_ff_cs_enable(&n->cs,vm) && kwin_ff_boot_enable(&n->boot,vm) &&
        kwin_ff_unwind_open(&n->unwind,vm) && kwin_ff_local_enable(&n->local,vm) &&
        kwin_crtstrings_enable(&n->crtstrings,vm) && kwin_crtargs_enable(&n->crtargs,vm) &&
        kwin_crtinit_enable(&n->crtinit,vm) && kwin_crtfmt_enable(&n->crtfmt,vm);
}
static bool bind_leaf(struct leaf *s,const struct kwin_guard_input *input,
                      const struct kwin_guard_copy *copy) {
    struct kwin_dll_registry *r=&s->n.reg;
    const struct kwin_crt_exports *x=&s->exports;
    const struct kwin_pe_plan *plan=input->plan;
    const u32 offset=0x26040;
    const u64 cookie=kd64(copy->image+offset);
    if (!cookie || cookie>>48 || cookie==kd64(input->image+offset) ||
        memcmp(input->image,copy->image,offset) ||
        memcmp(input->image+offset+8,copy->image+offset+8,KFR_SIZE-offset-8) ||
        !kwin_crt_exports_inspect(plan,input->image,input->bytes,"vcruntime140.dll",&s->exports) ||
        !kdspan(x->directory,40,KFR_SIZE) || plan->entry_rva!=0x1ba60 ||
        kwin_dll_init(r,LEAF_IMAGE,KFR_DRIVER,8192,0,kwin_ff_runtime_service,
                      &s->proof)!=KWIN_DLL_OK ||
        kwin_dll_builtin(r,"C:\\Windows\\System32\\kernel32.dll",
                         KWIN_THUNK_VA,8192)!=KWIN_DLL_OK ||
        !kwin_dll_route(r,kwin_ff_runtime_contract) || r->count!=2) return false;
    /* A fixed, audited private image, not a way to register arbitrary
     * paths or bypass the generic loader's rejection of load configs.
     * Full guard/cookie/exports and pinned-byte checks precede this step.
     * Link through the ordinary DLL dependency resolver and compare every
     * byte to a separately produced, fully typed binding. */
    memcpy(s->stage,copy->image,KFR_SIZE);
    kdput64(s->shadow+offset,cookie);
    kdput64(s->stage+0x20148,KFF_CHECK_VA);
    kdput64(s->stage+0x20158,KFF_DISPATCH_VA);
    kdput64(s->shadow+0x20148,KFF_CHECK_VA);
    kdput64(s->shadow+0x20158,KFF_DISPATCH_VA);
    const u8 *e=s->stage+x->directory;
    r->modules[2]=(struct kwin_dll_module){
        .name="vcruntime140.dll",.path="C:\\Mozilla\\vcruntime140.dll",
        .base=KFR_BASE,.entry_rva=plan->entry_rva,.image_size=KFR_SIZE,
        .kind=KWIN_DLL_PRIVATE,.refs=1,.pinned=true,.plan=plan,.image=s->stage,
        .directory=x->directory,.directory_bytes=x->directory_size,
        .first_ordinal=kd32(e+16),.functions=kd32(e+20),.names=kd32(e+24),
        .eat=kd32(e+28),.npt=kd32(e+32),.ordinal_table=kd32(e+36)
    };
    ++r->count;
    return kwin_dll_link(r,&s->workspace)==KWIN_DLL_OK &&
        r->linked && !r->failed && r->order_count==1 && r->order[0]==2 &&
        !memcmp(s->stage,s->shadow,KFR_SIZE);
}
static bool map_leaf(struct leaf *s) {
    const struct kwin_dll_registry *r=&s->n.reg;
    kwin_vm *vm=s->n.owner;
    const u64 entry=KFR_BASE+r->modules[2].entry_rva;
    if ((uintptr_t)kwin_ff_leaf_return-(uintptr_t)kwin_ff_leaf_driver!=0x40 ||
        !kwin_vm_map(vm,KFR_DRIVER,4096,RX,kwin_ff_leaf_driver,4096) ||
        !kwin_vm_map(vm,KFR_DRIVER+4096,4096,RO,&entry,sizeof entry) ||
        !kwin_vm_map(vm,LEAF_STACK-LEAF_COMMIT,LEAF_COMMIT,RW,NULL,0) ||
        !kwin_dll_map(r,vm)) return false;
    struct kwin_startup_module modules[3];
    for (u32 j=0;j<3;++j) {
        const struct kwin_dll_module *m=&r->modules[j];
        modules[j]=(struct kwin_startup_module){m->path,m->base,m->image_size,m->entry_rva};
    }
    static const char *const env[]={
        "KAMENOS=1","PROCESSOR_ARCHITECTURE=AMD64","SystemRoot=C:\\Windows",
        "TEMP=C:\\KamenOS\\Temp","TMP=C:\\KamenOS\\Temp","USERPROFILE=C:\\KamenOS"
    };
    const struct kwin_startup_request request={
        .base=KWIN_PROCESS_BASE,.image_base=KFR_DRIVER,.image_bytes=8192,
        .stack_limit=LEAF_STACK-LEAF_COMMIT,.stack_top=LEAF_STACK,.pid=1001,.tid=2002,
        .image_path=LEAF_IMAGE,.directory="C:\\KamenOS",.env=env,.env_count=ARRAY_LEN(env),
        .modules=modules,.module_count=ARRAY_LEN(modules)
    };
    if (!kwin_process_map(&s->p,vm,&request) ||
        !kwin_ff_personality_peb(&s->p,true)) return false;
    s->profile=kwin_profile_open(&s->p,&request);
    s->memory=kwin_memory_open(&s->p,8192);
    if (!s->profile || !s->memory || !kwin_vm_seal(vm) ||
        !kwin_process_ready(&s->p) || !kwin_ff_personality_peb(&s->p,false))
        return false;
    /* Independently re-read all mapped bytes and verify no permissions
     * were promoted when the private PE was installed. */
    const struct kwin_pe_plan *plan=r->modules[2].plan;
    for (u32 i=0;i<=plan->section_count;i++) {
        const struct kwin_pe_section *part=i?&plan->sections[i-1]:NULL;
        const u32 offset=part?part->rva:0, bytes=part?part->size:plan->headers_size;
        const u32 mode=RO|(part&&part->flags&KWIN_PE_W?KWIN_VM_W:0)|
                          (part&&part->flags&KWIN_PE_X?KWIN_VM_X:0);
        if (!kdspan(offset,bytes,KFR_SIZE) || ((mode&RX)==RX && (mode&KWIN_VM_W)) ||
            !kwin_vm_read(vm,s->shadow+offset,KFR_BASE+offset,bytes) ||
            memcmp(s->shadow+offset,s->stage+offset,bytes)) return false;
        for (u32 pos=0;pos<bytes;pos+=KWIN_VM_PAGE_SIZE) {
            struct kwin_vm_view view;
            if (!kwin_vm_query(vm,KFR_BASE+offset+pos,&view) || view.access!=mode ||
                view.arena || view.section) return false;
        }
    }
    return true;
}
static bool dispatch(struct leaf *s,struct regs *r) {
    struct kwin_ff_namespace *n=&s->n;
    struct kwin_process *p=&s->p;
    const u64 op=r->rax;
    if (!kwin_ff_live_image(&s->active,n->owner,KFR_BASE)) return false;
    if (op==KFF_CHECK_OP || op==KFF_DISPATCH_OP) {
        ++s->guard;
        return kwin_ff_live_call(&s->active,r);
    }
    if (op==KFLO_RETURN && kwin_ff_local_pending(&n->local))
        return kwin_ff_local_call(&n->local,p,r);
    if (op==0x3cf && r->rip==0x4e2f0009 && n->unwind.event.awaiting)
        return kwin_ff_unwind_call(&n->unwind,p,r);
    u64 args[12],ret=0;
    if (!kwin_ff_runtime_permits(&s->proof,op) || !kwin_invoke_args(n->owner,r,4,args) ||
        !kwin_vm_read(n->owner,&ret,r->rsp,8) ||
        !((ret>=KFR_BASE && ret-KFR_BASE<KFR_SIZE && kwin_vm_check(n->owner,ret,1,RX)) ||
          ret==KFR_DRIVER+0x40)) return false;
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
    case FF_OWNER_CS: return kwin_ff_cs_call(&n->cs,p,NULL,r);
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
    struct leaf *s=ctx;
    if (!s || !r || (r->cs&3)!=3) return false;
    const u64 op=r->rax;
    if (dispatch(s,r)) return true;
    s->refused=(u32)op;
    return false;
}
static bool invoke(struct leaf *s,bool attach) {
    const struct kwin_enter_options opt={
        .service=service,.teb=s->p.layout.teb,.tick_limit=300,.call_limit=2048
    };
    kwin_result out={0};
    const u64 exit_rip=KFR_DRIVER+(uintptr_t)kwin_ff_leaf_exit-(uintptr_t)kwin_ff_leaf_driver;
    if (exit_rip<KFR_DRIVER+0x40 || exit_rip>=KFR_DRIVER+4096 || s->active.leaf_active ||
        !kwin_process_ready(&s->p) || !kwin_vm_check(s->p.vm,s->p.layout.rsp,40,RW))
        return false;
    s->guard=s->count=s->refused=0;
    s->active.leaf_active=true;
    int status=kwin_enter_ex(kwin_vm_cr3(s->p.vm),KFR_DRIVER+(attach?0:0x10),
                             s->p.layout.rsp,NULL,s,&out,&opt);
    s->active.leaf_active=false;
    const bool success=status==KWIN_EXIT && out.cs==0x23 && out.vector==0x80 &&
        !out.error && out.rip==exit_rip && out.exit_code &&
        !s->refused && !s->n.unwind.event.awaiting && !s->n.unwind.terminal &&
        !kwin_ff_unwind_exited(&s->n.unwind,s->n.owner,out.rip,out.exit_code) &&
        !kwin_crtinit_exited(&s->n.crtinit,s->n.owner,out.rip,out.exit_code) &&
        !kwin_ff_local_pending(&s->n.local) && !kwin_crtinit_pending(&s->n.crtinit) &&
        (attach || kwin_ff_local_drained(&s->n.local));
    klog("KWIN-LEAF: %s status=%u cs=%lx vector=%lx rip=%lx result=%lx calls=%lu services=%u cfg=%u refused=%x ok=%u",
         attach?"attach":"detach",(u32)status,out.cs,out.vector,out.rip,out.exit_code,
         out.calls,s->count,s->guard,s->refused,(u32)success);
    return success;
}
enum kwin_leaf_result kwin_ff_leaf_run(const struct kwin_guard_input *input,
    const struct kwin_guard_copy *copy,const struct kwin_five_guard *g,
    const u8 *raw,size_t raw_size) {
    if (!input || input->base!=KFR_BASE || !input->plan || !input->image ||
        input->bytes!=KFR_SIZE || !copy || !copy->image || copy->bytes!=KFR_SIZE ||
        !g || !g->seeded || !g->indexed || !g->pair.seeded || !g->pair.indexed ||
        !raw || raw_size!=KFR_RAW) return KFL_BLOCKED;
    struct leaf *s=kmalloc_try(sizeof *s);
    if (!s) return KFL_BLOCKED;
    memset(s,0,sizeof *s);
    struct kwin_ff_namespace *n=&s->n;
    enum kwin_leaf_result result=KFL_BLOCKED;
    const char *why="providers";
    if (!open_leaf(n)) goto done;
    why="audit";
    if (!kwin_ff_runtime_audit(n->owner,input->plan,raw,raw_size,input->image,
        input->bytes,&s->workspace,lookup,n,&s->proof)) goto done;
    if (s->proof.resolved!=KFR_COUNT) { result=KFL_MISSING; goto done; }
    why="bind";
    if (!kwin_ff_runtime_bind(n->owner,input->plan,raw,raw_size,input->image,input->bytes,
        &s->workspace,lookup,n,s->shadow,KFR_SIZE) || !bind_leaf(s,input,copy)) goto done;
    why="map";
    if (!map_leaf(s)) goto done;
    why="guard";
    if (!kwin_ff_live_leaf(&s->active,&s->p,g,&s->proof,&n->reg)) goto done;
    why="exception";
    if (!kwin_ff_unwind_bind_leaf(&n->unwind,&s->p,input->plan,s->stage,g) ||
        !kwin_ff_unwind_arm(&n->unwind,&s->active,kwin_ff_live_image) ||
        !kwin_crtinit_guard(&n->crtinit,&s->active,kwin_ff_live_target) ||
        !kwin_ff_local_guard(&n->local,&s->active,kwin_ff_live_target)) goto done;
    klog("KWIN-LEAF: admitted=vcruntime140.dll base=%lx entry=%lx imports=%u sealed=1 other-pe=0",
         (u64)KFR_BASE,(u64)(KFR_BASE+input->plan->entry_rva),s->proof.resolved);
    result=KFL_HALTED;
    why="attach";
    if (!invoke(s,true)) goto done;
    result=KFL_ATTACHED;
    why="detach";
    if (!invoke(s,false)) goto done;
    result=KFL_DETACHED;
    why="complete";
done:
    klog("KWIN-LEAF: phase=%s state=%u typed=%u browser=0",why,(u32)result,s->proof.resolved);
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
    return result;
}
