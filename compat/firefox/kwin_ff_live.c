/* Live x64 CFG service boundary for the single-CPU KamenOS user gate. */
#include "kwin_ff_live.h"
#include "kwin_enter.h"
#include "kwin_invoke.h"
#include "../dll/kwin_bytes.h"

#define RO KWIN_VM_R
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define CONTROL_BASE UINT64_C(0x60008000)
#define CONTROL_SLOTS UINT64_C(0x60009000)
#define CONTROL_STACK UINT64_C(0x70000000)
#define CONTROL_PID 0x200u
#define STUB_STEP 32
/* Separate fully immutable gate page. The caller has an ordinary Win64
 * shadow area. Check preserves all argument registers and RAX. Dispatch
 * uses R11 (ABI-volatile) for its target; validated transfer restores RAX
 * and changes RIP in the trap frame. Returning to the stub would fault. */
static const u8 check_gate[]={0x50,0xb8,0x10,0x04,0,0,0xcd,0x80,0x58,0xc3};
static const u8 dispatch_gate[]={0x49,0x89,0xc3,0xb8,0x11,0x04,0,0,0xcd,0x80,0x0f,0x0b};
_Static_assert(KFF_CHECK_OP==0x410 && KFF_DISPATCH_OP==0x411,"maintain x64 templates");
_Static_assert(KFF_CHECK_VA+STUB_STEP==KFF_DISPATCH_VA,"maintain slot delta");
bool kwin_ff_live_map(kwin_vm *vm) {
    if (!vm || kwin_vm_cr3(vm)) return false;
    u8 *page=kmalloc_try(KWIN_VM_PAGE_SIZE);
    if (!page) return false;
    memset(page,0xcc,KWIN_VM_PAGE_SIZE);
    memcpy(page,check_gate,sizeof check_gate);
    memcpy(page+STUB_STEP,dispatch_gate,sizeof dispatch_gate);
    bool ok=kwin_vm_map(vm,KFF_CHECK_VA,KWIN_VM_PAGE_SIZE,RX,page,KWIN_VM_PAGE_SIZE);
    kfree(page);
    return ok;
}

#include "kwin_ff_order.h"
#include "kwin_ff_runtime.h"
#include "kwin_ff_duo.h"
#ifdef KWIN_FF_TRIO_ENABLED
#include "kwin_ff_trio.h"
#ifdef KWIN_FF_MOZ_ENABLED
#include "kwin_ff_moz.h"
#define KFL_MAIN UINT64_C(0x140000000)
#define KFL_DRIVER UINT64_C(0x60012000)
#endif
static u32 runtime_limit(const struct kwin_ff_live *l) {
#ifdef KWIN_FF_MOZ_ENABLED
    if (l->moz) return l->exe?5:4;
#else
    (void)l;
#endif
    return 3;
}
#endif
#if defined(KWIN_FF_DUO_WORKER) || defined(KWIN_FF_TRIO_ENABLED)
#include "../threads/kwin_threads.h"
#endif
extern const u8 kwin_ff_control_page[4096],kwin_ff_control_return[],
                kwin_ff_control_check[],kwin_ff_control_dispatch[];

static u64 label(const u8 *p) {
    u64 offset=(uintptr_t)p-(uintptr_t)kwin_ff_control_page;
    return offset<4096 ? CONTROL_BASE+offset : 0;
}
static bool same_owner(const struct kwin_ff_live *l,const kwin_vm *owner) {
    if (!l || !owner || !l->process || owner!=l->process->vm || !l->cr3 ||
        !l->guard || !l->guard->indexed || !l->guard->seeded || !l->guard->pair.seeded ||
        kwin_vm_cr3(owner)!=l->cr3 || l->process->layout.teb!=l->teb ||
        !kwin_process_ready(l->process)) return false;
    u64 expected_teb=l->teb;
#if defined(KWIN_FF_DUO_WORKER) || defined(KWIN_FF_TRIO_ENABLED)
    if (l->duo_relay) {
        const struct kwin_process *p=l->process;
        const struct kwin_thread_view *v=p->active;
#ifdef KWIN_FF_TRIO_ENABLED
        if (!l->trio || !l->trio_active || l->trio_active>runtime_limit(l) || !v ||
            (v->tid!=p->tid && l->trio_active!=runtime_limit(l)) || !kwin_thread_is_running(l->duo_relay,p))
#else
        if (!l->duo || l->duo_active!=2 || !v || !kwin_thread_is_running(l->duo_relay,p))
#endif
            return false;
        if (v->tid==p->tid) {
            if (v->teb!=p->layout.teb || v->stack_limit!=p->stack_limit ||
                v->stack_top!=p->stack_top) return false;
        } else {
            if (p->tid==UINT32_MAX || v->tid!=p->tid+1 || v->teb!=KWIN_WORKER_TEB ||
                v->stack_top!=KWIN_WORKER_TOP || v->stack_limit!=KWIN_WORKER_LOW) return false;
            expected_teb=KWIN_WORKER_TEB;
        }
    } else
#endif
    if (l->duo_relay || l->process->active) return false;
    /* KamenOS uses a single CPU. Interrupt glue already ran SWAPGS, so
     * IA32_KERNEL_GS_BASE now holds the interrupted user TEB. CR3 and that
     * TEB MUST belong to this particular invocation, not simply be valid. */
    u64 root;
    u32 hi,lo;
    __asm__ volatile ("mov %%cr3,%0":"=r"(root));
    __asm__ volatile ("rdmsr":"=a"(lo),"=d"(hi):"c"(0xc0000102u));
    if (root!=l->cr3 || (((u64)hi<<32)|lo)!=expected_teb) return false;
#ifdef KWIN_FF_TRIO_ENABLED
    if (l->trio || l->trio_active) {
        const struct kwin_dll_registry *r=l->registry;
#ifdef KWIN_FF_MOZ_ENABLED
        if (l->moz) {
            if (l->exe && (!r || r->count!=12 || r->modules[0].base!=KFL_MAIN ||
                r->modules[0].image_size!=0x10a000 || r->modules[0].dependencies!=0x3c ||
                r->modules[0].kind!=KWIN_DLL_MAIN || !r->modules[0].pinned ||
                !r->modules[0].refs || !r->modules[0].plan || !r->modules[0].image ||
                r->modules[0].entry_rva!=0x3aeb0)) return false;
            return l->trio==&l->moz->trio && l->trio_active &&
                l->trio_active<=runtime_limit(l) && l->duo_relay &&
                !l->duo && !l->duo_active && !l->control && !l->leaf && !l->leaf_active && !l->order &&
                !l->pid_target && l->trio->pair.first.owner==owner && kwin_ff_moz_complete(l->moz) &&
                l->process->image_base==(l->exe?KFL_MAIN:KFM_DRIVER) && r && r->linked && !r->failed &&
                r->count==(l->exe?12u:8u) && r->order_count==4 && r->order[0]==2 && r->order[1]==3 &&
                r->order[2]==4 && r->order[3]==5 && r->modules[2].base==KFR_BASE &&
                r->modules[3].base==KFP_BASE && r->modules[4].base==KFC_BASE &&
                r->modules[5].base==KFM_BASE && !r->modules[2].dependencies &&
                r->modules[3].dependencies==4 && r->modules[4].dependencies==12 &&
                r->modules[5].dependencies==28 && r->modules[6].base==0x60014000 &&
                r->modules[7].base==0x4e130000;
        }
#endif
        return l->trio && l->trio_active && l->trio_active<=3 && l->duo_relay &&
            !l->duo && !l->duo_active && !l->control && !l->leaf && !l->leaf_active && !l->order &&
            !l->pid_target && l->trio->pair.first.owner==owner && kwin_ff_trio_complete(l->trio) &&
            l->process->image_base==KFC_DRIVER && r && r->linked && !r->failed &&
            r->count==5 && r->order_count==3 && r->order[0]==2 && r->order[1]==3 &&
            r->order[2]==4 && r->modules[2].base==KFR_BASE && r->modules[3].base==KFP_BASE &&
            r->modules[4].base==KFC_BASE && !r->modules[2].dependencies &&
            r->modules[3].dependencies==4 && r->modules[4].dependencies==12;
    }
#endif
    if (l->duo || l->duo_active)
        return l->duo && l->duo_active && l->duo_active<=2 && l->registry &&
            !l->control && !l->leaf && !l->leaf_active && !l->order && !l->pid_target &&
            l->duo->first.owner==owner && l->duo->first.resolved==KFR_COUNT &&
            l->duo->external==22 && l->duo->local==5 && l->process->image_base==KFP_DRIVER &&
            l->registry->linked && !l->registry->failed && l->registry->count==4 &&
            l->registry->order_count==2 && l->registry->order[0]==2 && l->registry->order[1]==3 &&
            l->registry->modules[2].base==KFR_BASE && l->registry->modules[3].base==KFP_BASE;
    if (l->control)
        return !l->order && !l->leaf && !l->registry && !l->leaf_active &&
            l->process->image_base==CONTROL_BASE &&
            l->pid_target==kwin_invoke_address(CONTROL_PID);
    if (l->leaf || l->registry || l->leaf_active)
        return l->leaf && l->registry && l->leaf_active && !l->order && !l->pid_target &&
            l->leaf->owner==owner && l->leaf->resolved==KFR_COUNT &&
            l->process->image_base==KFR_DRIVER && l->registry->linked &&
            !l->registry->failed && l->registry->order_count==1 &&
            l->registry->count==3 && l->registry->order[0]==2 &&
            l->registry->modules[2].base==KFR_BASE;
    /* There is no live signed process construction in this build. Never
     * treat a static successful guard or TLS plan as a binding grant. */
    return l->order && !l->pid_target && l->process==&l->order->process &&
        l->order->graph.linked && !l->order->graph.failed &&
        l->order->nsteps==8 && l->order->readonly_iats==5;
}
static bool access(const kwin_vm *vm,u64 va,u32 n,u32 mode) {
    struct kwin_vm_view m;
    return n && kwin_vm_query(vm,va,&m) && m.access==mode && !m.arena && !m.section &&
           m.limit>va && n<=m.limit-va && kwin_vm_check(vm,va,n,mode);
}
bool kwin_ff_live_image(void *ctx,const kwin_vm *owner,u64 base) {
    const struct kwin_ff_live *l=ctx;
    if (!same_owner(l,owner) || l->control) return false;
#ifdef KWIN_FF_TRIO_ENABLED
#ifdef KWIN_FF_MOZ_ENABLED
    if (l->moz && l->exe && base==KFL_MAIN) return l->trio_active==5;
    if (l->moz && base==KFM_BASE) return l->trio_active>=4;
#endif
    if (l->trio) return base==KFR_BASE || (l->trio_active>=2 && base==KFP_BASE) ||
                                (l->trio_active>=3 && base==KFC_BASE);
#endif
    if (l->duo) return base==KFR_BASE || (l->duo_active==2 && base==KFP_BASE);
    if (l->leaf) return base==KFR_BASE;
    if (!l->order || l->order->graph.count!=5) return false;
    for (unsigned j=0;j<5;j++) {
        const struct kwin_dll_module *m=l->order->graph.modules+j;
        if (m->base==base && m->plan && m->image && m->image_size==m->plan->image_size)
            return true;
    }
    return false;
}
bool kwin_ff_live_duo(struct kwin_ff_live *l,const struct kwin_process *p,
                      const struct kwin_five_guard *g,const struct kwin_ff_pair *pair,
                      const struct kwin_dll_registry *r) {
    if (!l || !p || !g || !pair || !r || l->process || l->guard || l->order || l->leaf ||
        l->registry || l->control || l->leaf_active || l->teb || l->cr3 || l->pid_target ||
        l->duo || l->duo_active || !g->indexed || !g->seeded || !g->pair.indexed || !g->pair.seeded ||
        !kwin_process_ready(p) || p->active || p->image_base!=KFP_DRIVER ||
        pair->first.owner!=p->vm || pair->first.resolved!=KFR_COUNT ||
        pair->first.originals!=3 || pair->first.fixups!=196 || pair->fixups!=142 ||
        pair->external!=22 || pair->local!=5 || g->crt[1].base!=KFR_BASE ||
        g->crt[1].eh_count!=15 || g->crt[1].gfids_count!=107 ||
        g->crt[2].base!=KFP_BASE || g->crt[2].eh_count!=6 || g->crt[2].gfids_count!=14 ||
        !r->linked || r->failed || r->count!=4 || r->order_count!=2 || r->order[0]!=2 ||
        r->order[1]!=3 || r->modules[2].dependencies || r->modules[3].dependencies!=4 ||
        r->modules[0].base!=KFP_DRIVER || r->modules[0].kind!=KWIN_DLL_MAIN ||
        r->modules[1].kind!=KWIN_DLL_BUILTIN || r->modules[1].base!=KWIN_THUNK_VA ||
        r->builtin!=kwin_ff_runtime_service || r->ctx!=&pair->first ||
        r->route!=kwin_ff_runtime_contract) return false;
    const kwin_vm *vm=p->vm;
    u8 stub[sizeof dispatch_gate];
    if (!access(vm,KFP_DRIVER,4096,RX) || !access(vm,KFP_DRIVER+4096,16,RO) ||
        !access(vm,KFF_CHECK_VA,4096,RX) ||
        !kwin_vm_read(vm,stub,KFF_CHECK_VA,sizeof check_gate) ||
        memcmp(stub,check_gate,sizeof check_gate) ||
        !kwin_vm_read(vm,stub,KFF_DISPATCH_VA,sizeof dispatch_gate) ||
        memcmp(stub,dispatch_gate,sizeof dispatch_gate)) return false;
    for (u32 j=0;j<2;++j) {
        const struct kwin_dll_module *m=r->modules+2+j;
        const u64 base=j?KFP_BASE:KFR_BASE;
        const u32 offset=j?0x5000:0x20000,span=j?0x100:0x148,entry=j?0x44a0:0x1ba60;
        u64 check=0,dispatch=0,dllmain=0;
        if (m->kind!=KWIN_DLL_PRIVATE || m->base!=base || !m->image || !m->plan ||
            m->image_size!=(j?KFP_SIZE:KFR_SIZE) || m->entry_rva!=entry ||
            !access(vm,base+offset,span,RO) || !access(vm,base+offset+span,24,RO) ||
            !access(vm,base+entry,1,RX) ||
            !kwin_vm_read(vm,&check,base+offset+span,8) || check!=KFF_CHECK_VA ||
            !kwin_vm_read(vm,&dispatch,base+offset+span+16,8) || dispatch!=KFF_DISPATCH_VA ||
            !kwin_vm_read(vm,&dllmain,KFP_DRIVER+4096+8*j,8) || dllmain!=base+entry) return false;
        const u32 *off=j?pair->offsets:pair->first.offsets;
        const u64 *address=j?pair->addresses:pair->first.addresses;
        for (u32 i=0;i<(j?KFP_COUNT:KFR_COUNT);++i) {
            u64 ptr;
            if (off[i]<offset || off[i]>=offset+span || (off[i]&7) ||
                !kwin_vm_read(vm,&ptr,base+off[i],8) || ptr!=address[i]) return false;
            if (j && i>=6 && i<=10) {
                /* A direct name-bound import, not an indirect CFG grant. */
                if (ptr<KFR_BASE || ptr-KFR_BASE>=KFR_SIZE || !access(vm,ptr,1,RX)) return false;
            } else if (ptr<KWIN_THUNK_VA || ptr-KWIN_THUNK_VA>=KWIN_THUNK_BYTES ||
                (ptr-KWIN_THUNK_VA)%KWIN_THUNK_LEN || !access(vm,ptr,KWIN_THUNK_LEN,RX) ||
                !kwin_ff_runtime_permits(&pair->first,KWIN_OP_LOW+(ptr-KWIN_THUNK_VA)/KWIN_THUNK_LEN))
                return false;
        }
    }
    for (u32 j=0;j<3;++j) {
        u64 base=j<2?g->pair.config[j].base:g->crt[0].base;
        u32 n=j<2?g->pair.config[j].image_size:g->crt[0].image_size;
        struct kwin_vm_view v;
        if (!kwin_vm_query(vm,base,&v) || v.allocation || v.access || v.limit<base+n) return false;
    }
    *l=(struct kwin_ff_live){.process=p,.guard=g,.cr3=kwin_vm_cr3(vm),
                              .teb=p->layout.teb,.duo=pair,.registry=r};
    return true;
}
bool kwin_ff_live_leaf(struct kwin_ff_live *l,const struct kwin_process *p,
                       const struct kwin_five_guard *g,const struct kwin_ff_runtime *leaf,
                       const struct kwin_dll_registry *r) {
    if (!l || !p || !g || !leaf || !r || l->process || l->guard || l->order || l->leaf ||
        l->duo || l->duo_active || l->registry || l->control || l->leaf_active || l->teb || l->cr3 || l->pid_target ||
        !g->indexed || !g->seeded || !g->pair.indexed || !g->pair.seeded ||
        !kwin_process_ready(p) || p->active || p->image_base!=KFR_DRIVER ||
        leaf->owner!=p->vm || leaf->resolved!=KFR_COUNT ||
        leaf->originals!=3 || leaf->fixups!=196 || g->crt[1].base!=KFR_BASE ||
        g->crt[1].eh_count!=15 || g->crt[1].gfids_count!=107 ||
        !r->linked || r->failed || r->count!=3 || r->order_count!=1 || r->order[0]!=2 ||
        r->modules[0].base!=KFR_DRIVER || r->modules[0].kind!=KWIN_DLL_MAIN ||
        r->modules[1].kind!=KWIN_DLL_BUILTIN || r->modules[2].kind!=KWIN_DLL_PRIVATE ||
        r->modules[2].base!=KFR_BASE || r->modules[2].image_size!=KFR_SIZE ||
        r->modules[2].entry_rva!=0x1ba60 || !r->modules[2].image || !r->modules[2].plan)
        return false;
    const kwin_vm *vm=p->vm;
    u64 check=0,dispatch=0,dllmain=0;
    if (!access(vm,KFR_BASE+0x20000,0x148,RO) ||
        !access(vm,KFR_BASE+0x20148,24,RO) || !access(vm,KFR_BASE+0x1ba60,1,RX) ||
        !access(vm,KFR_DRIVER,4096,RX) || !access(vm,KFR_DRIVER+4096,8,RO) ||
        !access(vm,KFF_CHECK_VA,4096,RX) ||
        !kwin_vm_read(vm,&check,KFR_BASE+0x20148,8) || check!=KFF_CHECK_VA ||
        !kwin_vm_read(vm,&dispatch,KFR_BASE+0x20158,8) || dispatch!=KFF_DISPATCH_VA ||
        !kwin_vm_read(vm,&dllmain,KFR_DRIVER+4096,8) || dllmain!=KFR_BASE+0x1ba60) return false;
    for (u32 j=0;j<KFR_COUNT;j++) {
        u64 target=0;
        if (leaf->offsets[j]<0x20000 || leaf->offsets[j]>=0x20148 || (leaf->offsets[j]&7) ||
            !kwin_vm_read(vm,&target,KFR_BASE+leaf->offsets[j],8) ||
            target!=leaf->addresses[j] || !access(vm,target,KWIN_THUNK_LEN,RX)) return false;
    }
    for (u32 j=0;j<5;j++) {
        if (j==3) continue;
        u64 base=j<2?g->pair.config[j].base:g->crt[j-2].base;
        u32 n=j<2?g->pair.config[j].image_size:g->crt[j-2].image_size;
        struct kwin_vm_view v;
        if (!kwin_vm_query(vm,base,&v) || v.allocation || v.access || v.limit<base+n)
            return false;
    }
    *l=(struct kwin_ff_live){.process=p,.guard=g,.cr3=kwin_vm_cr3(vm),
                              .teb=p->layout.teb,.leaf=leaf,.registry=r};
    return true;
}
bool kwin_ff_live_bind(struct kwin_ff_live *l,const struct kwin_ff_order *o,
                       const struct kwin_five_guard *g) {
    if (!l || !o || !g || l!=&o->callbacks || l->process || l->guard || l->order ||
        l->duo || l->duo_active || l->leaf || l->registry || l->leaf_active ||
        l->control || l->teb || l->pid_target || l->cr3 || !g->seeded || !g->indexed ||
        !g->pair.seeded || !g->pair.indexed || o->graph.failed || o->graph.linked ||
        o->graph.count!=5 || o->nsteps!=8 || o->readonly_iats!=5 ||
        !kwin_process_ready(&o->process)) return false;
    const kwin_vm *vm=o->process.vm;
    for (u32 j=0;j<5;++j) {
        const struct kwin_dll_module *m=o->graph.modules+j;
        u64 base=j<2?g->pair.config[j].base:g->crt[j-2].base;
        u32 size=j<2?g->pair.config[j].image_size:g->crt[j-2].image_size;
        if (m->base!=base || m->image_size!=size ||
            !access(vm,base+m->entry_rva,1,RX)) return false;
    }
    u8 bytes[sizeof dispatch_gate];
    if (!access(vm,KFF_CHECK_VA,4096,RX) ||
        !kwin_vm_read(vm,bytes,KFF_CHECK_VA,sizeof check_gate) ||
        memcmp(bytes,check_gate,sizeof check_gate) ||
        !kwin_vm_read(vm,bytes,KFF_DISPATCH_VA,sizeof dispatch_gate) ||
        memcmp(bytes,dispatch_gate,sizeof dispatch_gate)) return false;
    *l=(struct kwin_ff_live){.process=&o->process,.guard=g,.order=o,
         .cr3=kwin_vm_cr3(vm),.teb=o->process.layout.teb};
    return true;
}
static bool provider(const struct kwin_ff_live *l,u64 va) {
    if (!l->control || va!=l->pid_target) return false;
    const u8 pid[]={0xb8,0,2,0,0,0xcd,0x80,0xc3};
    u8 bytes[sizeof pid];
    return access(l->process->vm,va,sizeof pid,RX) &&
        kwin_vm_read(l->process->vm,bytes,va,sizeof bytes) && !memcmp(bytes,pid,sizeof bytes);
}
/* An exact, previously authenticated GFID is a necessary but insufficient
 * condition: a different process, an unlinked graph, suppressed exports,
 * unresolved overrides, code gaps, RX thunks without a grant and mutable
 * executable memory are never valid targets. */
bool kwin_ff_live_target(void *ctx,const kwin_vm *owner,u64 dest) {
    const struct kwin_ff_live *l=ctx;
    if (!same_owner(l,owner)) return false;
    if (l->control) return provider(l,dest);
#ifdef KWIN_FF_TRIO_ENABLED
    if (l->trio && !(dest>=KFR_BASE && dest-KFR_BASE<KFR_SIZE) &&
        !(l->trio_active>=2 && dest>=KFP_BASE && dest-KFP_BASE<KFP_SIZE) &&
#ifdef KWIN_FF_MOZ_ENABLED
        !(l->moz && l->exe && l->trio_active==5 && dest>=KFL_MAIN && dest-KFL_MAIN<0x10a000) &&
        !(l->moz && l->trio_active>=4 && dest>=KFM_BASE && dest-KFM_BASE<KFM_SIZE) &&
#endif
        !(l->trio_active>=3 && dest>=KFC_BASE && dest-KFC_BASE<KFC_SIZE)) return false;
#endif
    if (l->duo && !(dest>=KFR_BASE && dest-KFR_BASE<KFR_SIZE) &&
        !(l->duo_active==2 && dest>=KFP_BASE && dest-KFP_BASE<KFP_SIZE)) return false;
    if (l->leaf && (dest<KFR_BASE || dest-KFR_BASE>=KFR_SIZE)) return false;
    return kwin_five_classify(l->guard,dest)==KWIN_FIVE_CANDIDATE &&
        access(owner,dest,1,RX);
}
static bool callsite(const struct kwin_ff_live *l,u64 ret,u64 gate,bool check) {
    const kwin_vm *vm=l->process->vm;
    /* Support only the exact x64 call [rip+disp32] form. In particular
     * don't infer a guard invocation from a random return into RX memory.
     * Other call forms and tail callers need independently checked paths. */
    u8 call[6];
    if (ret<KWIN_VM_LOW+6 || ret>=KWIN_VM_END || !access(vm,ret-6,7,RX) ||
        !kwin_vm_read(vm,call,ret-6,6) || call[0]!=0xff || call[1]!=0x15) return false;
    u64 slot=ret+(int64_t)(int32_t)kd32(call+2),value=0;
    if ((slot&7) || !access(vm,slot,8,RO) || !kwin_vm_read(vm,&value,slot,8) ||
        value!=gate) return false;
    if (l->control) return slot==CONTROL_SLOTS+(check?0:8) &&
        ret==label(check?kwin_ff_control_check:kwin_ff_control_dispatch);
#ifdef KWIN_FF_TRIO_ENABLED
    if (l->trio) {
        static const u32 at[5]={0x20148,0x5100,0x63638,0xa2458,0x6d9b0};
        if (l->trio_active>runtime_limit(l)) return false;
        for (u32 j=0;j<l->trio_active;++j) {
            const struct kwin_dll_module *m=l->registry->modules+(j==4?0:j+2);
            if (ret<=m->base+6 || ret-m->base>=m->image_size) continue;
            return m->plan && slot==m->base+at[j]+(check?0:16) &&
                kdrun(m->plan,(u32)(ret-6-m->base),KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)>=7;
        }
        return false;
    }
#endif
    if (l->duo) {
        for (u32 j=0;j<l->duo_active;++j) {
            const struct kwin_dll_module *m=l->registry->modules+2+j;
            if (ret<=m->base+6 || ret-m->base>=m->image_size) continue;
            return m->plan && slot==m->base+(j?0x5100u:0x20148u)+(check?0:16) &&
                kdrun(m->plan,(u32)(ret-6-m->base),KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)>=7;
        }
        return false;
    }
    if (l->leaf) {
        const struct kwin_dll_module *m=l->registry->modules+2;
        return ret>KFR_BASE+6 && ret-KFR_BASE<KFR_SIZE && m->plan &&
            slot==KFR_BASE+0x20148+(check?0:16) &&
            kdrun(m->plan,(u32)(ret-6-KFR_BASE),KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)>=7;
    }
    static const u32 offset[5]={0x6d9b0,0xa2458,0x63638,0x20148,0x5100};
    for (u32 j=0;j<5;++j) {
        const struct kwin_dll_module *m=l->order->graph.modules+j;
        if (ret<=m->base+6 || ret-m->base>=m->image_size) continue;
        return slot==m->base+offset[j]+(check?0:16) &&
            kdrun(m->plan,(u32)(ret-6-m->base),KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)>=7;
    }
    return false;
}
bool kwin_ff_live_call(void *ctx,struct regs *r) {
    const struct kwin_ff_live *l=ctx;
    if (!l || !l->process || !r || !same_owner(l,l->process->vm) ||
        r->vec!=0x80 || r->err || r->cs!=0x23 || r->ss!=0x1b ||
        (r->rflags&~UINT64_C(0x8d5))!=0x202 ||
        (r->rax!=KFF_CHECK_OP && r->rax!=KFF_DISPATCH_OP)) return false;
    const kwin_vm *vm=l->process->vm;
    bool check=r->rax==KFF_CHECK_OP;
    u64 gate=check?KFF_CHECK_VA:KFF_DISPATCH_VA;
    u32 n=check?sizeof check_gate:sizeof dispatch_gate;
    u8 bytes[sizeof dispatch_gate];
    u32 saved=check?8u:0u;
    const struct kwin_thread_view *v=l->process->active;
    const u64 low=v?v->stack_limit:l->process->stack_limit;
    const u64 high=v?v->stack_top:l->process->stack_top;
    u64 ret=0;
    if (r->rip!=gate+n-2 || !access(vm,gate,n,RX) || !kwin_vm_read(vm,bytes,gate,n) ||
        memcmp(bytes,check?check_gate:dispatch_gate,n) ||
        r->rsp<low || r->rsp>high-40-saved ||
        ((r->rsp+saved)&15)!=8 || !kwin_vm_check(vm,r->rsp,40+saved,RW) ||
        !kwin_vm_read(vm,&ret,r->rsp+saved,8) || !callsite(l,ret,gate,check)) return false;
    u64 target=check?r->rcx:r->r11;
    if (!kwin_ff_live_target(ctx,vm,target)) return false;
    if (!check) r->rip=r->rax=target;
    return true;
}

struct control {
    struct kwin_ff_live l;
    struct kwin_process user;
    u32 checks,dispatches,providers;
    bool refused;
};
static bool service(void *ctx,struct regs *r) {
    struct control *c=ctx;
    if (!c || !r || c->refused) return false;
    if (r->rax==KFF_CHECK_OP || r->rax==KFF_DISPATCH_OP) {
        bool check=r->rax==KFF_CHECK_OP;
        if (c->checks!=!check || c->dispatches || c->providers) return false;
        if (!kwin_ff_live_call(&c->l,r)) { c->refused=true; return false; }
        if (check) ++c->checks;
        else ++c->dispatches;
        return true;
    }
    u64 argv[12],ret=0;
    u8 fx[512];
    struct regs unrelated=*r;
    if (kwin_enter_snapshot_fx(&unrelated,fx) || !kwin_enter_snapshot_fx(r,fx) ||
        kd32(fx+24)!=0x1f80 || kd64(fx+8) || kd64(fx+16) ||
        kwin_enter_restore_xmm(&unrelated,fx+160) || !kwin_enter_restore_xmm(r,fx+160))
        return false;
    if (r->rax!=CONTROL_PID || c->checks!=1 || c->dispatches!=1 || c->providers ||
        !same_owner(&c->l,c->user.vm) || !provider(&c->l,c->l.pid_target) ||
        !kwin_invoke_args(c->user.vm,r,4,argv) ||
        argv[0]!=0x6172 || argv[1]!=0x2468 || argv[2]!=0x1357 || argv[3]!=0x5317 ||
        !kwin_vm_read(c->user.vm,&ret,r->rsp,8) || ret!=label(kwin_ff_control_dispatch) ||
        !kwin_process_call(&c->user,r)) return false;
    ++c->providers;
    return r->rax==c->user.pid;
}
/* One independent VM per outcome, one lifetime per invocation. Controls
 * have neither PE pages nor the signed process's address space or TEB. */
static bool probe(const struct kwin_five_guard *g,u64 pid,u64 check,u64 dispatch,
                  struct kwin_ff_live_proof *proof) {
    kwin_vm *vm=kwin_vm_create();
    if (!vm) return false;
    struct control c={0};
    const u64 slots[]={KFF_CHECK_VA,KFF_DISPATCH_VA,check,dispatch};
    bool ok=false;
    if (!kwin_invoke_map(vm) || !kwin_ff_live_map(vm) ||
        !kwin_vm_map(vm,CONTROL_BASE,4096,RX,kwin_ff_control_page,4096) ||
        !kwin_vm_map(vm,CONTROL_SLOTS,4096,RO,slots,sizeof slots) ||
        !kwin_vm_map(vm,CONTROL_STACK-65536,65536,RW,NULL,0) ||
        !kwin_process_fixture(&c.user,vm,"C:\\KamenOS\\cfgcheck.exe",
                              CONTROL_BASE,8192,0,CONTROL_STACK-65536,CONTROL_STACK) ||
        !kwin_vm_seal(vm) || !kwin_process_ready(&c.user)) goto done;
    for (u32 j=0;j<5;++j) {
        u64 base=j<2?g->pair.config[j].base:g->crt[j-2].base;
        u32 n=j<2?g->pair.config[j].image_size:g->crt[j-2].image_size;
        struct kwin_vm_view v;
        if (!kwin_vm_query(vm,base,&v) || v.allocation || v.access || v.limit<base+n) goto done;
    }
    c.l=(struct kwin_ff_live){.process=&c.user,.guard=g,.cr3=kwin_vm_cr3(vm),
        .teb=c.user.layout.teb,.control=true,.pid_target=pid};
    const struct kwin_enter_options opt={
        .service=service,.teb=c.l.teb,.tick_limit=100,.call_limit=5
    };
    kwin_result out={0};
    int status=kwin_enter_ex(c.l.cr3,CONTROL_BASE,c.user.layout.rsp,NULL,&c,&out,&opt);
    c.l=(struct kwin_ff_live){0};
    if (out.cs!=0x23 || out.vector!=0x80 || out.error) goto done;
    if (check==pid && dispatch==pid) {
        if (status!=KWIN_EXIT || out.calls!=4 || out.exit_code!=c.user.pid ||
            out.rip!=label(kwin_ff_control_return) || c.refused || c.checks!=1 ||
            c.dispatches!=1 || c.providers!=1) goto done;
        ++proof->check; ++proof->dispatch; ++proof->provider;
    } else {
        bool atcheck=check!=pid;
        if (status!=KWIN_PROTOCOL || !c.refused || c.providers || c.dispatches ||
            out.calls!=(atcheck?1u:2u) || c.checks!=!atcheck ||
            out.rip!=(atcheck?KFF_CHECK_VA+sizeof check_gate-2:
                              KFF_DISPATCH_VA+sizeof dispatch_gate-2)) goto done;
        ++proof->denied;
    }
    ok=true;
done:
    kwin_process_release(&c.user);
    kwin_vm_destroy(vm);
    return ok;
}
bool kwin_ff_live_control(const struct kwin_five_guard *g,u64 pid,
                          struct kwin_ff_live_proof *proof) {
    if (!proof || !g || !g->indexed || !g->seeded || !g->pair.seeded ||
        pid!=kwin_invoke_address(CONTROL_PID)) return false;
    struct kwin_ff_live_proof result={0};
    u64 foreign=g->pair.config[0].base+g->pair.targets[0];
    if (kwin_five_classify(g,foreign)!=KWIN_FIVE_CANDIDATE ||
        !probe(g,pid,pid,pid,&result) ||
        !probe(g,pid,pid+1,pid,&result) ||
        !probe(g,pid,kwin_invoke_address(CONTROL_PID+1),pid,&result) ||
        !probe(g,pid,pid,CONTROL_STACK-32,&result) ||
        !probe(g,pid,pid,foreign,&result) || result.denied!=4) return false;
    *proof=result;
    return true;
}

#ifdef KWIN_FF_TRIO_ENABLED
/* Two exact sealed profiles share the three runtime dependencies.
 * Only the separate Mozilla profile may contain the additional DLL;
 * neither profile may map Firefox.exe. */
static bool bind_runtime(struct kwin_ff_live *l,const struct kwin_process *p,
                  const struct kwin_five_guard *g,const struct kwin_ff_trio *tri,
                  const struct kwin_dll_registry *r,bool moz,bool exe) {
    const u64 driver=moz?UINT64_C(0x60010000):KFC_DRIVER;
    const u64 main=exe?UINT64_C(0x140000000):driver;
    if (exe && !moz) return false;
#ifndef KWIN_FF_MOZ_ENABLED
    if (moz) return false;
#else
    if (!l || l->moz || l->exe) return false;
#endif
    if (!l || !p || !g || !tri || !r || l->process || l->guard || l->order || l->leaf ||
        l->registry || l->control || l->leaf_active || l->teb || l->cr3 || l->pid_target ||
        l->duo || l->duo_active || l->duo_relay || l->trio || l->trio_active || !g->indexed ||
        !g->seeded || !g->pair.indexed || !g->pair.seeded || !kwin_process_ready(p) ||
        p->active || p->image_base!=main || tri->pair.first.owner!=p->vm ||
        !kwin_ff_trio_complete(tri) || !r->linked || r->failed || r->count!=(exe?12u:moz?8u:5u) ||
        r->order_count!=(moz?4u:3u) || !r->builtin || !r->route || r->ctx ||
        r->modules[0].base!=main || r->modules[0].kind!=KWIN_DLL_MAIN ||
        r->modules[1].kind!=KWIN_DLL_BUILTIN || r->modules[1].base!=KWIN_THUNK_VA ||
        r->modules[0].image_size!=(exe?0x10a000u:8192u) || r->modules[1].image_size!=8192) return false;
    const kwin_vm *vm=p->vm;
    u8 stub[sizeof dispatch_gate];
    if (!access(vm,driver,4096,RX) || !access(vm,driver+4096,moz?40:24,RO) ||
        !access(vm,KFF_CHECK_VA,4096,RX) ||
        !kwin_vm_read(vm,stub,KFF_CHECK_VA,sizeof check_gate) ||
        memcmp(stub,check_gate,sizeof check_gate) ||
        !kwin_vm_read(vm,stub,KFF_DISPATCH_VA,sizeof dispatch_gate) ||
        memcmp(stub,dispatch_gate,sizeof dispatch_gate)) return false;
    static const struct {
        u64 base;
        u32 size,entry,iat,span,count,edges,idx,fids,eh;
    } specs[]={
        {KFR_BASE,KFR_SIZE,0x1ba60,0x20000,0x148,KFR_COUNT,0,1,107,15},
        {KFP_BASE,KFP_SIZE,0x44a0,0x5000,0x100,KFP_COUNT,4,2,14,6},
        {KFC_BASE,KFC_SIZE,0x60710,0x63000,0x638,KFC_COUNT,12,0,1209,145}
    };
    for (u32 j=0;j<3;++j) {
        const struct kwin_dll_module *m=r->modules+2+j;
        const u64 base=specs[j].base;
        const u32 offset=specs[j].iat,span=specs[j].span,entry=specs[j].entry;
        const struct kwin_crt_guard *cfg=&g->crt[specs[j].idx];
        u64 check=0,dispatch=0,dllmain=0;
        if (m->kind!=KWIN_DLL_PRIVATE || m->base!=base || !m->image || !m->plan ||
            !m->pinned || m->refs!=1 || m->dependencies!=specs[j].edges || r->order[j]!=j+2 ||
            cfg->base!=base || cfg->gfids_count!=specs[j].fids || cfg->eh_count!=specs[j].eh ||
            m->image_size!=specs[j].size || m->entry_rva!=entry ||
            !access(vm,base+offset,span,RO) || !access(vm,base+offset+span,24,RO) ||
            !access(vm,base+entry,1,RX) ||
            !kwin_vm_read(vm,&check,base+offset+span,8) || check!=KFF_CHECK_VA ||
            !kwin_vm_read(vm,&dispatch,base+offset+span+16,8) || dispatch!=KFF_DISPATCH_VA ||
            !kwin_vm_read(vm,&dllmain,driver+4096+8*j,8) || dllmain!=base+entry) return false;
        const u32 *off=j==2?tri->offsets:(j?tri->pair.offsets:tri->pair.first.offsets);
        const u64 *address=j==2?tri->addresses:(j?tri->pair.addresses:tri->pair.first.addresses);
        for (u32 i=0;i<specs[j].count;++i) {
            u64 ptr;
            if (off[i]<offset || off[i]>=offset+span || (off[i]&7) ||
                !kwin_vm_read(vm,&ptr,base+off[i],8) || ptr!=address[i]) return false;
            if ((j==1 && i>=6 && i<=10) || (j==2 && i<KFC_LOCAL)) {
                /* Direct import tails remain distinct from GFID grants. */
                const u64 dest=(j==2 && i==17)?KFP_BASE:KFR_BASE;
                if (ptr<dest || ptr-dest>=(dest==KFR_BASE?KFR_SIZE:KFP_SIZE) ||
                    !access(vm,ptr,1,RX)) return false;
            } else if (ptr<KWIN_THUNK_VA || ptr-KWIN_THUNK_VA>=KWIN_THUNK_BYTES ||
                (ptr-KWIN_THUNK_VA)%KWIN_THUNK_LEN || !access(vm,ptr,KWIN_THUNK_LEN,RX) ||
                !kwin_ff_trio_permits(tri,KWIN_OP_LOW+(ptr-KWIN_THUNK_VA)/KWIN_THUNK_LEN))
                return false;
        }
    }
    for (u32 j=0;j<(exe?0u:moz?1u:2u);++j) {
        u64 base=g->pair.config[j].base;
        struct kwin_vm_view v;
        if (!kwin_vm_query(vm,base,&v) || v.allocation || v.access ||
            v.limit<base+g->pair.config[j].image_size) return false;
    }
    *l=(struct kwin_ff_live){.process=p,.guard=g,.cr3=kwin_vm_cr3(vm),
                              .teb=p->layout.teb,.trio=tri,.registry=r};
    return true;
}
bool kwin_ff_live_trio(struct kwin_ff_live *l,const struct kwin_process *p,
                       const struct kwin_five_guard *g,const struct kwin_ff_trio *tri,
                       const struct kwin_dll_registry *r) {
    return bind_runtime(l,p,g,tri,r,false,false);
}
#ifdef KWIN_FF_MOZ_ENABLED
/* For mozglue the CFG slots do not immediately follow the IAT.
 * Four entries point at specific MSVCP BSS objects, never at code. */
static bool moz_addresses(const struct kwin_ff_moz *moz,const kwin_vm *vm) {
    u32 external=0,local=0,data=0;
    for (u32 i=0;i<KFM_COUNT;++i) {
        const u32 off=moz->offsets[i];
        u64 ptr;
        if ((off&7) || off<0xaa578 || off>0xaae30 || (i && moz->offsets[i-1]>=off) ||
            !kwin_vm_read(vm,&ptr,KFM_BASE+off,8) || ptr!=moz->addresses[i]) return false;
        if (off==0xaaa30 || off==0xaaa48 || off==0xaaaa0 || off==0xaaaa8) {
            const u32 rva=off==0xaaa30?0x94608:off==0xaaa48?0x94670:off==0xaaaa0?0x94130:0x94620;
            if (ptr!=KFC_BASE+rva || !access(vm,ptr,off==0xaaa30?4:8,KWIN_VM_R|KWIN_VM_W))
                return false;
            ++data;
        } else if ((off>=0xaa9d8 && off<0xaab08) || (off>=0xaab50 && off<0xaaba0) || off==0xaaba8) {
            const u64 base=off<0xaab08?KFC_BASE:off<0xaaba0?KFR_BASE:KFP_BASE;
            const u32 size=off<0xaab08?KFC_SIZE:off<0xaaba0?KFR_SIZE:KFP_SIZE;
            if (ptr<base || ptr-base>=size || !access(vm,ptr,1,RX)) return false;
            ++local;
        } else {
            if (ptr<KWIN_THUNK_VA || ptr-KWIN_THUNK_VA>=KWIN_THUNK_BYTES ||
                (ptr-KWIN_THUNK_VA)%KWIN_THUNK_LEN || !access(vm,ptr,KWIN_THUNK_LEN,RX) ||
                !kwin_ff_moz_permits(moz,KWIN_OP_LOW+(ptr-KWIN_THUNK_VA)/KWIN_THUNK_LEN))
                return false;
            ++external;
        }
    }
    return external==186 && local==45 && data==4;
}
static bool bind_moz(struct kwin_ff_live *l,const struct kwin_process *p,
                       const struct kwin_five_guard *g,const struct kwin_ff_moz *moz,
                       const struct kwin_dll_registry *r,bool exe) {
    if (!moz || !kwin_ff_moz_complete(moz) || !r || !p || !p->vm || !g ||
        r->count!=(exe?12u:8u) || r->order_count!=4 || r->order[3]!=5 || !g->pair.seeded) return false;
    const struct kwin_dll_module *m=r->modules+5;
    const struct kwin_lcfg *cfg=&g->pair.config[1];
    const kwin_vm *vm=p->vm;
    u64 check=0,dispatch=0,tls=0,dllmain=0;
    if (m->kind!=KWIN_DLL_PRIVATE || m->base!=KFM_BASE || !m->image || !m->plan ||
        !m->pinned || m->refs!=1 || m->dependencies!=28 || m->image_size!=KFM_SIZE ||
        m->entry_rva!=0x53640 || cfg->base!=KFM_BASE || cfg->gfids_count!=553 ||
        cfg->guard_flags!=0x500 || cfg->cookie_rva!=0xae040 ||
        !access(vm,KFM_BASE+0xaa578,0x8c0,RO) || !access(vm,KFM_BASE+0xa2458,24,RO) ||
        !access(vm,KFM_BASE+0x53640,1,RX) || !access(vm,KFM_BASE+0x52090,1,RX) ||
        !kwin_vm_read(vm,&check,KFM_BASE+0xa2458,8) || check!=KFF_CHECK_VA ||
        !kwin_vm_read(vm,&dispatch,KFM_BASE+0xa2468,8) || dispatch!=KFF_DISPATCH_VA ||
        !kwin_vm_read(vm,&tls,KFM_DRIVER+4096+24,8) || tls!=KFM_BASE+0x52090 ||
        !kwin_vm_read(vm,&dllmain,KFM_DRIVER+4096+32,8) || dllmain!=KFM_BASE+0x53640 ||
        kwin_five_classify(g,tls)!=KWIN_FIVE_CANDIDATE ||
        kwin_five_classify(g,dllmain)!=KWIN_FIVE_CANDIDATE || !moz_addresses(moz,vm) ||
        !bind_runtime(l,p,g,&moz->trio,r,true,exe)) return false;
    l->moz=moz;
    l->exe=exe;
    return true;
}
bool kwin_ff_live_moz(struct kwin_ff_live *l,const struct kwin_process *p,
                       const struct kwin_five_guard *g,const struct kwin_ff_moz *moz,
                       const struct kwin_dll_registry *r) {
    return bind_moz(l,p,g,moz,r,false);
}
/* Check the actual, sealed IAT independently of the typed transaction.
 * Exactly 86 genuine private RX exports, two named data locations and
 * 236 immutable OS bridges. A static binding never grants indirect CFG
 * authority (including suppressed targets); delay slots remain separate. */
static bool exe_addresses(const kwin_vm *vm,const u32 off[324],const u64 addr[324]) {
    u32 code=0,data=0,service=0;
    for (u32 j=0;j<324;++j) {
        const u32 at=off[j];
        u64 ptr;
        if ((at&7) || at<0x6f9d8 || at>=0x70490 || (j && off[j-1]>=at) ||
            !kwin_vm_read(vm,&ptr,KFL_MAIN+at,8) || ptr!=addr[j]) return false;
        if (at==0x6fb18 || at==0x6fd58) {
            if (ptr!=(at==0x6fb18?KFM_BASE+0xb138c:KFC_BASE+0x94670) ||
                !access(vm,ptr,at==0x6fb18?4:8,KWIN_VM_R|KWIN_VM_W)) return false;
            ++data;
            continue;
        }
        u64 base=0;
        u32 bytes=0;
        if (at<=0x6fb78) { base=KFM_BASE; bytes=KFM_SIZE; }
        else if (at>=0x6fd08 && at<=0x6fdd0) { base=KFC_BASE; bytes=KFC_SIZE; }
        else if (at>=0x70200 && at<=0x70238) { base=KFR_BASE; bytes=KFR_SIZE; }
        else if (at==0x70248) { base=KFP_BASE; bytes=KFP_SIZE; }
        if (base) {
            if (ptr<base || ptr-base>=bytes || !access(vm,ptr,1,RX)) return false;
            ++code;
        } else {
            if (ptr<KWIN_THUNK_VA || ptr-KWIN_THUNK_VA>=KWIN_THUNK_BYTES ||
                (ptr-KWIN_THUNK_VA)%KWIN_THUNK_LEN || !access(vm,ptr,KWIN_THUNK_LEN,RX)) return false;
            u32 op=KWIN_OP_LOW+(ptr-KWIN_THUNK_VA)/KWIN_THUNK_LEN;
            const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
            u8 actual[sizeof expected];
            if (op>=KWIN_OP_END || kwin_invoke_address(op)!=ptr ||
                !kwin_vm_read(vm,actual,ptr,sizeof actual) ||
                memcmp(actual,expected,sizeof actual)) return false;
            ++service;
        }
    }
    return code==86 && data==2 && service==236;
}
bool kwin_ff_live_exe(struct kwin_ff_live *l,const struct kwin_process *p,
                       const struct kwin_five_guard *g,const struct kwin_ff_moz *moz,
                       const struct kwin_dll_registry *r,const u32 offsets[324],
                       const u64 addresses[324]) {
    if (!l || !p || !p->vm || !g || !g->indexed || !g->seeded || !g->pair.seeded ||
        !r || !r->linked || r->failed || r->count!=12 || !offsets || !addresses ||
        !moz || !kwin_ff_moz_complete(moz) || !kwin_process_ready(p) || p->active) return false;
    const struct kwin_dll_module *m=r->modules;
    const struct kwin_lcfg *cfg=g->pair.config;
    const kwin_vm *vm=p->vm;
    u64 check=0,dispatch=0;
    if (m->kind!=KWIN_DLL_MAIN || m->base!=KFL_MAIN || !m->image || !m->plan ||
        !m->pinned || !m->refs || m->dependencies!=0x3c || m->image_size!=0x10a000 ||
        m->entry_rva!=0x3aeb0 || m->plan->entry_rva!=m->entry_rva ||
        m->plan->iat_rva!=0x6f9d8 || m->plan->iat_size!=0xab8 ||
        cfg->base!=KFL_MAIN || cfg->gfids_count!=303 || cfg->taken_iat_count!=1 ||
        cfg->guard_flags!=0x500 || cfg->cookie_rva!=0x75040 ||
        !access(vm,KFL_MAIN+0x6f9d8,0xab8,RO) || !access(vm,KFL_MAIN+0x6d9b0,24,RO) ||
        !kwin_vm_read(vm,&check,KFL_MAIN+0x6d9b0,8) || check!=KFF_CHECK_VA ||
        !kwin_vm_read(vm,&dispatch,KFL_MAIN+0x6d9c0,8) || dispatch!=KFF_DISPATCH_VA ||
        !access(vm,KFL_DRIVER,4096,RX) || !access(vm,KFL_DRIVER+4096,24,RO) ||
        !exe_addresses(vm,offsets,addresses)) return false;
    static const u32 target[3]={0x3aeb0,0x34a80,0x38120};
    for (u32 j=0;j<3;++j) {
        u64 ptr=0;
        if (!kwin_vm_read(vm,&ptr,KFL_DRIVER+4096+8*j,8) || ptr!=KFL_MAIN+target[j] ||
            kwin_five_classify(g,ptr)!=KWIN_FIVE_CANDIDATE || !access(vm,ptr,1,RX)) return false;
    }
    static const u32 builtins[6]={0x60014000,0x4e130000,0x4e134000,0x4e135000,0x4e136000,0x4e137000};
    for (u32 j=0;j<6;++j) {
        const struct kwin_dll_module *b=r->modules+6+j;
        if (b->kind!=KWIN_DLL_BUILTIN || b->base!=builtins[j] || b->image_size!=4096 ||
            !access(vm,b->base,4096,RO)) return false;
    }
    return bind_moz(l,p,g,moz,r,true);
}
#endif
#endif
