/* Four authenticated DLLs, one private x64 KamenOS application domain.
 * No EXE image is mapped, and the exposed process is not Firefox.
 * The five absolute entry targets are the release's original three CRT
 * DllMains, mozglue TLS callback and mozglue DllMain. Caller-owned staged
 * inputs stay immutable until every driver step returns or is stopped. */
#include "k.h"
#include "kwin_enter.h"
#include "kwin_ff_quad.h"
#include "kwin_ff_delay.h"
#include "kwin_static_tls.h"
extern const u8 kwin_ff_wer_identity[32];
#include "kwin_ff_namespace.h"
#include "kwin_ff_live.h"
#include "kwin_crt_exports.h"
#include "../dll/kwin_bytes.h"
#include "../threads/kwin_threads.h"
#if !defined(KWIN_FF_MOZ_ENABLED) || !defined(KWIN_FF_TRIO_ENABLED) || !defined(KWIN_FF_POOL_ENABLED) || !defined(KWIN_FF_WAIT_SCHEDULER)
#error The isolated four-DLL proof requires all scheduled providers.
#endif

#define QUAD_STACK UINT64_C(0x70000000)
#define QUAD_COMMIT UINT64_C(0x100000)
#define QUAD_IMAGE "C:\\KamenOS\\gluedll.exe"
#define RO KWIN_VM_R
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
extern const u8 kwin_ff_quad_driver[4096],kwin_ff_quad_return0[],kwin_ff_quad_exit0[],
                kwin_ff_quad_return1[],kwin_ff_quad_exit1[],
                kwin_ff_quad_return2[],kwin_ff_quad_exit2[],
                kwin_ff_quad_return3[],kwin_ff_quad_exit3[],
                kwin_ff_quad_return4[],kwin_ff_quad_exit4[];
static const struct spec {
    u64 base;
    u32 size,at,cookie,slot,entry,idx,edges;
    const char *name,*path;
    const u8 *ret,*exit;
} module_spec[]={
    {KFR_BASE,KFR_SIZE,0,0x26040,0x20148,0x1ba60,3,0,
     "vcruntime140.dll","C:\\Mozilla\\vcruntime140.dll",kwin_ff_quad_return0,kwin_ff_quad_exit0},
    {KFP_BASE,KFP_SIZE,KFR_SIZE,0x8040,0x5100,0x44a0,4,4,
     "vcruntime140_1.dll","C:\\Mozilla\\vcruntime140_1.dll",kwin_ff_quad_return1,kwin_ff_quad_exit1},
    {KFC_BASE,KFC_SIZE,KFR_SIZE+KFP_SIZE,0x927c0,0x63638,0x60710,2,12,
     "msvcp140.dll","C:\\Mozilla\\msvcp140.dll",kwin_ff_quad_return2,kwin_ff_quad_exit2},
    {KFM_BASE,KFM_SIZE,KFC_ALL,0xae040,0xa2458,0x53640,1,28,
     "mozglue.dll","C:\\Mozilla\\mozglue.dll",kwin_ff_quad_return4,kwin_ff_quad_exit4}
};
struct quad {
    struct kwin_ff_namespace n;
    struct kwin_ff_moz proof;
    struct kwin_link_workspace workspace;
    struct kwin_dll_registry link_view;
    struct kwin_process p;
    struct kwin_ff_live active;
    struct kwin_crt_exports exports;
    struct kwin_memory *memory;
    struct kwin_profile *profile;
    struct kwin_tls_callbacks tls;
    struct kwin_ff_delay delay;
    u32 count,guard,refused,attached,step;
    bool tls_pending;
    u8 stage[KFM_ALL],shadow[KFM_ALL];
};
static bool lookup(void *ctx,const char *dll,const char *name,u16 ordinal,u64 *result) {
    return kwin_ff_namespace_lookup(ctx,dll,name,ordinal,result);
}
/* The pinned mozglue export table contains code as well as data. It
 * is not a generic code-only DLL. Validate sorted names, distinct exact
 * ordinals, each target's section role and the expected 409+30 split.
 * No export table grants CFG authority or executable rights. */
static bool glue_exports(const struct kwin_ff_pair_input *in,u32 *directory,u32 *bytes) {
    const u8 *p=in->image;
    const struct kwin_pe_plan *plan=in->plan;
    const u32 dir=0xa2962,size=0x6fb9,nt=kd32(p+60);
    if (!kdspan(nt,24+120,plan->headers_size) || kd32(p+nt+24+112)!=dir ||
        kd32(p+nt+24+116)!=size || kdrun(plan,dir,KWIN_PE_R,KWIN_PE_W|KWIN_PE_X)<size ||
        kd32(p+dir+12)!=0xa298a || memcmp(p+0xa298a,"mozglue.dll",12) ||
        kd32(p+dir+16)!=1 || kd32(p+dir+20)!=439 || kd32(p+dir+24)!=439 ||
        kd32(p+dir+28)!=0xa2996 || kd32(p+dir+32)!=0xa3072 || kd32(p+dir+36)!=0xa374e)
        return false;
    const char *last=NULL;
    const struct kwin_pe_section *data=plan->sections+2;
    if (plan->section_count!=7 || data->rva!=0xae000 || data->size!=15508 ||
        data->file_size!=1536 || data->flags!=(KWIN_PE_R|KWIN_PE_W)) return false;
    u32 code=0,initialized=0,zeroed=0;
    for (u32 j=0;j<439;++j) {
        u32 f=kd32(p+0xa2996+4*j),n=kd32(p+0xa3072+4*j);
        if (kd16(p+0xa374eu+2*j)!=j || n<dir || n>=dir+size ||
            !kdascii(p+n,dir+size-n,KWIN_LINK_MAX_NAME) ||
            (last && kdcmp(last,(const char *)(p+n))>=0)) return false;
        last=(const char *)(p+n);
        if (f>=0x1000 && f<0x1000+598324 && kdrun(plan,f,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W))
            ++code;
        else if (f>=data->rva && f-data->rva<data->size) {
            if (f-data->rva<data->file_size) ++initialized;
            else if (!p[f]) ++zeroed;
            else return false;
        }
        else return false;
    }
    *directory=dir;
    *bytes=size;
    return code==409 && initialized==2 && zeroed==28;
}
/* All 482 ordinary slots must be generated twice: the authenticated
 * name/ordinal/RVA-specific binder and the actual DLL registry linker.
 * Its private, static-only view uses the exact contracted imports; the
 * dynamic router on the real process remains unchanged. Neither registry
 * is published until every byte and dependency agrees. */
static bool bind_quad(struct quad *s,const struct kwin_ff_pair_input items[4],
                       const struct kwin_guard_copy *copy) {
    struct kwin_dll_registry *r=&s->n.reg,*v=&s->link_view;
    if (r->count!=2 || r->linked || r->failed || r->builtin!=kwf_builtin ||
        r->route!=kwf_route || r->ctx) return false;
    for (u32 j=0;j<4;++j) {
        const struct spec *q=module_spec+j;
        const u32 n=q->size,at=q->at,cookie_rva=q->cookie,slot=q->slot;
        const struct kwin_pe_plan *plan=items[j].plan;
        if (!copy[j].image || copy[j].bytes!=n || !items[j].image || !plan ||
            items[j].length!=n || plan->entry_rva!=q->entry) return false;
        const u64 cookie=kd64(copy[j].image+cookie_rva);
        struct kwin_crt_exports *x=&s->exports;
        if (!cookie || cookie>>48 || cookie==kd64(items[j].image+cookie_rva) ||
            memcmp(items[j].image,copy[j].image,cookie_rva) ||
            memcmp(items[j].image+cookie_rva+8,copy[j].image+cookie_rva+8,n-cookie_rva-8) ||
            !(j==3 ? glue_exports(items+j,&x->directory,&x->directory_size) :
                    kwin_crt_exports_inspect(plan,items[j].image,n,q->name,x)) ||
            !kdspan(x->directory,40,n)) return false;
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
            .base=q->base,.entry_rva=q->entry,.image_size=n,
            .kind=KWIN_DLL_PRIVATE,.refs=1,.pinned=true,.plan=plan,.image=stage,
            .directory=x->directory,.directory_bytes=x->directory_size,
            .first_ordinal=kd32(e+16),.functions=kd32(e+20),.names=kd32(e+24),
            .eat=kd32(e+28),.npt=kd32(e+32),.ordinal_table=kd32(e+36)
        };
        strlcpy(m->name,q->name,sizeof m->name);
        strlcpy(m->path,q->path,sizeof m->path);
        ++r->count;
    }
    static const char nt[]="C:\\Windows\\System32\\ntdll.dll";
    if (!kwin_vm_map(s->n.owner,0x60014000,4096,RO,nt,sizeof nt) ||
        kwin_dll_builtin(r,nt,0x60014000,4096)!=KWIN_DLL_OK ||
        !kwin_ff_delay_prepare(&s->delay,s->n.owner,r,items+3)) return false;
    *v=*r;
    v->builtin=kwin_ff_moz_service;
    v->route=kwin_ff_moz_route;
    v->ctx=&s->proof;
    if (kwin_dll_link(v,&s->workspace)!=KWIN_DLL_OK ||
        !v->linked || v->failed || v->order_count!=4 || v->count!=8 ||
        memcmp(s->stage,s->shadow,KFM_ALL)) return false;
    for (u32 j=0;j<4;++j) {
        if (v->order[j]!=j+2 || v->modules[j+2].dependencies!=module_spec[j].edges ||
            v->modules[j+2].image!=r->modules[j+2].image) return false;
        r->modules[j+2].dependencies=v->modules[j+2].dependencies;
    }
    if (!kwin_dll_order(r) || r->order_count!=v->order_count ||
        memcmp(r->order,v->order,v->order_count)) return false;
    r->linked=v->linked;
    return true;
}
static bool mapped(struct quad *s,const struct kwin_dll_module *m) {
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
static bool map_quad(struct quad *s) {
    const struct kwin_dll_registry *r=&s->n.reg;
    kwin_vm *vm=s->n.owner;
    u64 entry[5];
    if ((uintptr_t)kwin_ff_quad_return3-(uintptr_t)kwin_ff_quad_driver!=0x130 ||
        (uintptr_t)kwin_ff_quad_exit3-(uintptr_t)kwin_ff_quad_driver!=0x13d) return false;
    entry[3]=KFM_BASE+0x52090;
    for (u32 j=0;j<4;++j) {
        const struct spec *q=module_spec+j;
        u32 i=j==3?4:j;
        if ((uintptr_t)q->ret-(uintptr_t)kwin_ff_quad_driver!=0x40+0x50*i ||
            (uintptr_t)q->exit-(uintptr_t)kwin_ff_quad_driver!=0x4d+0x50*i) return false;
        entry[i]=q->base+q->entry;
    }
    if (!kwin_vm_map(vm,KFM_DRIVER,4096,RX,kwin_ff_quad_driver,4096) ||
        !kwin_vm_map(vm,KFM_DRIVER+4096,4096,RO,entry,sizeof entry) ||
        !kwin_vm_map(vm,QUAD_STACK-QUAD_COMMIT,QUAD_COMMIT,RW,NULL,0) ||
        !kwin_dll_map(r,vm)) return false;
    struct kwin_startup_module modules[8];
    for (u32 j=0;j<8;++j) {
        const struct kwin_dll_module *m=r->modules+j;
        modules[j]=(struct kwin_startup_module){m->path,m->base,m->image_size,m->entry_rva};
    }
    static const char *const env[]={
        "KAMENOS=1","PROCESSOR_ARCHITECTURE=AMD64","SystemRoot=C:\\Windows",
        "TEMP=C:\\KamenOS\\Temp","TMP=C:\\KamenOS\\Temp","USERPROFILE=C:\\KamenOS"
    };
    const struct kwin_startup_request request={
        .base=KWIN_PROCESS_BASE,.image_base=KFM_DRIVER,.image_bytes=8192,
        .stack_limit=QUAD_STACK-QUAD_COMMIT,.stack_top=QUAD_STACK,.pid=1001,.tid=2002,
        .image_path=QUAD_IMAGE,.directory="C:\\KamenOS",.env=env,.env_count=ARRAY_LEN(env),
        .modules=modules,.module_count=ARRAY_LEN(modules)
    };
    if (!kwin_process_map(&s->p,vm,&request) ||
        !kwin_ff_personality_peb(&s->p,true)) return false;
    struct kwin_tls_module mods[4];
    for (u32 j=0;j<4;++j)
        mods[j]=(struct kwin_tls_module){r->modules[j+2].base,r->modules[j+2].plan};
    if (!kwin_tls_install(&s->p,mods,4,&s->tls) || s->tls.count!=1 ||
        s->tls.entries[0].image_base!=KFM_BASE || s->tls.entries[0].callback!=entry[3]) return false;
    s->profile=kwin_profile_open(&s->p,&request);
    s->memory=kwin_memory_open(&s->p,8192);
    if (!s->profile || !s->memory ||
        !kwin_ff_thread_prepare(&s->n.thread,&s->p,s->memory,r,&s->tls) ||
        !kwin_ff_pool_prepare(&s->n.pool,s->n.thread.relay) ||
        !kwin_ff_thread_pool(&s->n.thread,&s->n.pool) ||
        !kwin_vm_seal(vm) || !kwin_process_ready(&s->p) ||
        !kwin_ff_personality_peb(&s->p,false)) return false;
    for (u32 j=2;j<6;++j) if (!mapped(s,r->modules+j)) return false;
    u32 index;
    u64 start;
    u8 tls[48];
    if (!kwin_vm_read(vm,&index,KFM_BASE+0xae49c,4) || index ||
        !kwin_vm_read(vm,&start,KWIN_TLS_BASE,8) || (start&7) ||
        start<KWIN_TLS_BASE+8*KWIN_TLS_MAX_MODULES || start>KWIN_TLS_BASE+KWIN_TLS_MAX_BYTES-48 ||
        !kwin_vm_check(vm,start,48,RW) || kwin_vm_check(vm,start,48,KWIN_VM_X) ||
        !kwin_vm_read(vm,tls,start,48) || memcmp(tls,s->stage+KFC_ALL+0xb6000,48) ||
        !kwin_ff_delay_validate(&s->delay)) return false;
    return true;
}
static bool notify(void *ctx,const kwin_vm *vm,u64 base,u64 target,bool tls) {
    struct kwin_ff_live *active=ctx;
    if (!active || !active->moz || !active->trio || active->trio_active!=4 ||
        !kwin_ff_live_image(ctx,vm,base)) return false;
    if (tls) return base==KFM_BASE && target==KFM_BASE+0x52090 &&
        kwin_ff_live_target(ctx,vm,target);
    for (u32 j=0;j<4;++j) {
        const struct spec *q=module_spec+j;
        if (base==q->base)
            return target==base+q->entry && kwin_vm_check(vm,target,1,RX) &&
                !kwin_vm_check(vm,target,1,KWIN_VM_W);
    }
    return false;
}
static bool origin(struct quad *s,u64 pc) {
    if (!s->active.trio_active || s->active.trio_active>4) return false;
    for (u32 j=0;j<s->active.trio_active;++j) {
        const struct spec *q=module_spec+j;
        if (pc>=q->base && pc-q->base<q->size)
            return kwin_vm_check(s->n.owner,pc,1,RX) &&
                   !kwin_vm_check(s->n.owner,pc,1,KWIN_VM_W);
    }
    return pc==KFM_DRIVER+0x40+0x50*s->step;
}
/* The signed C++ on-exit destructor returns via a chain of direct tail
 * calls into free, without pushing any C++ caller PC. The only allowed
 * bridge origin here is the still-live, independently checked invocation.
 * A callback return address by itself conveys no authority. */
static bool onexit_free(struct quad *s,struct regs *r) {
    if (r->rax!=KCRT_free || r->rdx!=16 || !r->rcx ||
        s->active.trio_active!=3 || s->attached!=3 || !s->n.reg.initializing ||
        !kwin_ff_live_image(&s->active,s->n.owner,KFC_BASE)) return false;
    const u64 fn=kwin_crtinit_tail_onexit(&s->n.crtinit,&s->p,r);
    /* The three signed iostream destructor families, four static objects
     * per family. Each wrapper is exactly LEA rcx,[object]; JMP body.
     * Each body ends in a checked nonvolatile epilogue and sized delete
     * tail. Do not admit unrelated callbacks, targets or register state. */
    static const struct {u32 first,body,tail;} destructors[]={
        {0x627e0,0x6f10,0x70c8},{0x62b30,0x18d20,0x18ec8},{0x62d30,0x1a870,0x1aa18}
    };
    u32 body=0,tail=0;
    for (u32 j=0;j<ARRAY_LEN(destructors);++j) {
        const u64 delta=fn-(KFC_BASE+destructors[j].first);
        if (delta<=0x180 && !(delta&0x7f)) {
            body=destructors[j].body;
            tail=destructors[j].tail;
            break;
        }
    }
    if (!body) return false;
    u8 wrapper[12];
    if (!kwin_vm_read(s->n.owner,wrapper,fn,sizeof wrapper) ||
        memcmp(wrapper,s->stage+module_spec[2].at+(fn-KFC_BASE),sizeof wrapper) ||
        wrapper[0]!=0x48 || wrapper[1]!=0x8d || wrapper[2]!=0x0d || wrapper[7]!=0xe9 ||
        fn+12+(int64_t)(int32_t)kd32(wrapper+8)!=KFC_BASE+body) return false;
    const struct {u32 rva,size;} code[]={
        {tail,18},{0x5f8e0,5},{0x60750,5},{0x609bc,6}
    };
    for (u32 j=0;j<ARRAY_LEN(code);++j) {
        u8 bytes[18];
        u64 at=KFC_BASE+code[j].rva;
        if (!kwin_vm_check(s->n.owner,at,code[j].size,RX) ||
            kwin_vm_check(s->n.owner,at,code[j].size,KWIN_VM_W) ||
            !kwin_vm_read(s->n.owner,bytes,at,code[j].size) ||
            memcmp(bytes,s->stage+module_spec[2].at+code[j].rva,code[j].size)) return false;
    }
    u64 va=0;
    return kwin_vm_read(s->n.owner,&va,KFC_BASE+0x63380,8) &&
        !kwin_vm_check(s->n.owner,KFC_BASE+0x63380,8,KWIN_VM_W) &&
        va==kwin_invoke_address(KCRT_free) && r->rip==va+7;
}
static bool dispatch(struct quad *s,struct regs *r) {
    struct kwin_ff_namespace *n=&s->n;
    struct kwin_process *p=&s->p;
    const u64 op=r->rax;
    if (!kwin_ff_live_image(&s->active,n->owner,KFR_BASE)) return false;
    if (op==KFF_CHECK_OP || op==KFF_DISPATCH_OP) {
        ++s->guard;
        return kwin_ff_live_call(&s->active,r);
    }
    if (op==KFT_GATE_OP) return kwin_ff_thread_call(&n->thread,p,r);
    if (op==KFLO_RETURN && kwin_ff_local_pending(&n->local))
        return kwin_ff_local_call(&n->local,p,r);
    if (op==KINIT_RETURN && kwin_crtinit_pending(&n->crtinit))
        return kwin_crtinit_call(&n->crtinit,p,r);
    if (op==0x3cf && r->rip==0x4e2f0009 && n->unwind.event.awaiting)
        return kwin_ff_unwind_call(&n->unwind,p,r);
    u64 args[12],ret=0;
    bool delay=(op==KFD_BEGIN || op==KFD_END);
    if (!(delay ? s->active.trio_active==4 && kwin_ff_delay_permits(&s->delay,op) :
          kwin_ff_moz_permits(&s->proof,op)) || !kwin_invoke_args(n->owner,r,4,args) ||
        !kwin_vm_read(n->owner,&ret,r->rsp,8) ||
        (!origin(s,ret) && !kwin_ff_thread_fls_free(&n->thread,p,r) &&
         !onexit_free(s,r))) {
        klog("KWIN-MOZ: stop-op=%x origin=%lx frame=%lx",(u32)op,ret,
             kwin_crtinit_tail_onexit(&n->crtinit,p,r));
        return false;
    }
    ++s->count;
    if (delay) return kwin_ff_delay_call(&s->delay,p,r);
    if (op==0x242 && args[0]==KFD_WINMM) {
        /* Do not replace the ordinary dynamic router. Only GetProcAddress
         * against a live WINMM handle gets an isolated, read-only view;
         * the host callback cannot grant any other module or symbol. */
        if (s->active.trio_active!=4 || kwin_memory_heap_failed(s->memory)) return false;
        struct kwin_dll_registry *v=&s->link_view;
        *v=n->reg;
        v->builtin=kwin_ff_delay_service;
        v->ctx=&s->delay;
        u32 before,error;
        if (!kwin_process_read_error(p,&before)) return false;
        error=before;
        return kwin_dll_call(v,p->vm,op,args,&r->rax,&error) &&
            (before==error || kwin_process_write_error(p,error)) &&
            kwin_ff_delay_observe(&s->delay,op,args[0],args[1],r->rax) &&
            !kwin_memory_heap_failed(s->memory);
    }
    return kwin_ff_namespace_service(n,p,s->memory,s->profile,r);
}
static bool service(void *ctx,struct regs *r) {
    struct quad *s=ctx;
    if (!s || !r || (r->cs&3)!=3) return false;
    const u64 op=r->rax;
    if (dispatch(s,r) && kwin_ff_thread_service_tail(&s->n.thread,r)) return true;
    s->refused=(u32)op;
    return false;
}
static bool schedule(void *ctx,struct regs *r,u8 *fx,struct kwin_resume *next) {
    struct quad *s=ctx;
    return s && s->active.duo_relay==s->n.thread.relay &&
        kwin_thread_schedule(s->n.thread.relay,r,fx,next);
}
/* For both notifications run the TLS callback first, never infer a
 * successful DllMain from its void return. Otherwise reverse module order
 * on teardown. https://learn.microsoft.com/windows/win32/debug/pe-format */
static bool invoke(struct quad *s,u32 step,bool attach) {
    if (step>=5 || s->tls_pending!=(step==4)) return false;
    const bool tls=step==3;
    const u32 module=step>=3?3:step;
    const struct kwin_enter_options opt={
        .service=service,.teb=s->p.layout.teb,.tick_limit=400,.call_limit=4096,
        .schedule=schedule,.usage=&s->n.usage,.usage_process=&s->p
    };
    kwin_result out={0};
    s->step=step;
    const u64 start=KFM_DRIVER+step*0x50u;
    const u64 exit_rip=KFM_DRIVER+(uintptr_t)(tls?kwin_ff_quad_exit3:module_spec[module].exit)-
                       (uintptr_t)kwin_ff_quad_driver;
    if (exit_rip!=start+0x4d || s->active.trio_active || s->active.duo_relay ||
        !kwin_process_ready(&s->p) || !kwin_vm_check(s->p.vm,s->p.layout.rsp,40,RW) ||
        s->attached!=(attach?module:module+1) || !kwin_ff_thread_enter(&s->n.thread)) return false;
    s->guard=s->count=s->refused=0;
    s->active.duo_relay=s->n.thread.relay;
    s->active.trio_active=module+1;
    s->n.reg.initializing=true;
    int status=kwin_enter_ex(kwin_vm_cr3(s->p.vm),start+(attach?0:0x10),
                             s->p.layout.rsp,NULL,s,&out,&opt);
    s->active.trio_active=0;
    s->active.duo_relay=NULL;
    s->n.reg.initializing=false;
    const bool drained=kwin_ff_thread_leave(&s->n.thread);
    const bool success=drained && status==KWIN_EXIT && out.cs==0x23 && out.vector==0x80 &&
        !out.error && out.rip==exit_rip && (tls || out.exit_code) &&
        kwin_ff_delay_validate(&s->delay) && !s->n.nls.depth &&
        !s->refused && !s->n.unwind.event.awaiting && !s->n.unwind.terminal &&
        !kwin_ff_unwind_exited(&s->n.unwind,s->n.owner,out.rip,out.exit_code) &&
        !kwin_crtinit_exited(&s->n.crtinit,s->n.owner,out.rip,out.exit_code) &&
        !kwin_ff_local_pending(&s->n.local) && !kwin_crtinit_pending(&s->n.crtinit) &&
        (module || attach || kwin_ff_local_drained(&s->n.local));
    if (success) {
        s->tls_pending=tls;
        if (!tls) s->attached=attach?module+1:module;
    }
    klog("KWIN-MOZ: %s index=%u tls=%u status=%u cs=%lx vector=%lx rip=%lx result=%lx calls=%lu services=%u cfg=%u refused=%x ok=%u",
         attach?"attach":"detach",module_spec[module].idx,(u32)tls,(u32)status,out.cs,out.vector,out.rip,out.exit_code,
         out.calls,s->count,s->guard,s->refused,(u32)success);
    return success;
}
bool kwin_ff_quad_run(const struct kwin_ff_pair_input items[4],
    const struct kwin_guard_copy copies[4],const struct kwin_five_guard *g,
    kwin_ff_asset_fn stage_assets,void *assets) {
    if (!items || !copies || !g || !g->seeded || !g->indexed || !g->pair.seeded ||
        !g->pair.indexed || !stage_assets || !assets) return false;
    struct quad *s=kmalloc_try(sizeof *s);
    if (!s) return false;
    memset(s,0,sizeof *s);
    struct kwin_ff_namespace *n=&s->n;
    const char *why="namespace";
    bool ok=false;
    kwin_vm *vm=kwin_vm_create();
    if (!vm || !stage_assets(n,assets) || !kwin_invoke_map(vm) || !kwin_ff_live_map(vm) ||
        !kwin_ff_namespace_enable(n,vm,QUAD_IMAGE,KFM_DRIVER,8192,0,KWIN_THUNK_VA,8192)) goto done;
    why="typed";
    if (!kwin_ff_moz_bind(vm,items,&s->workspace,lookup,n,s->shadow,KFM_ALL,&s->proof)) goto done;
    why="link";
    if (!bind_quad(s,items,copies)) goto done;
    why="map";
    if (!map_quad(s)) goto done;
    why="guard";
    if (!kwin_ff_live_moz(&s->active,&s->p,g,&s->proof,&n->reg)) goto done;
    why="callbacks";
    if (!kwin_ff_unwind_bind_moz(&n->unwind,&s->p,&n->reg,g) ||
        !kwin_ff_unwind_arm(&n->unwind,&s->active,kwin_ff_live_image) ||
        !kwin_ff_unwind_wer(&n->unwind,kwin_ff_wer_identity) ||
        !kwin_crtinit_guard(&n->crtinit,&s->active,kwin_ff_live_target) ||
        !kwin_ff_local_guard(&n->local,&s->active,kwin_ff_live_target) ||
        !kwin_nls_guard(&n->nls,&s->active,kwin_ff_live_target) ||
        !kwin_ff_thread_bind(&n->thread,&s->active,kwin_ff_live_target,notify) ||
        !kwin_ff_pool_bind(&n->pool,kwin_ff_live_target,&s->active)) goto done;
    klog("KWIN-MOZ: admitted=3,4,2,1 entries=%lx,%lx,%lx,180052090,180053640 services=410 code=68 data=4 private-iat=482 delay=27 sealed=1 exe=0",
         (u64)(KFR_BASE+items[0].plan->entry_rva),(u64)(KFP_BASE+items[1].plan->entry_rva),
         (u64)(KFC_BASE+items[2].plan->entry_rva));
    why="attach-first";
    if (!invoke(s,0,true)) goto done;
    why="attach-second";
    if (!invoke(s,1,true)) goto done;
    why="attach-third";
    if (!invoke(s,2,true)) goto done;
    why="attach-tls";
    if (!invoke(s,3,true)) goto done;
    why="attach-glue";
    if (!invoke(s,4,true)) goto done;
    why="thread";
    if (s->attached!=4 || !kwin_ff_thread_activate(&n->thread) ||
        !kwin_ff_pool_drained(&n->pool)) goto done;
    why="detach-tls";
    if (!invoke(s,3,false)) goto done;
    why="detach-glue";
    if (!invoke(s,4,false)) goto done;
    why="detach-third";
    if (!invoke(s,2,false)) goto done;
    why="detach-second";
    if (!invoke(s,1,false)) goto done;
    why="detach-first";
    if (!invoke(s,0,false)) goto done;
    why="drain";
    if (s->attached || !kwin_ff_thread_drained(&n->thread) || !kwin_ff_pool_drained(&n->pool)) goto done;
    why="complete";
    ok=true;
done:
    klog("KWIN-MOZ: phase=%s attached=%u complete=%u browser=0",why,s->attached,(u32)ok);
    kwin_ff_delay_release(&s->delay);
    kwin_ff_namespace_close(n);
    if (s->profile) kwin_profile_close(s->profile);
    if (s->memory) kwin_memory_close(s->memory);
    kwin_process_release(&s->p);
    if (vm) kwin_vm_destroy(vm);
    volatile u8 *bytes=(volatile u8 *)s;
    for (size_t j=0;j<sizeof *s;++j) bytes[j]=0;
    kfree(s);
    return ok;
}
