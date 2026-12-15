/* Offline five-image Firefox startup in an isolated KamenOS user VM.
 * The fixed image digest is checked by the signed release admission stage;
 * this profile adds a second independent, typed link and live guard checks.
 * No remote operations or guest children are permitted in this profile.
 * Returning a denial is not implementation of any cross-process feature. */
#include "k.h"
#include "kwin_enter.h"
#include "kwin_ff_exe.h"
#include "kwin_ff_late.h"
#ifdef KWIN_FF_GUI_ENABLED
#include "kwin_ff_ui.h"
#endif
#include "kwin_ff_childlock.h"
#include "kwin_static_tls.h"
extern const u8 kwin_ff_wer_identity[32];
#include "kwin_ff_namespace.h"
#include "kwin_ff_live.h"
#include "kwin_crt_exports.h"
#include "../dll/kwin_bytes.h"
#include "../threads/kwin_threads.h"
#if !defined(KWIN_FF_EXE_ENABLED) || !defined(KWIN_FF_MOZ_ENABLED) || !defined(KWIN_FF_TRIO_ENABLED) || !defined(KWIN_FF_POOL_ENABLED) || !defined(KWIN_FF_WAIT_SCHEDULER)
#error The offline executable proof requires all scheduled providers.
#endif

#define EXE_STACK UINT64_C(0x70000000)
#define EXE_COMMIT UINT64_C(0x100000)
#define EXE_IMAGE "C:\\Mozilla\\firefox.exe"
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
struct exe {
    struct kwin_ff_namespace n;
    struct kwin_ff_main proof;
    struct kwin_link_workspace workspace;
    struct kwin_dll_registry link_view;
    struct kwin_process p;
    struct kwin_ff_live active;
    struct kwin_crt_exports exports;
    struct kwin_memory *memory;
    struct kwin_profile *profile;
    struct kwin_tls_callbacks tls;
    struct kwin_ff_late late;
#ifdef KWIN_FF_GUI_ENABLED
    struct kwin_ff_ui ui;
#endif
    u32 count,guard,refused,attached,step;
    bool tls_pending;
    u8 stage[KFX_ALL],shadow[KFX_ALL];
};
extern const u8 kwin_ff_exe_driver[4096],kwin_ff_exe_return0[],kwin_ff_exe_exit0[],
                kwin_ff_exe_return1[],kwin_ff_exe_exit1[],kwin_ff_exe_return2[],kwin_ff_exe_exit2[];
/* Keep these restricted denials separate from the general provider bank:
 * no kernel implementation of remote writes, execution or new capabilities.
 * Never read a target pointer or copy a single target byte. */
static bool lookup(void *ctx,const char *dll,const char *name,u16 ordinal,u64 *result) {
    struct kwin_ff_namespace *n=ctx;
    if (!kwin_ff_namespace_lookup(n,dll,name,ordinal,result)) return false;
    if (ordinal || !name || strcmp(dll,"kernel32.dll")) return true;
    const u32 op=!strcmp(name,"CreateProcessW")?KFC_CreateProcessW:
        !strcmp(name,"WriteProcessMemory")?KFX_DENY_WRITE:
        !strcmp(name,"CreateRemoteThread")?KFX_DENY_THREAD:0;
    if (!op) return true;
    const u64 va=kwin_invoke_address(op);
    if (*result || !va || !kwin_vm_check(n->owner,va,KWIN_THUNK_LEN,RX) ||
        kwin_vm_check(n->owner,va,KWIN_THUNK_LEN,KWIN_VM_W)) return false;
    *result=va;
    return true;
}
/* Real private registry, with independent typed binder and complete
 * byte-by-byte cross-check. The two stages never alias each other. */
static bool bind_exe(struct exe *s,const struct kwin_ff_pair_input items[5],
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
            !(j==3 ? kwin_ff_glue_exports(items+j,&x->directory,&x->directory_size) :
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
    const u32 cookie_rva=0x75040,n=KFX_SIZE;
    const struct kwin_ff_pair_input *input=items+4;
    const u8 *immutable=input->image,*seed=copy[4].image;
    struct kwin_dll_module *exe=r->modules;
    if (!immutable || !seed || n!=input->length || n!=copy[4].bytes || !input->plan ||
        input->plan->entry_rva!=0x3aeb0 || exe->kind!=KWIN_DLL_MAIN || exe->base!=KFX_BASE ||
        exe->entry_rva!=0x3aeb0 || exe->image_size!=n || exe->image || exe->plan ||
        memcmp(immutable,seed,cookie_rva) ||
        memcmp(immutable+cookie_rva+8,seed+cookie_rva+8,n-cookie_rva-8)) return false;
    const u64 cookie=kd64(seed+cookie_rva);
    if (!cookie || cookie>>48 || cookie==kd64(immutable+cookie_rva)) return false;
    exe->pinned=true;
    exe->refs=1;
    exe->plan=input->plan;
    exe->image=s->stage+KFM_ALL;
    memcpy(exe->image,seed,n);
    kdput64(s->shadow+KFM_ALL+cookie_rva,cookie);
    kdput64(s->shadow+KFM_ALL+0x6d9b0,KFF_CHECK_VA);
    kdput64(s->shadow+KFM_ALL+0x6d9c0,KFF_DISPATCH_VA);
    kdput64(exe->image+0x6d9b0,KFF_CHECK_VA);
    kdput64(exe->image+0x6d9c0,KFF_DISPATCH_VA);
    static const char nt[]="C:\\Windows\\System32\\ntdll.dll";
    const struct kwin_ff_pair_input late_inputs[]={items[4],items[3]};
    const struct kwin_ff_late_providers providers={
#ifdef KWIN_FF_GUI_ENABLED
        .ui=&s->ui,
#endif
        .token=&s->n.token,.keys=&s->n.registry,.objects=&s->n.userobjects,.com=&s->n.winrt,
        .files=&s->n.identity
    };
    return kwin_vm_map(s->n.owner,0x60014000,4096,RO,nt,sizeof nt) &&
        kwin_dll_builtin(r,nt,0x60014000,4096)==KWIN_DLL_OK &&
        kwin_ff_late_prepare(&s->late,s->n.owner,r,late_inputs,&providers) &&
        kwin_ff_main_registry(&s->proof,r,v,&s->workspace) &&
        !memcmp(s->stage,s->shadow,KFX_ALL);
}
static bool map_main(kwin_vm *vm,const struct kwin_dll_module *m) {
    const struct kwin_pe_plan *plan=m->plan;
    if (!plan || !m->image || m->kind!=KWIN_DLL_MAIN || m->base!=KFX_BASE ||
        m->image_size!=KFX_SIZE || !plan->headers_size ||
        !kwin_vm_map(vm,m->base,plan->headers_size,RO,m->image,plan->headers_size)) return false;
    for (u32 j=0;j<plan->section_count;j++) {
        const struct kwin_pe_section *a=plan->sections+j;
        const u32 access=RO | ((a->flags&KWIN_PE_W)?KWIN_VM_W:0) |
            ((a->flags&KWIN_PE_X)?KWIN_VM_X:0);
        if (!kdspan(a->rva,a->size,KFX_SIZE) || ((access&RX)==RX && (access&KWIN_VM_W)) ||
            !kwin_vm_map(vm,m->base+a->rva,a->size,access,m->image+a->rva,a->size)) return false;
    }
    return true;
}
static bool mapped(struct exe *s,const struct kwin_dll_module *m) {
    const struct kwin_pe_plan *plan=m->plan;
    const kwin_vm *vm=s->n.owner;
    for (u32 i=0;i<=plan->section_count;i++) {
        const struct kwin_pe_section *part=i?&plan->sections[i-1]:NULL;
        const u32 offset=part?part->rva:0, bytes=part?part->size:plan->headers_size;
        const u32 mode=RO|(part&&part->flags&KWIN_PE_W?KWIN_VM_W:0)|
                          (part&&part->flags&KWIN_PE_X?KWIN_VM_X:0);
        if (!kdspan(offset,bytes,m->image_size) || ((mode&RX)==RX && (mode&KWIN_VM_W)) ||
            !kwin_vm_read(vm,s->shadow+offset,m->base+offset,bytes)) return false;
        if (m->base==KFM_BASE && offset<=0xae49c && kdspan(0xae49c-offset,4,bytes)) {
            if (kd32(s->shadow+0xae49c)!=1 || kd32(m->image+0xae49c)) return false;
            memset(s->shadow+0xae49c,0,4);
        }
        if (memcmp(s->shadow+offset,m->image+offset,bytes)) return false;
        for (u32 pos=0;pos<bytes;pos+=KWIN_VM_PAGE_SIZE) {
            struct kwin_vm_view view;
            if (!kwin_vm_query(vm,m->base+offset+pos,&view) || view.access!=mode ||
                view.arena || view.section) return false;
        }
    }
    return true;
}
static bool map_exe(struct exe *s) {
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
    static const u64 start[]={KFX_BASE+0x3aeb0,KFX_BASE+0x34a80,KFX_BASE+0x38120};
    const u8 *ret[]={kwin_ff_exe_return0,kwin_ff_exe_return1,kwin_ff_exe_return2};
    const u8 *exit[]={kwin_ff_exe_exit0,kwin_ff_exe_exit1,kwin_ff_exe_exit2};
    static const u32 at[]={0x40,0x140,0x190};
    for (u32 j=0;j<3;j++)
        if ((uintptr_t)ret[j]-(uintptr_t)kwin_ff_exe_driver!=at[j] ||
            (uintptr_t)exit[j]-(uintptr_t)ret[j]!=13) return false;
    if (!kwin_vm_map(vm,KFX_DRIVER,4096,RX,kwin_ff_exe_driver,4096) ||
        !kwin_vm_map(vm,KFX_DRIVER+4096,4096,RO,start,sizeof start) ||
        !map_main(vm,r->modules)) return false;
    if (!kwin_vm_map(vm,KFM_DRIVER,4096,RX,kwin_ff_quad_driver,4096) ||
        !kwin_vm_map(vm,KFM_DRIVER+4096,4096,RO,entry,sizeof entry) ||
        !kwin_vm_map(vm,EXE_STACK-EXE_COMMIT,EXE_COMMIT,RW,NULL,0) ||
        !kwin_dll_map(r,vm)) return false;
    struct kwin_startup_module modules[12];
    for (u32 j=0;j<12;++j) {
        const struct kwin_dll_module *m=r->modules+j;
        modules[j]=(struct kwin_startup_module){m->path,m->base,m->image_size,m->entry_rva};
    }
    static const char *const env[]={
        "KAMENOS=1","PROCESSOR_ARCHITECTURE=AMD64","SystemRoot=C:\\Windows",
        "TEMP=C:\\KamenOS\\Temp","TMP=C:\\KamenOS\\Temp","USERPROFILE=C:\\KamenOS"
    };
    static const char *const arguments[]={"-offline","-no-remote","about:blank"};
    const struct kwin_startup_request request={
        .args=arguments,.arg_count=ARRAY_LEN(arguments),
        .base=KWIN_PROCESS_BASE,.image_base=KFX_BASE,.image_bytes=KFX_SIZE,
        .stack_limit=EXE_STACK-EXE_COMMIT,.stack_top=EXE_STACK,.pid=1001,.tid=2002,
        .image_path=EXE_IMAGE,.directory="C:\\Mozilla",.env=env,.env_count=ARRAY_LEN(env),
        .modules=modules,.module_count=ARRAY_LEN(modules)
    };
    if (!kwin_process_map(&s->p,vm,&request) ||
        !kwin_ff_personality_peb(&s->p,true)) return false;
    struct kwin_tls_module mods[5]={{r->modules[0].base,r->modules[0].plan}};
    for (u32 j=0;j<4;++j)
        mods[j+1]=(struct kwin_tls_module){r->modules[j+2].base,r->modules[j+2].plan};
    if (!kwin_tls_install(&s->p,mods,5,&s->tls) || s->tls.count!=3 ||
        s->tls.entries[0].image_base!=KFX_BASE || s->tls.entries[0].callback!=start[1] ||
        s->tls.entries[1].image_base!=KFX_BASE || s->tls.entries[1].callback!=start[2] ||
        s->tls.entries[2].image_base!=KFM_BASE || s->tls.entries[2].callback!=entry[3]) return false;
    s->profile=kwin_profile_open(&s->p,&request);
    s->memory=kwin_memory_open(&s->p,8192);
    if (!s->profile || !s->memory ||
        !kwin_ff_thread_prepare(&s->n.thread,&s->p,s->memory,r,&s->tls) ||
        !kwin_ff_pool_prepare(&s->n.pool,s->n.thread.relay) ||
        !kwin_ff_thread_pool(&s->n.thread,&s->n.pool) ||
        !kwin_vm_seal(vm) || !kwin_process_ready(&s->p) ||
        !kwin_ff_personality_peb(&s->p,false)) return false;
    for (u32 j=2;j<6;++j) if (!mapped(s,r->modules+j)) return false;
    if (!mapped(s,r->modules) || !kwin_ff_late_validate(&s->late)) return false;
    const u64 slot[]={KFX_BASE+0x755a0,KFM_BASE+0xae49c};
    const u32 bytes[]={33,48},raw[]={KFM_ALL+0x7a000,KFC_ALL+0xb6000};
    u64 lower=KWIN_TLS_BASE+8*KWIN_TLS_MAX_MODULES;
    for (u32 j=0;j<2;j++) {
        u32 index;
        u64 data;
        u8 tls[48];
        if (!kwin_vm_read(vm,&index,slot[j],4) || index!=j ||
            !kwin_vm_read(vm,&data,KWIN_TLS_BASE+j*8,8) || (data&7) ||
            data<lower || data>KWIN_TLS_BASE+KWIN_TLS_MAX_BYTES-bytes[j] ||
            !kwin_vm_check(vm,data,bytes[j],RW) || kwin_vm_check(vm,data,bytes[j],KWIN_VM_X) ||
            !kwin_vm_read(vm,tls,data,bytes[j]) || memcmp(tls,s->stage+raw[j],bytes[j])) return false;
        lower=data+bytes[j];
    }
    return true;
}
static bool notify(void *ctx,const kwin_vm *vm,u64 base,u64 target,bool tls) {
    struct kwin_ff_live *active=ctx;
    if (!active || !active->moz || !active->trio || !active->exe || active->trio_active!=5 ||
        !kwin_ff_live_image(ctx,vm,base)) return false;
    if (tls && base==KFX_BASE) return (target==base+0x34a80 || target==base+0x38120) &&
        kwin_ff_live_target(ctx,vm,target);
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
static bool origin(struct exe *s,u64 pc) {
    if (!s->active.trio_active || s->active.trio_active>5) return false;
    if (s->active.trio_active==5 && pc>=KFX_BASE && pc-KFX_BASE<KFX_SIZE)
        return kwin_vm_check(s->n.owner,pc,1,RX) && !kwin_vm_check(s->n.owner,pc,1,KWIN_VM_W);
    for (u32 j=0;j<4 && j<s->active.trio_active;++j) {
        const struct spec *q=module_spec+j;
        if (pc>=q->base && pc-q->base<q->size)
            return kwin_vm_check(s->n.owner,pc,1,RX) &&
                   !kwin_vm_check(s->n.owner,pc,1,KWIN_VM_W);
    }
    if (s->active.trio_active==5)
        return pc==KFX_DRIVER+(s->step==0?0x40:s->step==1?0x140:0x190);
    return pc==KFM_DRIVER+0x40+0x50*s->step;
}
/* The signed C++ on-exit destructor returns via a chain of direct tail
 * calls into free, without pushing any C++ caller PC. The only allowed
 * bridge origin here is the still-live, independently checked invocation.
 * A callback return address by itself conveys no authority. */
static bool onexit_free(struct exe *s,struct regs *r) {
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
/* Original second executable initializer: direct calls to the filter
 * thunk and zero initializer, then a tail jump to _set_new_mode(0).
 * There is no executable return PC on a tail jump. Accept only this
 * authenticated one-use callback, its complete read-only path and slot.
 * Never grant permission to invoke another service via the CRT gate. */
static bool initial_mode(struct exe *s,struct regs *r) {
    if (r->rax!=KCRT__set_new_mode || r->rcx || s->active.trio_active!=5 ||
        s->attached!=4 || s->step || s->n.reg.initializing ||
        !kwin_ff_live_image(&s->active,s->n.owner,KFX_BASE) ||
        kwin_crtinit_tail_initializer(&s->n.crtinit,&s->p,r)!=KFX_BASE+0x3ad10) return false;
    static const struct {u32 offset,bytes;} ranges[]={
        {0x3ad10,25},{0x3a7a0,14},{0x3a780,3},{0x62100,6}
    };
    for (u32 j=0;j<ARRAY_LEN(ranges);j++) {
        const u32 offset=ranges[j].offset,bytes=ranges[j].bytes;
        u8 check[25];
        if (!kwin_vm_check(s->n.owner,KFX_BASE+offset,bytes,RX) ||
            kwin_vm_check(s->n.owner,KFX_BASE+offset,bytes,KWIN_VM_W) ||
            !kwin_vm_read(s->n.owner,check,KFX_BASE+offset,bytes) ||
            memcmp(check,s->stage+KFM_ALL+offset,bytes)) return false;
    }
    const u64 slot=KFX_BASE+0x70480;
    u64 address;
    return kwin_vm_read(s->n.owner,&address,slot,8) &&
        !kwin_vm_check(s->n.owner,slot,8,KWIN_VM_W) &&
        address==kwin_invoke_address(KCRT__set_new_mode) && r->rip==address+7;
}
static bool dispatch(struct exe *s,struct regs *r) {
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
    if (!kwin_invoke_args(n->owner,r,4,args) || !kwin_vm_read(n->owner,&ret,r->rsp,8) ||
        (!origin(s,ret) && !kwin_ff_thread_fls_free(&n->thread,p,r) && !onexit_free(s,r) && !initial_mode(s,r)) ||
        kwin_memory_heap_failed(s->memory)) {
        klog("KWIN-EXE: rejected caller op=%x pc=%lx",(u32)op,ret);
        return false;
    }
    const bool main=s->active.trio_active==5;
    const bool direct=main?kwin_ff_main_permits(&s->proof,op):kwin_ff_moz_permits(&s->proof.moz,op);
    const bool delayed=s->active.trio_active>=4 && kwin_ff_late_permits(&s->late,op,ret);
    if (!direct && !delayed) {
        klog("KWIN-EXE: rejected import op=%x pc=%lx",(u32)op,ret);
        return false;
    }
    ++s->count;
    if (delayed) return kwin_ff_late_call(&s->late,p,s->profile,r) &&
        !kwin_memory_heap_failed(s->memory);
    if (op==KFX_DENY_WRITE || op==KFX_DENY_THREAD || op==KFC_CreateProcessW) {
        if (!main || ret<KFX_BASE || ret-KFX_BASE>=KFX_SIZE) return false;
        return op==KFC_CreateProcessW?
           kwin_ff_child_restricted(&n->job,p,r,KFC_ROLE_EXE_NO_CHILD):
           kwin_ff_no_remote(&n->job,p,r,KFC_ROLE_EXE_NO_CHILD);
    }
    if (op==0x242) {
        const struct regs original=*r;
        bool late=false;
        for (u32 j=7;j<12;++j) if (args[0]==n->reg.modules[j].base) late=true;
        if (late) {
            if (s->active.trio_active<4) return false;
            struct kwin_dll_registry *v=&s->link_view;
            *v=n->reg;
            v->builtin=kwin_ff_late_service;
            v->ctx=&s->late;
            u32 before,error;
            if (!kwin_process_read_error(p,&before)) return false;
            error=before;
            if (!kwin_dll_call(v,p->vm,op,args,&r->rax,&error) ||
                (before!=error && !kwin_process_write_error(p,error))) return false;
        } else if (!kwin_ff_namespace_service(n,p,s->memory,s->profile,r)) return false;
        return kwin_ff_late_observe(&s->late,&original,r->rax) &&
            !kwin_memory_heap_failed(s->memory);
    }
    return kwin_ff_namespace_service(n,p,s->memory,s->profile,r);
}
static bool service(void *ctx,struct regs *r) {
    struct exe *s=ctx;
    if (!s || !r || (r->cs&3)!=3) return false;
    const u64 op=r->rax;
    if (dispatch(s,r) && kwin_ff_thread_service_tail(&s->n.thread,r)) return true;
    s->refused=(u32)op;
    return false;
}
static bool schedule(void *ctx,struct regs *r,u8 *fx,struct kwin_resume *next) {
    struct exe *s=ctx;
    return s && s->active.duo_relay==s->n.thread.relay &&
        kwin_thread_schedule(s->n.thread.relay,r,fx,next);
}
/* For both notifications run the TLS callback first, never infer a
 * successful DllMain from its void return. Otherwise reverse module order
 * on teardown. https://learn.microsoft.com/windows/win32/debug/pe-format */
static bool invoke(struct exe *s,u32 step,bool attach) {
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
        kwin_ff_late_validate(&s->late) && !s->n.nls.depth &&
        !s->refused && !s->n.unwind.event.awaiting && !s->n.unwind.terminal &&
        !kwin_ff_unwind_exited(&s->n.unwind,s->n.owner,out.rip,out.exit_code) &&
        !kwin_crtinit_exited(&s->n.crtinit,s->n.owner,out.rip,out.exit_code) &&
        !kwin_ff_local_pending(&s->n.local) && !kwin_crtinit_pending(&s->n.crtinit) &&
        (module || attach || kwin_ff_local_drained(&s->n.local));
    if (success) {
        s->tls_pending=tls;
        if (!tls) s->attached=attach?module+1:module;
    }
    klog("KWIN-EXE: %s index=%u tls=%u status=%u cs=%lx vector=%lx rip=%lx result=%lx calls=%lu services=%u cfg=%u refused=%x ok=%u",
         attach?"attach":"detach",module_spec[module].idx,(u32)tls,(u32)status,out.cs,out.vector,out.rip,out.exit_code,
         out.calls,s->count,s->guard,s->refused,(u32)success);
    return success;
}
/* Primary CRT entry receives no arguments. TLS callbacks receive
 * (image_base, reason, NULL), in their original array order. An exception,
 * termination request, block, or policy stop is NEVER a successful return. */
static bool application(struct exe *s,u32 slot,bool attach) {
    if (slot>2 || (!slot && !attach) || s->attached!=4 || s->tls_pending ||
        s->active.trio_active || s->active.duo_relay || !kwin_process_ready(&s->p) ||
        !kwin_vm_check(s->p.vm,s->p.layout.rsp,40,RW) ||
        !kwin_ff_late_validate(&s->late) || !kwin_ff_thread_enter(&s->n.thread)) return false;
    const struct kwin_enter_options opt={
        .service=service,.teb=s->p.layout.teb,.tick_limit=600,.call_limit=16384,
        .schedule=schedule,.usage=&s->n.usage,.usage_process=&s->p
    };
    const u64 start=KFX_DRIVER+(slot==0?0:slot==1?0x100:0x150);
    const u64 target=KFX_BASE+(slot==0?0x3aeb0:slot==1?0x34a80:0x38120);
    s->step=slot;
    s->guard=s->count=s->refused=0;
    s->active.duo_relay=s->n.thread.relay;
    s->active.trio_active=5;
    s->n.reg.initializing=slot!=0;
    kwin_result out={0};
    int status=kwin_enter_ex(kwin_vm_cr3(s->p.vm),start+(attach?0:0x10),
                             s->p.layout.rsp,NULL,s,&out,&opt);
    s->active.trio_active=0;
    s->active.duo_relay=NULL;
    s->n.reg.initializing=false;
    const bool drained=kwin_ff_thread_leave(&s->n.thread);
    const bool terminal=kwin_crtinit_exited(&s->n.crtinit,s->n.owner,out.rip,out.exit_code) ||
        kwin_ff_unwind_exited(&s->n.unwind,s->n.owner,out.rip,out.exit_code);
    const bool success=drained && status==KWIN_EXIT && out.cs==0x23 && out.vector==0x80 &&
        !out.error && out.rip==start+0x4d && !terminal && !s->refused &&
        !s->n.nls.depth && !s->n.unwind.event.awaiting && !s->n.unwind.terminal &&
        kwin_ff_late_validate(&s->late) && !kwin_ff_local_pending(&s->n.local) &&
        !kwin_crtinit_pending(&s->n.crtinit);
    klog("KWIN-EXE: application slot=%u attach=%u target=%lx status=%u cs=%lx vector=%lx rip=%lx result=%lx calls=%lu services=%u cfg=%u refused=%x terminal=%u returned=%u",
         slot,(u32)attach,target,(u32)status,out.cs,out.vector,out.rip,slot?0:out.exit_code,
         out.calls,s->count,s->guard,s->refused,(u32)terminal,(u32)success);
    return success;
}
bool kwin_ff_exe_run(const struct kwin_ff_pair_input items[5],
    const struct kwin_guard_copy copies[5],const struct kwin_five_guard *g,
    kwin_ff_asset_fn stage_assets,void *assets) {
    if (!items || !copies || !g || !g->seeded || !g->indexed || !g->pair.seeded ||
        !g->pair.indexed || !stage_assets || !assets) return false;
    struct exe *s=kmalloc_try(sizeof *s);
    if (!s) return false;
    memset(s,0,sizeof *s);
    struct kwin_ff_namespace *n=&s->n;
    const char *why="namespace";
    bool ok=false;
    kwin_vm *vm=kwin_vm_create();
    if (!vm || !stage_assets(n,assets) || !kwin_invoke_map(vm) || !kwin_ff_live_map(vm) ||
        !kwin_ff_namespace_enable(n,vm,EXE_IMAGE,KFX_BASE,KFX_SIZE,0x3aeb0,KWIN_THUNK_VA,8192)) goto done;
    why="typed";
    if (!kwin_ff_main_bind(vm,items,&s->workspace,lookup,n,s->shadow,KFX_ALL,&s->proof)) goto done;
#ifdef KWIN_FF_GUI_ENABLED
    why="desktop-map";
    if (!kwin_ff_ui_prepare(&s->ui,vm)) goto done;
#endif
    why="link";
    if (!bind_exe(s,items,copies)) goto done;
    why="map";
    if (!map_exe(s)) goto done;
    why="guard";
    if (!kwin_ff_live_exe(&s->active,&s->p,g,&s->proof.moz,&n->reg,s->proof.offsets,s->proof.addresses)) goto done;
#ifdef KWIN_FF_GUI_ENABLED
    why="desktop-bind";
    if (s->late.available[1]!=6 ||
        !kwin_ff_ui_bind(&s->ui,&s->p,kwin_ff_live_target,&s->active) ||
        !kwin_ff_ui_idle(&s->ui) || !kwin_ff_late_validate(&s->late)) goto done;
    klog("KWIN-UI: bound=1 primary=%u exe-delay=%u moz-delay=%u",
         s->p.tid,s->late.available[0],s->late.available[1]);
#endif
    why="callbacks";
    if (!kwin_ff_unwind_bind_exe(&n->unwind,&s->p,&n->reg,g) ||
        !kwin_ff_unwind_arm(&n->unwind,&s->active,kwin_ff_live_image) ||
        !kwin_ff_unwind_boundary(&n->unwind,KFX_DRIVER+0x40,s->p.layout.rsp-48) ||
        !kwin_ff_unwind_wer(&n->unwind,kwin_ff_wer_identity) ||
        !kwin_crtinit_guard(&n->crtinit,&s->active,kwin_ff_live_target) ||
        !kwin_ff_local_guard(&n->local,&s->active,kwin_ff_live_target) ||
        !kwin_nls_guard(&n->nls,&s->active,kwin_ff_live_target) ||
        !kwin_ff_thread_bind(&n->thread,&s->active,kwin_ff_live_target,notify) ||
        !kwin_ff_pool_bind(&n->pool,kwin_ff_live_target,&s->active)) goto done;
    klog("KWIN-EXE: admitted=3,4,2,1 entries=%lx,%lx,%lx,180052090,180053640 private-iat=806 direct=160 provider=643 restricted=3 delay=105 sealed=1 exe=0",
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
    why="main-tls-first";
    if (!application(s,1,true)) goto done;
    why="main-tls-second";
    if (!application(s,2,true)) goto done;
    why="thread";
    if (s->attached!=4 || !kwin_ff_thread_activate(&n->thread) ||
        !kwin_ff_pool_drained(&n->pool)) goto done;
    why="main-entry";
    if (!application(s,0,true)) goto done;
    why="main-detach";
    if (!application(s,1,false) || !application(s,2,false)) goto done;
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
#ifdef KWIN_FF_GUI_ENABLED
    if (!kwin_ff_ui_idle(&s->ui)) goto done;
#endif
    why="complete";
    ok=true;
done:
    klog("KWIN-EXE: phase=%s attached=%u complete=%u browser=0",why,s->attached,(u32)ok);
#ifdef KWIN_FF_GUI_ENABLED
    if (s->ui.process) {
        kwu_counters c={0};
        kwu_stats(vm,&c);
        klog("KWIN-UI: calls=%u peeks=%u default=%u returns=%u created=%u shown=%u painted=%u idle=%u",
             s->ui.calls,s->ui.peeks,s->ui.defaults,s->ui.completions,c.created,c.shown,c.painted,
             (u32)kwin_ff_ui_idle(&s->ui));
    }
    kwin_ff_ui_release(&s->ui);
#endif
    kwin_ff_late_release(&s->late);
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
