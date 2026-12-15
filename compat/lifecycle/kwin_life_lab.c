/* KamenOS: fixed, opt-in DLL lifecycle proof. This lab intentionally
 * registers the dependent before its dependency and exercises rollback. */
#include "kwin_life_lab.h"
#include "kwin_life_vm.h"
#include "../dll/kwin_dll_vm.h"
#include "kwin_invoke.h"
#include "kwin_bind.h"
#include "kwin-life/fixture.h"

#define EXE_BASE 0x400000ULL
#define FIRST_BASE 0x181000000ULL
#define SECOND_BASE 0x184000000ULL
#define STACK_TOP 0x70000000ULL
#define STACK_SIZE 65536u
#define STACK_LOW (STACK_TOP-STACK_SIZE)
#define CAP (128u<<10)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)

struct run {
    kwin_vm *vm;
    struct kwin_process p;
    struct kwin_dll_registry reg;
    struct kwin_lifetime life;
    struct kwin_life_vm guest;
    struct kwin_pe_plan exe,base,chain;
    char trace[16];
    u32 logged, forwards;
    bool entered;
};
struct api { const char *name; u32 op, argc; };
#define API(name,id,n) {#name,id,n},
#define PROCESS(name,id) {#name,id,4},
static const struct api symbols[]={ KWIN_DLL_APIS(API) KWIN_PROCESS_APIS(PROCESS) };
#undef API
#undef PROCESS

static u64 builtin(void *ctx,const char *dll,const char *name,u16 ordinal) {
    (void)ctx;
    if (strcmp(dll,"kernel32.dll") || !name || ordinal) return 0;
    if (!strcmp(name,"ExitProcess")) return KWIN_BRIDGE_VA+KWIN_EXITPROCESS_OFF;
    if (!strcmp(name,"WriteFile")) return KWIN_BRIDGE_VA+KWIN_WRITEFILE_OFF;
    if (!strcmp(name,"GetStdHandle")) return KWIN_BRIDGE_VA+KWIN_GETSTD_OFF;
    for (u32 j=0;j<ARRAY_LEN(symbols);j++)
        if (!strcmp(name,symbols[j].name)) return kwin_invoke_address(symbols[j].op);
    return 0;
}

static bool service(void *opaque,struct regs *r) {
    struct run *s=opaque;
    const struct api *api=NULL;
    for (u32 j=0;j<ARRAY_LEN(symbols);j++)
        if (symbols[j].op==r->rax) { api=&symbols[j]; break; }
    u64 a[12];
    if (!api || !kwin_invoke_args(s->vm,r,api->argc,a)) return false;
    if (api->op<0x240) return kwin_process_call(&s->p,r);
    u32 prev;
    if (!kwin_process_read_error(&s->p,&prev)) return false;
    u32 err=prev;
    if (!kwin_dll_call(&s->reg,s->vm,api->op,a,&r->rax,&err)) return false;
    if (api->op==0x242 && a[0]==SECOND_BASE && r->rax>=FIRST_BASE &&
        r->rax-FIRST_BASE<s->base.image_size) ++s->forwards;
    return prev==err || kwin_process_write_error(&s->p,err);
}

static bool collect(void *opaque,u64 addr,u64 count) {
    struct run *s=opaque;
    char c;
    if (count!=1 || s->logged>=sizeof(s->trace)-1 || !kwin_vm_read(s->vm,&c,addr,1) ||
        c<'A' || c>'z') return false;
    s->trace[s->logged++]=c;
    return true;
}

static bool map_client(struct run *s,const u8 *image) {
    const struct kwin_pe_plan *p=&s->exe;
    if (!kwin_vm_map(s->vm,EXE_BASE,p->headers_size,KWIN_VM_R,image,p->headers_size))
        return false;
    for (u32 i=0;i<p->section_count;i++) {
        const struct kwin_pe_section *sec=&p->sections[i];
        u32 perms=KWIN_VM_R | (sec->flags&KWIN_PE_W?KWIN_VM_W:0) |
                               (sec->flags&KWIN_PE_X?KWIN_VM_X:0);
        if (!kwin_vm_map(s->vm,EXE_BASE+sec->rva,sec->size,perms,image+sec->rva,sec->size))
            return false;
    }
    return true;
}

static bool startup(struct run *s) {
    struct kwin_startup_module mod[4];
    if (s->reg.count!=ARRAY_LEN(mod) || s->reg.order_count!=2) return false;
    for (u32 i=0;i<ARRAY_LEN(mod);i++) {
        const struct kwin_dll_module *m=&s->reg.modules[i<2?i:s->reg.order[i-2]];
        mod[i]=(struct kwin_startup_module){m->path,m->base,m->image_size,m->entry_rva};
    }
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE, .image_base=EXE_BASE, .image_bytes=s->exe.image_size,
        .stack_limit=STACK_LOW, .stack_top=STACK_TOP, .pid=1003, .tid=2004,
        .image_path=mod[0].name, .directory="C:\\KamenOS",
        .modules=mod, .module_count=ARRAY_LEN(mod)
    };
    return kwin_process_map(&s->p,s->vm,&req);
}

static bool fixture(const char *title,bool reject) {
    struct run *s=kmalloc_try(sizeof *s);
    if (!s) return false;
    memset(s,0,sizeof *s);
    bool ok=false;
    const char *step="alloc";
    struct kwin_link_workspace *w=kmalloc_try(sizeof *w);
    u8 *ex=kmalloc_try(CAP), *base=kmalloc_try(CAP), *chain=kmalloc_try(CAP);
    if (!w || !ex || !base || !chain) goto out;
    step="main PE";
    if (kwin_pe_parse(life_client,sizeof life_client,&s->exe) ||
        kwin_pe_check_start(&s->exe,true) || s->exe.image_base!=EXE_BASE ||
        kwin_pe_stage(life_client,sizeof life_client,&s->exe,EXE_BASE,ex,CAP))
        goto out;
    step="registry";
    if (kwin_dll_init(&s->reg,"C:\\KamenOS\\life.exe",EXE_BASE,s->exe.image_size,
                      s->exe.entry_rva,builtin,NULL) ||
        kwin_dll_builtin(&s->reg,"C:\\Windows\\System32\\KERNEL32.dll",
                         KWIN_BRIDGE_VA,3*KWIN_VM_PAGE_SIZE)) goto out;
    /* Register chain BEFORE base. DLL lifecycle must run base first. */
    step="dependent";
    int dll=kwin_dll_stage_initializable(&s->reg,"C:\\KamenOS\\chain.dll",
            reject?life_reject:life_chain,reject?sizeof life_reject:sizeof life_chain,
            SECOND_BASE,&s->chain,chain,CAP);
    if (dll) { step=kwin_dll_error(dll); goto out; }
    step="dependency";
    dll=kwin_dll_stage_initializable(&s->reg,"C:\\KamenOS\\base.dll",life_base,
                                    sizeof life_base,FIRST_BASE,&s->base,base,CAP);
    if (dll) { step=kwin_dll_error(dll); goto out; }
    if (!s->base.entry_rva || !s->chain.entry_rva || !s->base.reloc_size || !s->chain.reloc_size ||
        s->base.image_base==FIRST_BASE || s->chain.image_base==SECOND_BASE) goto out;
    step="sort";
    dll=kwin_dll_link(&s->reg,w);
    if (dll) { step=kwin_dll_error(dll); goto out; }
    if (s->reg.order_count!=2 || s->reg.order[0]!=3 || s->reg.order[1]!=2 ||
        s->reg.modules[2].dependencies!=(1u<<3) || s->reg.modules[3].dependencies)
        goto out;
    step="main imports";
    if (kwin_link_bind(&s->exe,ex,CAP,kwin_dll_resolve,&s->reg,w) ||
        w->table_count!=2 || w->slot_count!=8) goto out;
    step="VM";
    s->vm=kwin_vm_create();
    if (!s->vm || !map_client(s,ex) ||
        !kwin_vm_map(s->vm,KWIN_BRIDGE_VA,KWIN_PE_PAGE,RX,kwin_bridge_page,KWIN_PE_PAGE) ||
        !kwin_invoke_map(s->vm) || !kwin_dll_map(&s->reg,s->vm) || !kwin_life_map(s->vm) ||
        !kwin_vm_map(s->vm,STACK_LOW,STACK_SIZE,RW,NULL,0)) goto out;
    step="TEB/PEB";
    if (!startup(s) || !kwin_vm_seal(s->vm) || !kwin_process_ready(&s->p) ||
        s->p.layout.module_count!=4) goto out;
    step="permissions";
    u64 entry=EXE_BASE+s->exe.entry_rva;
    if (!kwin_vm_check(s->vm,entry,1,RX) || kwin_vm_check(s->vm,entry,1,KWIN_VM_W) ||
        kwin_vm_check(s->vm,STACK_LOW,1,KWIN_VM_X) ||
        kwin_vm_check(s->vm,s->base.image_base,1,KWIN_VM_R) ||
        kwin_vm_check(s->vm,s->chain.image_base,1,KWIN_VM_R)) goto out;
    for (u32 i=0;i<w->slot_count;i++) {
        u64 fn=w->slots[i].target;
        if (!kwin_vm_check(s->vm,fn,1,RX) || kwin_vm_check(s->vm,fn,1,KWIN_VM_W)) goto out;
    }
    s->guest=(struct kwin_life_vm){.process=&s->p,.write=collect,.service=service,.ctx=s};
    step="attach";
    enum kwin_life_status rc=kwin_life_attach(&s->life,&s->reg,kwin_life_invoke,&s->guest);
    if (reject) {
        if (rc!=KWIN_LIFE_REJECTED || s->life.state!=KWIN_LIFE_FAILED || !s->reg.failed)
            goto out;
    } else {
        if (rc!=KWIN_LIFE_OK || s->life.state!=KWIN_LIFE_READY || strcmp(s->trace,"BC"))
            goto out;
        step="EXE";
        const struct kwin_enter_options opt={
            .service=service,.teb=s->p.layout.teb,.tick_limit=500,.call_limit=128
        };
        kwin_result result={0};
        s->entered=true;
        int ret=kwin_enter_ex(kwin_vm_cr3(s->vm),entry,s->p.layout.rsp,
                              collect,s,&result,&opt);
        if (ret!=KWIN_EXIT || (result.cs&3)!=3 || result.exit_code!=42 ||
            s->forwards!=1 || strcmp(s->trace,"BCX")) {
            klog("KWIN-LIFE: failed EXE rc=%d code=%lu vec=%lu rip=%lx",ret,result.exit_code,
                 result.vector,result.rip);
            goto out;
        }
        step="detach";
        if (kwin_life_detach(&s->life)!=KWIN_LIFE_OK || s->life.state!=KWIN_LIFE_CLOSED)
            goto out;
    }
    step="trace";
    if (s->guest.returned!=4 || s->life.attempts!=2 || s->life.detachments!=2 ||
        s->life.started || s->p.tls_allocated || s->reg.initializing ||
        s->entered==reject || strcmp(s->trace,reject?"BRru":"BCXcb")) goto out;
    ok=true;
    klog("KWIN-LIFE: %s pass cpl=3 trace=%s callbacks=%u exe=%u forwarded=%u tls-live=%lu",
         title,s->trace,s->guest.returned,(u32)s->entered,s->forwards,s->p.tls_allocated);
out:
    if (!ok) klog("KWIN-LIFE: %s failed: %s trace=%s rc=%d vec=%lu rip=%lx exit=%lu",
                  title,step,s->trace,s->guest.last_status,s->guest.last.vector,
                  s->guest.last.rip,s->guest.last.exit_code);
    kwin_process_release(&s->p);
    kwin_vm_destroy(s->vm);
    if (base) kfree(base);
    if (chain) kfree(chain);
    if (ex) kfree(ex);
    if (w) kfree(w);
    kfree(s);
    return ok;
}

void kwin_life_lab(void) {
    klog("KWIN-LIFE: begin");
    u32 passes=fixture("dependency",false);
    passes+=fixture("refusal",true);
    passes+=fixture("repeat",false);
    klog("KWIN-LIFE: summary pass=%u fail=%u",passes,3u-passes);
}
