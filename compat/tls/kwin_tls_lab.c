/* KamenOS: fixed-process PE static TLS diagnostic. No file lookup. */
#include "kwin_tls_lab.h"
#include "kwin_tls_lifecycle.h"
#include "../dll/kwin_dll_vm.h"
#include "../dll/kwin_bytes.h"
#include "kwin_invoke.h"
#include "kwin_bind.h"
#include "kwin-tls/fixture.h"

#define EXE_BASE 0x500000ULL
#define DLL_BASE 0x181000000ULL
#define STACK_TOP 0x70000000ULL
#define STACK_SIZE 65536u
#define STACK_LOW (STACK_TOP-STACK_SIZE)
#define CAP (128u<<10)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define PATH "C:\\KamenOS\\"

struct run {
    kwin_vm *vm;
    struct kwin_process p;
    struct kwin_dll_registry reg;
    struct kwin_tls_lifecycle tls;
    struct kwin_life_vm guest;
    struct kwin_pe_plan exe,dll;
    char trace[16];
    u32 logged;
    bool entered;
};
struct api { const char *name; u32 op; };
#define API(name,id) {#name,id},
static const struct api symbols[]={ KWIN_PROCESS_APIS(API) };
#undef API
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
    return kwin_process_call(&s->p,r);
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
    struct kwin_startup_module mod[3];
    if (s->reg.count!=ARRAY_LEN(mod) || s->reg.order_count!=1) return false;
    for (u32 i=0;i<ARRAY_LEN(mod);i++) {
        const struct kwin_dll_module *m=&s->reg.modules[i];
        mod[i]=(struct kwin_startup_module){m->path,m->base,m->image_size,m->entry_rva};
    }
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE, .image_base=EXE_BASE, .image_bytes=s->exe.image_size,
        .stack_limit=STACK_LOW, .stack_top=STACK_TOP, .pid=1004, .tid=2005,
        .image_path=mod[0].name, .directory="C:\\KamenOS",
        .modules=mod, .module_count=ARRAY_LEN(mod)
    };
    return kwin_process_map(&s->p,s->vm,&req);
}

/* Read the sealed guest's actual TEB, index cells and static blocks, not
 * just the pre-seal plan. Guest self-checks exercise the same ABI via GS. */
static bool inspect_storage(struct run *s,const u8 *ex,const u8 *dll) {
    const u8 *image[2]={dll,ex};
    const u32 seeds[2]={37,1};
    u64 vector=0,previous=0;
    if (!kwin_vm_read(s->vm,&vector,s->p.layout.teb+0x58,8) ||
        vector<KWIN_TLS_BASE || vector>KWIN_TLS_BASE+KWIN_TLS_MAX_BYTES-16 ||
        !kwin_vm_check(s->vm,vector,16,KWIN_VM_R) ||
        kwin_vm_check(s->vm,vector,1,KWIN_VM_X)) return false;
    for (u32 i=0;i<2;++i) {
        const struct kwin_tls_module *m=&s->tls.modules[i];
        const u32 nt=kd32(image[i]+60);
        if (!kdspan(nt,24+112+80,m->plan->headers_size)) return false;
        const u32 dir=kd32(image[i]+nt+24+112+9*8);
        if (!kdspan(dir,40,m->plan->image_size)) return false;
        u64 index_va=kd64(image[i]+dir+16),addr=0;
        u32 index=0;
        u8 data[32];
        if (!kwin_vm_read(s->vm,&index,index_va,4) || index>=2 ||
            !kwin_vm_read(s->vm,&addr,vector+8*index,8) ||
            addr<KWIN_TLS_BASE || addr>KWIN_TLS_BASE+KWIN_TLS_MAX_BYTES-sizeof data ||
            addr%64 || previous==addr || !kwin_vm_check(s->vm,addr,sizeof data,RW) ||
            kwin_vm_check(s->vm,addr,1,KWIN_VM_X) ||
            !kwin_vm_read(s->vm,data,addr,sizeof data) ||
            kd64(data)!=m->image_base || kd32(data+8)!=seeds[i]) return false;
        for (u32 j=12;j<sizeof data;j++) if (data[j]) return false;
        previous=addr;
    }
    return true;
}

static bool fixture(const char *title,bool reject) {
    struct run *s=kmalloc_try(sizeof *s);
    if (!s) return false;
    memset(s,0,sizeof *s);
    bool ok=false;
    const char *step="alloc";
    struct kwin_link_workspace *w=kmalloc_try(sizeof *w);
    u8 *ex=kmalloc_try(CAP), *dll=kmalloc_try(CAP);
    if (!w || !ex || !dll) goto out;
    step="main PE";
    if (kwin_pe_parse(tls_client,sizeof tls_client,&s->exe) ||
        kwin_pe_check_start(&s->exe,true)!=KWIN_PE_UNSUPPORTED ||
        !kwin_tls_main(&s->exe) || s->exe.image_base==EXE_BASE ||
        kwin_pe_stage(tls_client,sizeof tls_client,&s->exe,EXE_BASE,ex,CAP))
        goto out;
    step="registry";
    if (kwin_dll_init(&s->reg,PATH "thread_store.exe",EXE_BASE,s->exe.image_size,
                      s->exe.entry_rva,builtin,NULL) ||
        kwin_dll_builtin(&s->reg,"C:\\Windows\\System32\\KERNEL32.dll",
                         KWIN_BRIDGE_VA,3*KWIN_VM_PAGE_SIZE)) goto out;
    step="DLL";
    int er=kwin_dll_stage_tls(&s->reg,PATH "store.dll",
            reject?tls_reject:tls_store,reject?sizeof tls_reject:sizeof tls_store,
            DLL_BASE,&s->dll,dll,CAP);
    if (er) { step=kwin_dll_error(er); goto out; }
    if (!s->dll.entry_rva || !s->dll.reloc_size || s->dll.image_base==DLL_BASE) goto out;
    step="imports";
    if (kwin_dll_link(&s->reg,w) || s->reg.order_count!=1 || s->reg.order[0]!=2 ||
        kwin_link_bind(&s->exe,ex,CAP,kwin_dll_resolve,&s->reg,w) ||
        w->table_count!=2 || w->slot_count!=5) goto out;
    step="VM";
    s->vm=kwin_vm_create();
    if (!s->vm || !map_client(s,ex) ||
        !kwin_vm_map(s->vm,KWIN_BRIDGE_VA,KWIN_PE_PAGE,RX,kwin_bridge_page,KWIN_PE_PAGE) ||
        !kwin_invoke_map(s->vm) || !kwin_dll_map(&s->reg,s->vm) || !kwin_life_map(s->vm) ||
        !kwin_vm_map(s->vm,STACK_LOW,STACK_SIZE,RW,NULL,0)) goto out;
    step="TEB/PEB";
    if (!startup(s) || s->p.layout.module_count!=3) goto out;
    s->guest=(struct kwin_life_vm){.process=&s->p,.write=collect,.service=service,.ctx=s};
    step="static TLS install";
    if (!kwin_tls_prepare(&s->tls,&s->guest,&s->reg,&s->exe) ||
        s->tls.count!=2 || s->tls.callbacks.count!=3 ||
        !kwin_vm_seal(s->vm) || !kwin_process_ready(&s->p)) goto out;
    step="storage";
    if (!inspect_storage(s,ex,dll)) goto out;
    step="permissions";
    u64 entry=EXE_BASE+s->exe.entry_rva;
    if (!kwin_vm_check(s->vm,entry,1,RX) || kwin_vm_check(s->vm,entry,1,KWIN_VM_W) ||
        kwin_vm_check(s->vm,STACK_LOW,1,KWIN_VM_X) ||
        kwin_vm_check(s->vm,s->exe.image_base,1,KWIN_VM_R) ||
        kwin_vm_check(s->vm,s->dll.image_base,1,KWIN_VM_R)) goto out;
    for (u32 i=0;i<w->slot_count;i++) {
        u64 fn=w->slots[i].target;
        if (!kwin_vm_check(s->vm,fn,1,RX) || kwin_vm_check(s->vm,fn,1,KWIN_VM_W)) goto out;
    }
    step="attach";
    struct kwin_lifetime *life=&s->tls.session;
    enum kwin_life_status rc=kwin_tls_attach(&s->tls);
    if (reject) {
        if (rc!=KWIN_LIFE_REJECTED || life->state!=KWIN_LIFE_FAILED || !s->reg.failed)
            goto out;
    } else {
        if (rc!=KWIN_LIFE_OK || life->state!=KWIN_LIFE_READY || strcmp(s->trace,"ABDE"))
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
            strcmp(s->trace,"ABDEX")) {
            klog("KWIN-TLS: failed EXE rc=%d code=%lu vec=%lu rip=%lx",ret,result.exit_code,
                 result.vector,result.rip);
            goto out;
        }
        step="detach";
        if (kwin_life_detach(life)!=KWIN_LIFE_OK || life->state!=KWIN_LIFE_CLOSED)
            goto out;
    }
    step="trace";
    if (s->guest.returned!=(reject?6u:8u) || s->tls.notifications!=(reject?4u:6u) ||
        life->attempts!=1 || life->detachments!=1 || life->started || s->p.tls_allocated ||
        s->reg.initializing || s->entered==reject || strcmp(s->trace,reject?"ABRabr":"ABDEXabde"))
        goto out;
    ok=true;
    klog("KWIN-TLS: %s pass cpl=3 trace=%s static=%u callbacks=%u dll=%u exe=%u dynamic-live=%lu",
         title,s->trace,s->tls.count,s->tls.notifications,life->attempts+life->detachments,
         (u32)s->entered,s->p.tls_allocated);
out:
    if (!ok) klog("KWIN-TLS: %s failed: %s trace=%s rc=%d vec=%lu rip=%lx exit=%lu",
                  title,step,s->trace,s->guest.last_status,s->guest.last.vector,
                  s->guest.last.rip,s->guest.last.exit_code);
    kwin_process_release(&s->p);
    kwin_vm_destroy(s->vm);
    if (dll) kfree(dll);
    if (ex) kfree(ex);
    if (w) kfree(w);
    kfree(s);
    return ok;
}

void kwin_tls_lab(void) {
    klog("KWIN-TLS: begin");
    u32 passes=fixture("template",false);
    passes+=fixture("refusal",true);
    passes+=fixture("repeat",false);
    klog("KWIN-TLS: summary pass=%u fail=%u",passes,3u-passes);
}
