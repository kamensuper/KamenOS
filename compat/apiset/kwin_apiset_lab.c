/* Only embedded, hash-pinned MinGW clients. Static API-set imports pass
 * through the same multi-DLL binder and Win64 service paths as the labs. */
#include "kwin_apiset_lab.h"
#include "kwin_apiset.h"
#include "../dll/kwin_dll_vm.h"
#include "kwin_bind.h"
#include "kwin_enter.h"
#include "kwin_invoke.h"
#include "kwin_memory.h"
#include "kwin_time.h"
#include "kwin-apiset/fixture.h"

#define APP 0x400000ull
#define TOP 0x70000000ull
#define LOW (TOP-65536ull)
#define CAP (128u<<10)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define ROOT "C:\\KamenOS\\"
#define ALL ((1ull<<KWIN_CONTRACT_FUNCTIONS)-1)
struct run {
    kwin_vm *vm;
    struct kwin_process p;
    struct kwin_memory *memory;
    struct kwin_dll_registry reg;
    struct kwin_pe_plan main;
    u64 calls;
    u32 imported,loaded,rejected;
};

static u64 builtin(void *ctx,const char *dll,const char *name,u16 ordinal) {
    (void)ctx;
    if (strcmp(dll,"kernel32.dll") || !name || ordinal) return 0;
    if (!strcmp(name,"ExitProcess")) return KWIN_BRIDGE_VA+KWIN_EXITPROCESS_OFF;
    for (u32 j=0;j<KWIN_CONTRACT_FUNCTIONS;j++)
        if (!strcmp(name,kwin_contracts[j].name)) return kwin_invoke_address(kwin_contracts[j].op);
    return 0;
}

static u64 bind(void *ctx,const char *dll,const char *name,u16 ordinal) {
    struct run *s=ctx;
    u64 va=kwin_dll_resolve(&s->reg,dll,name,ordinal);
    if (!va || !kwin_vm_check(s->vm,va,1,RX) || kwin_vm_check(s->vm,va,1,KWIN_VM_W))
        return 0;
    if (strcmp(dll,"kernel32.dll")) ++s->imported;
    return va;
}

static bool service(void *ctx,struct regs *r) {
    struct run *s=ctx;
    u32 i=0;
    u64 a[12];
    while (i<KWIN_CONTRACT_FUNCTIONS && kwin_contracts[i].op!=r->rax) ++i;
    if (i==KWIN_CONTRACT_FUNCTIONS || !kwin_invoke_args(s->vm,r,4,a)) return false;
    s->calls|=1ull<<i;
    const u32 op=kwin_contracts[i].op;
    if (op<0x240) return kwin_process_call(&s->p,r);
    if (op>=0x280 && op<0x300) return kwin_memory_call(s->memory,r);
    u32 prev;
    if (!kwin_process_read_error(&s->p,&prev)) return false;
    u32 err=prev;
    if (op>=0x300) {
        if (!kwin_time_dispatch(s->vm,r,&err)) return false;
    } else {
        if (!kwin_dll_call(&s->reg,s->vm,op,a,&r->rax,&err)) return false;
        if ((op==0x244 || op==0x24a || op==0x24b) && r->rax==KWIN_BRIDGE_VA)
            ++s->loaded;
        if (!r->rax && ((op==0x244 && err==126) || (op==0x242 && err==127))) ++s->rejected;
    }
    return prev==err || kwin_process_write_error(&s->p,err);
}

static bool map_client(struct run *s,const u8 *image) {
    const struct kwin_pe_plan *p=&s->main;
    if (!kwin_vm_map(s->vm,APP,p->headers_size,KWIN_VM_R,image,p->headers_size)) return false;
    for (u32 i=0;i<p->section_count;i++) {
        const struct kwin_pe_section *sec=&p->sections[i];
        u32 perms=KWIN_VM_R | (sec->flags&KWIN_PE_W?KWIN_VM_W:0) |
                               (sec->flags&KWIN_PE_X?KWIN_VM_X:0);
        if (!kwin_vm_map(s->vm,APP+sec->rva,sec->size,perms,image+sec->rva,sec->size))
            return false;
    }
    const struct kwin_startup_module mod[]={
        {s->reg.modules[0].path,APP,p->image_size,p->entry_rva},
        {s->reg.modules[1].path,KWIN_BRIDGE_VA,3*KWIN_VM_PAGE_SIZE,0},
    };
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=p->image_size,
        .stack_limit=LOW,.stack_top=TOP,.pid=3511,.tid=4511,
        .image_path=mod[0].name,.directory="C:\\KamenOS",
        .modules=mod,.module_count=ARRAY_LEN(mod)
    };
    return kwin_dll_map(&s->reg,s->vm) && kwin_vm_map(s->vm,LOW,TOP-LOW,RW,NULL,0) &&
           kwin_process_map(&s->p,s->vm,&req);
}

enum example { GOOD, UNKNOWN_VERSION, UNKNOWN_SYMBOL, DATA_EXPORT, REPEAT };
static bool fixture(enum example which) {
    static const char *names[]={"contracts","version","symbol","data","repeat"};
    const char *step="alloc";
    const u64 initial=mm_used_bytes;
    struct run *s=kmalloc_try(sizeof *s);
    if (!s) return false;
    memset(s,0,sizeof *s);
    bool ok=false,entered=false;
    kwin_result result={0};
    int status=KWIN_INVALID;
    struct kwin_link_workspace *w=kmalloc_try(sizeof *w);
    u8 *image=kmalloc_try(CAP), *copy=kmalloc_try(CAP);
    const u8 *file=api_client;
    size_t bytes=sizeof api_client;
    if (which==UNKNOWN_VERSION) { file=api_badversion; bytes=sizeof api_badversion; }
    if (which==UNKNOWN_SYMBOL) { file=api_badsymbol; bytes=sizeof api_badsymbol; }
    if (!w || !image || !copy) goto out;
    step="main PE";
    if (kwin_pe_parse(file,bytes,&s->main) || kwin_pe_check_start(&s->main,true) ||
        s->main.image_base!=APP || kwin_pe_stage(file,bytes,&s->main,APP,image,CAP)) goto out;
    step="bridge";
    s->vm=kwin_vm_create();
    if (!s->vm || !kwin_vm_map(s->vm,KWIN_BRIDGE_VA,KWIN_PE_PAGE,RX,kwin_bridge_page,KWIN_PE_PAGE)
        || !kwin_invoke_map(s->vm)) goto out;
    step="contracts";
    if (kwin_dll_init(&s->reg,ROOT "Contracts.exe",APP,s->main.image_size,
                      s->main.entry_rva,builtin,NULL) ||
        kwin_dll_builtin(&s->reg,"C:\\Windows\\System32\\KERNEL32.dll",
                         KWIN_BRIDGE_VA,3*KWIN_VM_PAGE_SIZE) ||
        !kwin_apiset_enable(&s->reg,s->vm)) goto out;
    if (which==DATA_EXPORT) {
        step="reject data export";
        struct kwin_pe_plan data;
        ok=kwin_dll_stage(&s->reg,ROOT "data.dll",api_data,sizeof api_data,0x180000000ull,
                          &data,copy,CAP)==KWIN_DLL_EXPORTS && s->reg.count==2;
        goto out;
    }
    step="binding";
    if (kwin_dll_link(&s->reg,w)) goto out;
    memcpy(copy,image,s->main.image_size);
    enum kwin_link_status rc=kwin_link_bind(&s->main,image,CAP,bind,s,w);
    if (which==UNKNOWN_VERSION || which==UNKNOWN_SYMBOL) {
        ok=rc==KWIN_LINK_UNRESOLVED && !memcmp(copy,image,s->main.image_size);
        goto out;
    }
    if (rc || w->table_count!=KWIN_CONTRACT_COUNT+1 || w->slot_count!=KWIN_CONTRACT_FUNCTIONS+1 ||
        s->imported!=KWIN_CONTRACT_FUNCTIONS) goto out;
    step="process";
    if (!map_client(s,image)) goto out;
    s->memory=kwin_memory_open(&s->p,s->main.image_size);
    if (!s->memory || !kwin_vm_seal(s->vm) || !kwin_process_ready(&s->p) ||
        !kwin_vm_check(s->vm,APP+s->main.entry_rva,1,RX)) goto out;
    step="execution";
    const struct kwin_enter_options opt={
        .service=service,.teb=s->p.layout.teb,.tick_limit=500,.call_limit=512
    };
    entered=true;
    status=kwin_enter_ex(kwin_vm_cr3(s->vm),APP+s->main.entry_rva,s->p.layout.rsp,
                         NULL,s,&result,&opt);
    ok=status==KWIN_EXIT && (result.cs&3)==3 && result.exit_code==42 && s->calls==ALL &&
       s->loaded==3 && s->rejected==2 && !s->reg.modules[1].refs && !s->p.tls_allocated;
out:
    if (!ok) klog("KWIN-APISET: %s failed: %s rc=%d vec=%lu rip=%lx exit=%lu ops=%lx",
        names[which],step,status,result.vector,result.rip,result.exit_code,s->calls);
    const u32 loaded=s->loaded,rejected=s->rejected;
    kwin_memory_close(s->memory);
    kwin_process_release(&s->p);
    kwin_vm_destroy(s->vm);
    if (image) kfree(image);
    if (copy) kfree(copy);
    if (w) kfree(w);
    kfree(s);
    if (mm_used_bytes!=initial) ok=false;
    if (ok && entered)
        klog("KWIN-APISET: %s pass cpl=3 exit=42 contracts=%u functions=%u loads=%u denied=%u reclaimed=1",
             names[which],KWIN_CONTRACT_COUNT,KWIN_CONTRACT_FUNCTIONS,loaded,rejected);
    if (ok && !entered)
        klog("KWIN-APISET: %s pass rejected-before-entry=1 reclaimed=1",names[which]);
    return ok;
}

void kwin_apiset_lab(void) {
    klog("KWIN-APISET: begin");
    u32 passes=0;
    for (enum example e=GOOD;e<=REPEAT;e++) passes+=fixture(e);
    klog("KWIN-APISET: summary pass=%u fail=%u",passes,5u-passes);
}
