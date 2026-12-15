/* KamenOS: M3 opt-in preloaded DLL proof with two ordinary AMD64 PE clients.
 * Only these exact linked-in fixtures enter the lab. No generic disk launcher. */
#include "kwin_dll_lab.h"
#include "kwin_dll_vm.h"
#include "kwin_bind.h"
#include "kwin_enter.h"
#include "kwin_invoke.h"
#include "kwin_process.h"
#include "kwin-dll/fixture.h"

#define EXE_BASE 0x400000ull
#define DLL_BASE 0x181000000ull
#define STACK_TOP 0x70000000ull
#define STACK_SIZE 65536u
#define STACK_LOW (STACK_TOP-STACK_SIZE)
#define CAP (128u<<10)
#define RX (KWIN_VM_R | KWIN_VM_X)
#define RW (KWIN_VM_R | KWIN_VM_W)
static const char message[]="KWIN-DLL-OK\n";

struct run {
    kwin_vm *vm;
    struct kwin_process process;
    struct kwin_dll_registry modules;
    struct kwin_pe_plan exe, dll;
    u32 operations, successful_named, successful_ordinal;
    u32 logged;
    char output[sizeof message];
};

struct api { const char *name; u32 op, argc; };
#define API(name,id,argc) {#name,id,argc},
#define PROCESS(name,id) {#name,id,4},
static const struct api symbols[] = { KWIN_DLL_APIS(API) KWIN_PROCESS_APIS(PROCESS) };
#undef API
#undef PROCESS

static u64 builtin(void *ctx,const char *dll,const char *name,u16 ordinal) {
    (void)ctx;
    if (strcmp(dll,"kernel32.dll") || !name || ordinal) return 0;
    if (!strcmp(name,"ExitProcess")) return KWIN_BRIDGE_VA+KWIN_EXITPROCESS_OFF;
    if (!strcmp(name,"WriteFile")) return KWIN_BRIDGE_VA+KWIN_WRITEFILE_OFF;
    if (!strcmp(name,"GetStdHandle")) return KWIN_BRIDGE_VA+KWIN_GETSTD_OFF;
    for (u32 j=0;j<ARRAY_LEN(symbols);++j)
        if (!strcmp(name,symbols[j].name)) return kwin_invoke_address(symbols[j].op);
    return 0;
}

static bool service(void *opaque,struct regs *r) {
    struct run *s=opaque;
    const struct api *api=NULL;
    for (u32 j=0;j<ARRAY_LEN(symbols);++j)
        if (symbols[j].op==r->rax) { api=&symbols[j]; break; }
    u64 a[12];
    if (!api || !kwin_invoke_args(s->vm,r,api->argc,a)) return false;
    if (api->op<0x240) return kwin_process_call(&s->process,r);
    u32 old;
    if (!kwin_process_read_error(&s->process,&old)) return false;
    u32 err=old;
    if (!kwin_dll_call(&s->modules,s->vm,api->op,a,&r->rax,&err)) return false;
    s->operations |= 1u << (api->op-0x240);
    if (api->op==0x242 && a[0]==DLL_BASE && r->rax) {
        if (a[1]<=UINT16_MAX) ++s->successful_ordinal;
        else ++s->successful_named;
    }
    return old==err || kwin_process_write_error(&s->process,err);
}

static bool write_output(void *opaque,u64 addr,u64 count) {
    struct run *s=opaque;
    if (count>sizeof(s->output)-s->logged ||
        !kwin_vm_read(s->vm,s->output+s->logged,addr,count)) return false;
    s->logged+=(u32)count;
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
    if (s->modules.count!=ARRAY_LEN(mod)) return false;
    for (u32 i=0;i<ARRAY_LEN(mod);i++) {
        const struct kwin_dll_module *m=&s->modules.modules[i];
        mod[i]=(struct kwin_startup_module){m->path,m->base,m->image_size,m->entry_rva};
    }
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE, .image_base=EXE_BASE, .image_bytes=s->exe.image_size,
        .stack_limit=STACK_LOW, .stack_top=STACK_TOP, .pid=1002, .tid=2003,
        .image_path=mod[0].name, .directory="C:\\KamenOS",
        .modules=mod, .module_count=ARRAY_LEN(mod)
    };
    return kwin_process_map(&s->process,s->vm,&req);
}

static bool fixture(const char *title,const char *path,const u8 *file,size_t len,bool dynamic) {
    struct run *s=kmalloc_try(sizeof(*s));
    if (!s) return false;
    memset(s,0,sizeof(*s));
    bool ok=false;
    const char *step="alloc";
    struct kwin_link_workspace *w=kmalloc_try(sizeof(*w));
    u8 *image=kmalloc_try(CAP), *library=kmalloc_try(CAP);
    if (!w || !image || !library) goto out;
    step="EXE parse";
    if (kwin_pe_parse(file,len,&s->exe) || kwin_pe_check_start(&s->exe,true) ||
        s->exe.image_base!=EXE_BASE ||
        kwin_pe_stage(file,len,&s->exe,EXE_BASE,image,CAP)) goto out;
    step="registry";
    if (kwin_dll_init(&s->modules,path,EXE_BASE,s->exe.image_size,s->exe.entry_rva,
                      builtin,NULL) ||
        kwin_dll_builtin(&s->modules,"C:\\Windows\\System32\\KERNEL32.dll",
                         KWIN_BRIDGE_VA,3*KWIN_VM_PAGE_SIZE)) goto out;
    /* An unresolved private import must fail BEFORE any guest mapping. */
    step="missing DLL control";
    if (kwin_link_bind(&s->exe,image,CAP,kwin_dll_resolve,&s->modules,w)!=KWIN_LINK_UNRESOLVED)
        goto out;
    step="DLL staging";
    int dll=kwin_dll_stage(&s->modules,"C:\\KamenOS\\arith.dll",
                           kwin_lib_arith,sizeof kwin_lib_arith,DLL_BASE,&s->dll,library,CAP);
    if (dll) { step=kwin_dll_error(dll); goto out; }
    if (!s->dll.reloc_size || s->dll.image_base==DLL_BASE) goto out;
    step="DLL linking";
    if (kwin_dll_link(&s->modules,w)) goto out;
    int link=kwin_link_bind(&s->exe,image,CAP,kwin_dll_resolve,&s->modules,w);
    if (link) { step=kwin_link_error(link); goto out; }
    if (w->table_count!=2 || w->slot_count!=(dynamic?18u:5u)) goto out;
    step="VM";
    s->vm=kwin_vm_create();
    if (!s->vm || !map_client(s,image) ||
        !kwin_vm_map(s->vm,KWIN_BRIDGE_VA,KWIN_PE_PAGE,RX,kwin_bridge_page,KWIN_PE_PAGE) ||
        !kwin_invoke_map(s->vm) || !kwin_dll_map(&s->modules,s->vm) ||
        !kwin_vm_map(s->vm,STACK_LOW,STACK_SIZE,RW,NULL,0)) goto out;
    step="TEB/PEB";
    if (!startup(s) || !kwin_vm_seal(s->vm) || !kwin_process_ready(&s->process) ||
        s->process.layout.module_count!=3) goto out;
    step="permissions";
    u64 entry=EXE_BASE+s->exe.entry_rva;
    if (!kwin_vm_check(s->vm,entry,1,RX) || kwin_vm_check(s->vm,entry,1,KWIN_VM_W) ||
        kwin_vm_check(s->vm,STACK_LOW,1,KWIN_VM_X) ||
        kwin_vm_check(s->vm,DLL_BASE,1,KWIN_VM_X) ||
        kwin_vm_check(s->vm,s->dll.image_base,1,KWIN_VM_R)) goto out;
    for (u32 i=0; i<w->slot_count; i++) {
        u64 fn=w->slots[i].target;
        if (!kwin_vm_check(s->vm,fn,1,RX) || kwin_vm_check(s->vm,fn,1,KWIN_VM_W)) goto out;
    }
    /* The fixture stores a DIR64 pointer in .data. Both its rebased target
     * and the value there are checked in the actual sealed guest VM. */
    u64 ptr;
    u32 bias;
    if (!kwin_vm_read(s->vm,&ptr,DLL_BASE+0x2000,8) || ptr!=DLL_BASE+0x3000 ||
        !kwin_vm_read(s->vm,&bias,ptr,4) || bias!=2 ||
        kwin_vm_check(s->vm,DLL_BASE+0x2000,1,KWIN_VM_X)) goto out;
    const struct kwin_enter_options opt={
        .service=service,.teb=s->process.layout.teb,.tick_limit=500,.call_limit=128
    };
    kwin_result result={0};
    step="guest";
    int rc=kwin_enter_ex(kwin_vm_cr3(s->vm),entry,s->process.layout.rsp,
                          write_output,s,&result,&opt);
    ok=rc==KWIN_EXIT && (result.cs&3)==3 && result.exit_code==42 &&
       s->logged==sizeof(message)-1 && !memcmp(s->output,message,sizeof(message)-1) &&
       !s->modules.modules[1].refs && !s->modules.modules[2].refs &&
       (dynamic ? (s->operations==0xfff && s->successful_named==1 &&
                   s->successful_ordinal==1) : (!s->operations && result.calls==2));
    if (ok) {
        klog("KWIN-DLL: %s pass cpl=3 exit=42 imports=%u apis=%x by-name=%u by-ordinal=%u bytes=%u",
              title,w->slot_count,s->operations,s->successful_named,s->successful_ordinal,s->logged);
        klog("KWIN-DLL: %s preferred=%lx mapped=%lx pointer=%lx modules=%u output=KWIN-DLL-OK",
              title,s->dll.image_base,(u64)DLL_BASE,ptr,s->process.layout.module_count);
    } else {
        klog("KWIN-DLL: %s rc=%d cpl=%u code=%lu vec=%lu rip=%lx calls=%lu apis=%x bytes=%u",
              title,rc,(u32)(result.cs&3),result.exit_code,result.vector,result.rip,
              result.calls,s->operations,s->logged);
    }
out:
    if (!ok) klog("KWIN-DLL: %s failed: %s",title,step);
    kwin_process_release(&s->process);
    kwin_vm_destroy(s->vm);
    if (library) kfree(library);
    if (image) kfree(image);
    if (w) kfree(w);
    kfree(s);
    return ok;
}

void kwin_dll_lab(void) {
    klog("KWIN-DLL: begin");
    u32 passes=fixture("static","C:\\KamenOS\\client-static.exe",kwin_static_client,
                       sizeof kwin_static_client,false);
    passes+=fixture("dynamic","C:\\KamenOS\\client-dynamic.exe",kwin_dynamic_client,
                    sizeof kwin_dynamic_client,true);
    klog("KWIN-DLL: summary pass=%u fail=%u",passes,2u-passes);
}
