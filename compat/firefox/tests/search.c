/* Per-process DLL policy and real service-frame tests. Mock only
 * hardware RAM, page-table register state and the kernel allocator. */
#include "compat/firefox/kwin_ff_search.h"
#include "kwin_invoke.h"
#include "compat/profile/kwin_profile.h"
#include "compat/dll/kwin_dll_vm.h"
#include "kwin_bind.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uchar.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"search.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define OUT (LOW+PG-2)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
static unsigned tests,live;
static _Alignas(4096) u64 root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); C(p); ++live; return p; }
void kfree(void *p) { C(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; C(false); }
static kwin_vm *vm;
static struct kwin_process p;
static struct kwin_profile *profile;
static struct kwin_dll_registry reg;
static struct kwin_link_workspace work;
static struct kwin_ff_search d;
static const struct pair { const char *dll,*name; u32 op; } rows[]={
#include <search_rows.inc>
};
static const u8 fixture[]={
#include <search_fixture.inc>
};
static u8 copy[65536];
static struct kwin_pe_plan plan;
#define LIB UINT64_C(0x180000000)
static const char app[]="D:\\Apps\\Test.exe";
static const char kernel[]="R:\\KamenOS\\Win64\\SystEm32\\KERNEL32.dll";
static const char staged[]="D:\\Apps\\arith.dll";
static const char outside[]="D:\\Other\\arith.dll";
static u64 builtin(void *ctx,const char *dll,const char *name,u16 ordinal) {
    return kwin_ff_search_import(ctx,dll,name,ordinal);
}
static void setup(bool enabled,const char *path) {
    C(!live);
    d=(struct kwin_ff_search){0};
    vm=kwin_vm_create();
    C(vm && kwin_vm_map(vm,KWIN_BRIDGE_VA,PG,RX,NULL,0));
    C(!kwin_dll_init(&reg,app,APP,2*PG,PG,builtin,&d));
    C(!kwin_ff_search_enable(&d,&reg,vm) && !d.owner);
    C(!kwin_dll_builtin(&reg,kernel,KWIN_BRIDGE_VA,3*PG));
    C(!kwin_ff_search_enable(&d,&reg,vm) && !d.owner);
    C(!kwin_ff_search_import(&d,"kernel32.dll","SetDllDirectoryW",0));
    C(kwin_invoke_map(vm));
    if (enabled) {
        C(kwin_ff_search_enable(&d,&reg,vm) && d.owner==vm);
        C(!kwin_ff_search_enable(&d,&reg,vm));
    }
    C(!kwin_dll_stage(&reg,path,fixture,sizeof fixture,LIB,&plan,copy,sizeof copy));
    C(!kwin_dll_link(&reg,&work));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,"MZ",2));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_dll_map(&reg,vm));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_module mod[]={{app,APP,2*PG,PG},{kernel,KWIN_BRIDGE_VA,3*PG,0},
                                             {path,LIB,plan.image_size,plan.entry_rva}};
    static const char *const envp[]={"USERPROFILE=D:\\Home\\Tester"};
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=106,.tid=105,
        .image_path=app,.directory="D:\\Apps\\Test",
        .env=envp,.env_count=1,.modules=mod,.module_count=3
    };
    C(kwin_process_map(&p,vm,&req));
    profile=kwin_profile_open(&p,&req);
    C(profile && kwin_vm_seal(vm) && kwin_process_ready(&p));
}
static void teardown(void) {
    kwin_profile_close(profile); kwin_process_release(&p); kwin_vm_destroy(vm);
    C(!live);
}
static void names(void) {
    unsigned hits=0;
    for (unsigned i=0;i<ARRAY_LEN(rows);i++) {
        const struct pair *e=rows+i;
        u64 va=kwin_ff_search_import(&d,e->dll,e->name,0);
        C(!kwin_ff_search_import(&d,e->dll,e->name,1));
        C(va==(e->op?kwin_invoke_address(e->op):0));
        if (va) {
            C(kwin_ff_search_op(e->op) && kwin_vm_check(vm,va,8,RX) && !kwin_vm_check(vm,va,1,KWIN_VM_W));
            ++hits;
        }
    }
    C(hits==3 && ARRAY_LEN(rows)==806);
    C(!kwin_ff_search_import(&d,"ntdll.dll","SetDefaultDllDirectories",0));
    C(!kwin_ff_search_import(&d,"kernel32.dll","SetDllDirectoryA",0));
    C(!kwin_ff_search_import(&d,"kernel32.dll","arefileapisansi",0));
    C(!kwin_ff_search_op(UINT64_C(0x1000001dd)));
}
#define SET(x) set(KFSEARCH_SetDefaultDllDirectories,x)
#define DIR(x) set(KFSEARCH_SetDllDirectoryW,x)
#define LIT(at,x) C(kwin_vm_write(vm,at,x,sizeof(x)))
static u32 err(void) { u32 q=0; C(kwin_process_read_error(&p,&q)); return q; }
static struct regs frame(u32 op,u64 x) {
    return (struct regs){.rax=op,.rcx=x,.rip=kwin_invoke_address(op)+7,.rsp=TOP-104,.cs=0x23};
}
static u64 set(u32 op,u64 x) {
    struct regs r=frame(op,x);
    C(kwin_ff_search_call(&d,&p,&r));
    return r.rax;
}
static void library(u32 op,u64 name,u64 flags,u64 expected,u32 error) {
    u64 args[12]={name,0,flags};
    u32 e=0xabcdaabb;
    u64 value=0;
    u32 old=reg.modules[2].refs;
    C(kwin_dll_call(&reg,vm,op,args,&value,&e));
    C(value==expected && e==(error?error:0xabcdaabb));
    C(reg.modules[2].refs==old+(expected==LIB));
    if (expected) {
        args[0]=expected;
        C(kwin_dll_call(&reg,vm,0x245,args,&value,&e) && value && e==0xabcdaabb);
        C(reg.modules[2].refs==old);
    }
}
#define APPNAME (LOW+8192)
#define SYSTEM (LOW+8704)
#define WIDE (LOW+9216)
#define ABS (LOW+9728)
static void initialize_names(void) {
    LIT(APPNAME,"aRITh");
    LIT(SYSTEM,u"kernel32.dll");
    LIT(WIDE,u"Arith.dll");
    LIT(ABS,u"D:\\Apps\\arith.dll");
}
static void checks(void) {
    struct regs r=frame(KFSEARCH_SetDefaultDllDirectories,0x400);
    r.rip++; C(!kwin_ff_search_call(&d,&p,&r)); r.rip--;
    r.cs=0; C(!kwin_ff_search_call(&d,&p,&r)); r.cs=0x23;
    r.rsp++; C(!kwin_ff_search_call(&d,&p,&r));
    kwin_vm *other=kwin_vm_create(); C(other);
    struct kwin_ff_search mismatch={other,&reg};
    r=frame(KFSEARCH_SetDllDirectoryW,0);
    C(!kwin_ff_search_call(&mismatch,&p,&r));
    kwin_vm_destroy(other);
    C(kwin_process_write_error(&p,0xc0ffee));
    C(set(KFSEARCH_AreFileApisANSI,0) && err()==0xc0ffee);
    C(!SET(0) && err()==87 && !reg.search.defaults);
    C(!SET(0x100) && err()==87 && !reg.search.defaults);
    C(!SET(0x20000000) && err()==87 && !reg.search.defaults);
    library(0x243,APPNAME,0,LIB,0);
    library(0x244,WIDE,0,LIB,0);
    library(0x24b,SYSTEM,0,KWIN_BRIDGE_VA,0);
    library(0x24a,APPNAME,0x400,0,126);
    C(SET(0x400) && reg.search.defaults==0x400);
    library(0x243,APPNAME,0,0,126);
    library(0x244,SYSTEM,0,0,126);
    library(0x244,ABS,0,LIB,0); /* exact registered name requires no search */
    library(0x24a,APPNAME,0x200,LIB,0);
    library(0x24b,WIDE,0x800,0,126);
    library(0x24b,SYSTEM,0x800,KWIN_BRIDGE_VA,0);
    library(0x24b,WIDE,0x1000,LIB,0);
    library(0x24b,WIDE,0x80000000,0,87);
    LIT(OUT,u"d:/aPpS/");
    C(DIR(OUT) && reg.search.user==0x200);
    library(0x24a,APPNAME,0,LIB,0);
    library(0x24b,WIDE,0x400,LIB,0);
    library(0x244,SYSTEM,0,0,126);
    LIT(OUT,u"D:\\Apps\\..\\Other"); C(!DIR(OUT) && err()==3);
    LIT(OUT,u"D:\\Applications"); C(!DIR(OUT) && err()==3);
    LIT(OUT,u"\\\\other\\share"); C(!DIR(OUT) && err()==123);
    LIT(OUT,u"apps"); C(!DIR(OUT) && err()==123);
    LIT(OUT,u"R:\\*"); C(!DIR(OUT) && err()==123);
    LIT(OUT,u"D:\\é"); C(!DIR(OUT) && err()==1113);
    C(!DIR(UINT64_MAX) && err()==998);
    LIT(TOP-2,u""); C(DIR(TOP-2) && !reg.search.user);
    library(0x244,WIDE,0,0,126);
    LIT(OUT,u"R:\\KamenOS\\Win64\\SYSTEM32");
    C(DIR(OUT) && reg.search.user==0x800);
    library(0x244,SYSTEM,0,KWIN_BRIDGE_VA,0);
    library(0x244,WIDE,0,0,126);
    C(!SET(0x200) && err()==87 && reg.search.defaults==0x400);
    C(SET(0xc00) && reg.search.defaults==0xc00);
    C(DIR(0) && !reg.search.user && reg.search.defaults==0xc00);
    library(0x244,SYSTEM,0,KWIN_BRIDGE_VA,0);
    library(0x244,WIDE,0,0,126);
    C(SET(0x1000) && reg.search.defaults==0xe00);
    library(0x244,WIDE,0,LIB,0);
    reg.initializing=true;
    library(0x24b,WIDE,0,0,170);
    reg.initializing=false;
    LIT(OUT,u"D:\\Elsewhere\\arith.dll"); library(0x244,OUT,0,0,126);
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root); kwin_vm_test_efer=0x501;
    setup(true,staged); names(); initialize_names(); checks(); teardown();
    setup(true,outside); initialize_names();
    library(0x244,WIDE,0,0,126);
    library(0x24b,WIDE,0x200,0,126);
    LIT(OUT,u"D:\\Other\\arith.dll"); library(0x244,OUT,0,0,126);
    teardown();
    setup(false,staged); initialize_names();
    library(0x244,WIDE,0,LIB,0);
    library(0x24b,WIDE,0x400,0,87); /* unopted-in registry retains old semantics */
    library(0x24b,WIDE,0x800,0,126);
    teardown();
    printf("Win64 search: %u checks, 3/806 exact imports, registered roots, actual DLL load, refcounts, guards and cleanup: PASS\n",tests);
    return 0;
}
