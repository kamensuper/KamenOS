/* Host checks of real KamenOS services. Only hardware, clock, and
 * allocation are modeled. No signed application code is executed. */
#include "compat/firefox/kwin_ff_services.h"
#include "kwin_bind.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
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
u64 tsc_hz=2000000000;
int tz_offset_min;
u64 time_us(void) { return 810000; }
u64 time_ms(void) { return time_us()/1000; }
u64 clock_epoch_at(u64 ms) { return 1700000000+ms/1000; }
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); C(p); ++live; return p; }
void kfree(void *p) { C(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; C(false); }
static kwin_vm *vm;
static struct kwin_process p;
static struct kwin_memory *memory;
static struct kwin_profile *profile;
static struct kwin_dll_registry reg;
static struct kwin_link_workspace work;
static const struct pair { const char *dll, *name; bool admitted; unsigned image; } pairs[]={
#include <direct_rows.inc>
};
static void setup(void) {
    vm=kwin_vm_create();
    C(vm && kwin_vm_map(vm,KWIN_BRIDGE_VA,PG,RX,NULL,0));
    C(!kwin_dll_init(&reg,"C:\\KamenOS\\Test.exe",APP,2*PG,PG,kwf_builtin,NULL));
    C(!kwin_dll_builtin(&reg,"C:\\Windows\\System32\\KERNEL32.dll", KWIN_BRIDGE_VA,3*PG));
    C(!kwf_enable(&reg,vm) && !reg.route);
}
static void validate_names(void) {
    unsigned totals[2]={0},hits[2]={0};
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair e=pairs[i];
        ++totals[e.image];
        u64 va=kwin_dll_resolve(&reg,e.dll,e.name,0);
        if (!!va!=e.admitted) fprintf(stderr,"%s!%s\n",e.dll,e.name);
        C(!!va==e.admitted);
        C(!kwin_dll_resolve(&reg,e.dll,e.name,1));
        if (va) {
            C(kwin_vm_check(vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(vm,va,1,KWIN_VM_W));
            C(va==kwf_builtin(NULL,"kernel32.dll",e.name,0));
            ++hits[e.image];
        }
    }
    C(totals[0]==324 && totals[1]==235 && hits[0]==36 && hits[1]==26);
    C(!kwin_dll_resolve(&reg,"api-ms-win-core-memory-l1-1-0.dll","GetProcessHeaps",0));
    C(!kwin_dll_resolve(&reg,"api-ms-win-core-memory-l1-1-0.dll","CreateFileMappingW",0));
    C(!kwin_dll_resolve(&reg,"kernel32.dll","HeapCreate",0));
    C(!kwin_dll_resolve(&reg,"kernel32.dll","Heapdestroy",0));
    C(!kwin_dll_resolve(&reg,"kernel32.dll","ExitProcess",0));
    C(!kwin_dll_resolve(&reg,"user32.dll","GetMessageW",0));
    C(!kwin_dll_resolve(&reg,"ntdll.dll","GetLastError",0));
    C(!kwin_dll_resolve(&reg,"api-ms-win-core-string-l1-1-0.dll","MultiByteToWideChar",0));
    C(!kwin_dll_resolve(&reg,"api-ms-win-core-string-l1-1-1.dll","WideCharToMultiByte",0));
    C(!kwin_dll_resolve(&reg,"api-ms-win-core-processenvironment-l1-1-0.dll","GetEnvironmentVariableW",0));
    C(!kwin_dll_resolve(&reg,"api-ms-win-core-processenvironment-l1-1-0.dll","ExpandEnvironmentStringsW",0));
    for (u32 a=0;a<KWF_COUNT;a++) {
        const struct kwin_contract_function *f=kwf_at(a);
        C(kwf_service_op(f->op));
        if (!f->contract) continue;
        for (u32 b=0;b<KWF_COUNT;b++) {
            const struct kwin_contract_function *g=kwf_at(b);
            bool match=g->contract && !strcmp(g->contract,f->contract);
            C(kwin_dll_resolve(&reg,f->contract,g->name,0)==(match ? kwin_invoke_address(g->op) : 0));
        }
    }
    C(!kwf_builtin(NULL,NULL,"GetLastError",0) && !kwf_builtin(NULL,"kernel32.dll",NULL,0));
    unsigned allowed=0;
    for(u32 j=KWIN_OP_LOW;j<KWIN_OP_END;j++) if(kwf_service_op(j)) ++allowed;
    C(allowed==47 && !kwf_service_op(UINT64_C(0x100000204)));
    printf("Pinned direct imports: %u/%u launcher, %u/%u mozglue, %u selectors.\n",
           hits[0],totals[0],hits[1],totals[1],allowed);
}
static u64 call(const char *name,u64 a,u64 b,u64 c) {
    u64 va=kwf_builtin(NULL,"kernel32.dll",name,0);
    C(va>=KWIN_THUNK_VA);
    struct regs r={.rax=KWIN_OP_LOW+(va-KWIN_THUNK_VA)/KWIN_THUNK_LEN,
                   .rcx=a,.rdx=b,.r8=c,.rip=va+7,.rsp=TOP-40,.cs=0x23};
    struct regs bad=r;
    bad.cs=8;
    C(!kwf_service(&reg,&p,memory,profile,&bad));
    bad=r; bad.rip++; C(!kwf_service(&reg,&p,memory,profile,&bad));
    bad=r; bad.rsp+=8; C(!kwf_service(&reg,&p,memory,profile,&bad));
    bad=r; bad.rsp=APP+8; C(!kwf_service(&reg,&p,memory,profile,&bad));
    C(kwf_service(&reg,&p,memory,profile,&r));
    return r.rax;
}
static void check_profile(void) {
    u16 result[64]={0};
    C(kwin_vm_write(vm,LOW,u"PATH",sizeof(u"PATH")));
    u64 required=call("GetEnvironmentVariableW",LOW,0,0);
    C(required==sizeof(u"%TEMP%\\Test")/2);
    C(call("GetEnvironmentVariableW",LOW,OUT,required)==required-1);
    C(call("ExpandEnvironmentStringsW",OUT,0,0)==sizeof(u"C:\\KamenOS\\Temp\\Test")/2);
    C(call("ExpandEnvironmentStringsW",OUT,LOW+120,64)==sizeof(u"C:\\KamenOS\\Temp\\Test")/2);
    C(call("SetEnvironmentVariableW",LOW,LOW+120,0));
    C(call("GetEnvironmentVariableW",LOW,OUT,64)==sizeof(u"C:\\KamenOS\\Temp\\Test")/2-1);
    C(kwin_vm_read(vm,result,OUT,sizeof(result)) && !memcmp(result,u"C:\\KamenOS\\Temp\\Test",sizeof(u"C:\\KamenOS\\Temp\\Test")));
    u64 e=call("GetEnvironmentStringsW",0,0,0);
    C(e && kwin_profile_live_copies(profile)==1);
    C(call("FreeEnvironmentStringsW",e,0,0) && !kwin_profile_live_copies(profile));
    C(call("SetEnvironmentVariableW",LOW,0,0));
    C(!call("GetEnvironmentVariableW",LOW,OUT,64) && call("GetLastError",0,0,0)==203);
    /* Match the browser wmain conversion shape: no terminator in the
     * source count, trailing function parameters on the Win64 user stack. */
    const u16 wide[]={0x0061,0x03b1,0xd83d,0xde0a};
    const u8 utf8[]={0x61,0xce,0xb1,0xf0,0x9f,0x98,0x8a};
    C(kwin_vm_write(vm,LOW,wide,sizeof wide));
    u64 stack[]={OUT,30,0,0};
    u64 sp=TOP-72;
    C(kwin_vm_write(vm,sp+40,stack,sizeof stack));
    struct regs r={.cs=0x23,.rsp=sp,.rax=KWF_ID_WideCharToMultiByte,
        .rip=kwin_invoke_address(KWF_ID_WideCharToMultiByte)+7,.rcx=65001,.rdx=0,.r8=LOW,.r9=4};
    struct regs bad=r;
    bad.rsp=TOP-40;
    C(!kwf_service(&reg,&p,memory,profile,&bad));
    bad=r; bad.rcx=1252;
    C(kwf_service(&reg,&p,memory,profile,&bad) && bad.rax==0 && call("GetLastError",0,0,0)==87);
    C(kwf_service(&reg,&p,memory,profile,&r) && r.rax==sizeof utf8);
    C(kwin_vm_read(vm,result,OUT,sizeof utf8) && !memcmp(result,utf8,sizeof utf8));
    stack[0]=LOW+144;
    C(kwin_vm_write(vm,sp+40,stack,sizeof stack));
    r=(struct regs){.cs=0x23,.rsp=sp,.rax=KWF_ID_MultiByteToWideChar,
        .rip=kwin_invoke_address(KWF_ID_MultiByteToWideChar)+7,.rcx=65001,.rdx=8,.r8=OUT,.r9=sizeof utf8};
    C(kwf_service(&reg,&p,memory,profile,&r) && r.rax==ARRAY_LEN(wide));
    C(kwin_vm_read(vm,result,LOW+144,sizeof wide) && !memcmp(result,wide,sizeof wide));
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    setup();
    /* RX permissions alone are not sufficient: the exact thunk bytes
       must be present for every supported service before route install. */
    C(kwin_vm_map(vm,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwf_enable(&reg,vm) && !reg.route);
    kwin_vm_destroy(vm);
    C(live==0);
    setup();
    C(kwin_invoke_map(vm));
    C(kwf_enable(&reg,vm) && reg.route && !kwf_enable(&reg,vm));
    C(!kwin_dll_link(&reg,&work));
    validate_names();
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,"MZ",2));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    static const char *const envp[]={"TEMP=C:\\KamenOS\\Temp","PATH=%TEMP%\\Test"};
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=1001,.tid=2002,
        .image_path="C:\\KamenOS\\Test.exe",.directory="C:\\KamenOS",
        .env=envp,.env_count=2
    };
    C(kwin_process_map(&p,vm,&req));
    profile=kwin_profile_open(&p,&req); C(profile);
    memory=kwin_memory_open(&p,2*PG); C(memory);
    C(kwin_vm_seal(vm) && kwin_process_ready(&p));
    C(call("GetCurrentDirectoryW",256,OUT,0)==10);
    u16 result[32]={0};
    C(kwin_vm_read(vm,result,OUT,22) && !memcmp(result,u"C:\\KamenOS",22));
    C(kwin_vm_write(vm,LOW,u"TEMP",10));
    C(call("GetEnvironmentVariableW",LOW,OUT,128)==15);
    C(kwin_vm_read(vm,result,OUT,32) && !memcmp(result,u"C:\\KamenOS\\Temp",32));
    u64 env=call("GetEnvironmentStringsW",0,0,0);
    C(env && kwin_vm_check(vm,env,2,RW));
    C(call("FreeEnvironmentStringsW",env,0,0)==1);
    C(!call("FreeEnvironmentStringsW",env,0,0));
    C(call("GetLastError",0,0,0)==87);
    C(call("GetProcessHeaps",1,OUT,0)==1);
    u64 heap=0;
    C(kwin_vm_read(vm,&heap,OUT,8) && heap && heap==call("GetProcessHeap",0,0,0));
    C(!call("HeapDestroy",heap,0,0));
    C(call("GetProcessHeaps",0,0,0)==1);
    C(call("GetTickCount64",0,0,0)==810);
    C(call("GetModuleHandleW",0,0,0)==APP);
    C(call("GetCurrentThreadId",0,0,0)==2002);
    struct regs fake={.rax=KWF_ID_HeapCreate,.cs=0x23,.rsp=TOP-40,
                      .rip=kwin_invoke_address(KWF_ID_HeapCreate)+7};
    C(!kwf_service(&reg,&p,memory,profile,&fake));
    check_profile();
    kwin_profile_close(profile);
    kwin_memory_close(memory);
    kwin_process_release(&p);
    kwin_vm_destroy(vm);
    C(!live);
    printf("Provider checks: PASS %u (real handlers on host VM, no image execution)\n",tests);
}
