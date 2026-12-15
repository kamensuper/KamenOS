/* Per-process directory contract and real service-frame tests. Mock only
 * hardware RAM, page-table register state and the kernel allocator. */
#include "compat/firefox/kwin_ff_directories.h"
#include "kwin_invoke.h"
#include "kwin_bind.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uchar.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"directories.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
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
static struct kwin_ff_directories d;
static const struct pair { const char *dll, *name; bool admitted; unsigned image; } pairs[]={
#include <directory_rows.inc>
};
#define SET_ENV 0x214
static const char app[]="D:\\Apps\\Test.exe";
static const char kernel[]="R:\\KamenOS\\Win64\\SystEm32\\KERNEL32.dll";
static const char bad_kernel[]="D:\\Apps\\kernel32.dll";
static u64 builtin(void *ctx,const char *dll,const char *name,u16 ordinal) {
    return kwin_ff_directories_import(ctx,dll,name,ordinal);
}
static void setup(const char *host) {
    C(!live);
    d=(struct kwin_ff_directories){0};
    vm=kwin_vm_create();
    C(vm && kwin_vm_map(vm,KWIN_BRIDGE_VA,PG,RX,NULL,0));
    C(!kwin_dll_init(&reg,app,APP,2*PG,PG,builtin,&d));
    C(!kwin_ff_directories_open(&d,&reg,vm) && !d.owner);
    C(!kwin_dll_builtin(&reg,host,KWIN_BRIDGE_VA,3*PG));
    C(!kwin_ff_directories_open(&d,&reg,vm) && !d.owner);
    C(!kwin_ff_directories_import(&d,"kernel32.dll","GetTempPathW",0));
}
static void start(const char *host) {
    setup(host);
    C(kwin_invoke_map(vm));
    C(kwin_ff_directories_open(&d,&reg,vm) && d.owner==vm);
    C(!kwin_ff_directories_open(&d,&reg,vm));
    C(!kwin_dll_link(&reg,&work));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,"MZ",2));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_module mod[]={{app,APP,2*PG,PG},{host,KWIN_BRIDGE_VA,3*PG,0}};
    static const char *const envp[]={"USERPROFILE=D:\\Home\\Tester","TEMP=F:\\Temp","TMP=G:\\Local\\Temp"};
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=106,.tid=105,
        .image_path=app,.directory="D:\\Apps\\Test",
        .env=envp,.env_count=3,.modules=mod,.module_count=2
    };
    C(kwin_process_map(&p,vm,&req));
    profile=kwin_profile_open(&p,&req);
    C(profile && kwin_vm_seal(vm) && kwin_process_ready(&p));
}
static void release(void) {
    kwin_profile_close(profile);
    kwin_process_release(&p);
    kwin_vm_destroy(vm);
    C(!live);
}
static void check_names(void) {
    unsigned totals[2]={0},hits[2]={0};
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair pair=pairs[i];
        ++totals[pair.image];
        u64 va=kwin_dll_resolve(&reg,pair.dll,pair.name,0);
        C(!!va==pair.admitted);
        C(!kwin_dll_resolve(&reg,pair.dll,pair.name,1));
        if (va) {
            C(kwin_vm_check(vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(vm,va,1,KWIN_VM_W));
            C(va==kwin_ff_directories_import(&d,"kernel32.dll",pair.name,0));
            ++hits[pair.image];
        }
    }
    C(totals[0]==324 && totals[1]==235 && hits[0]==3 && !hits[1]);
    C(!kwin_dll_resolve(&reg,"kernel32.dll","GetTempPathA",0));
    C(!kwin_dll_resolve(&reg,"kernel32.dll","GetTempPath2W",0));
    C(!kwin_dll_resolve(&reg,"kernel32.dll","GetWindowsdirectoryW",0));
    C(!kwin_dll_resolve(&reg,"api-ms-win-core-file-l1-1-0.dll","GetTempPathW",0));
    C(!kwin_ff_directories_import(&d,"kernel32.dll",NULL,0));
    printf("Pinned direct directory imports: %u/%u launcher, %u/%u mozglue.\n",
           hits[0],totals[0],hits[1],totals[1]);
}
static struct regs frame(u32 op,u64 output,u32 count) {
    return (struct regs){.rax=op,.rcx=op==KFD_GetTempPathW?count:output,
                         .rdx=op==KFD_GetTempPathW?output:count,
                         .rip=kwin_invoke_address(op)+7,.rsp=TOP-40,.cs=0x23};
}
static u64 call(u32 op,u64 output,u32 count) {
    struct regs r=frame(op,output,count);
    C(kwin_ff_directories_call(&d,&p,profile,&r));
    return r.rax;
}
static u32 error(void) {
    u32 e=0;
    C(kwin_process_read_error(&p,&e));
    return e;
}
static u32 units(const char16_t *s) {
    u32 count=0;
    while (s[count]) ++count;
    return count;
}
static void set(const char16_t *key,const char16_t *value) {
    C(kwin_vm_write(vm,LOW,key,2*(units(key)+1)));
    if (value) C(kwin_vm_write(vm,LOW+128,value,2*(units(value)+1)));
    struct regs r={.rax=SET_ENV,.rcx=LOW,.rdx=value?LOW+128:0,
                   .rip=kwin_invoke_address(SET_ENV)+7,.rsp=TOP-40,.cs=0x23};
    C(kwin_profile_call(profile,&r) && r.rax==1);
}
static void expect(u32 op,const char16_t *expected) {
    u32 n=units(expected);
    C(n<=KWIN_DLL_MAX_PATH);
    u16 out[KWIN_DLL_MAX_PATH+2],guard[KWIN_DLL_MAX_PATH+2];
    memset(guard,0xcc,sizeof guard);
    C(kwin_process_write_error(&p,0x1badc0de));
    C(call(op,0,0)==n+1);
    C(kwin_vm_write(vm,OUT,guard,sizeof guard));
    for (u32 cap=1;cap<=n;cap++) {
        C(call(op,OUT,cap)==n+1);
        C(kwin_vm_read(vm,out,OUT,sizeof out) && !memcmp(out,guard,sizeof out));
    }
    C(call(op,OUT,n+1)==n && error()==0x1badc0de);
    C(kwin_vm_read(vm,out,OUT,sizeof out));
    C(!memcmp(out,expected,(n+1)*2) && out[n+1]==0xcccc);
    C(!call(op,APP+PG,n+1) && error()==998);
    C(!call(op,TOP-2,n+1) && error()==998);
    C(!call(op,UINT64_MAX-8,n+1) && error()==998);
}
static void negative_frames(void) {
    struct regs r=frame(KFD_GetTempPathW,OUT,100),b=r;
    b.cs=8;
    C(!kwin_ff_directories_call(&d,&p,profile,&b));
    b=r; b.rsp+=8;
    C(!kwin_ff_directories_call(&d,&p,profile,&b));
    b=r; b.rip++;
    C(!kwin_ff_directories_call(&d,&p,profile,&b));
    b=r; b.rax|=UINT64_C(1)<<32;
    C(!kwin_ff_directories_call(&d,&p,profile,&b));
    b=frame(0x214,OUT,100);
    C(!kwin_ff_directories_call(&d,&p,profile,&b));
    struct kwin_process other=p;
    C(!kwin_ff_directories_call(&d,&other,profile,&r));
    C(!kwin_ff_directories_call(&d,&p,NULL,&r));
    C(!kwin_ff_directories_call(NULL,&p,profile,&r));
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    setup(kernel);
    C(kwin_vm_map(vm,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_ff_directories_open(&d,&reg,vm) && !d.owner);
    kwin_vm_destroy(vm);
    setup(bad_kernel);
    C(kwin_invoke_map(vm));
    C(!kwin_ff_directories_open(&d,&reg,vm) && !d.owner);
    kwin_vm_destroy(vm);
    start(kernel);
    check_names();
    negative_frames();
    expect(KFD_GetWindowsDirectoryW,u"R:\\KamenOS\\Win64");
    expect(KFD_GetSystemDirectoryW,u"R:\\KamenOS\\Win64\\SystEm32");
    expect(KFD_GetTempPathW,u"G:\\Local\\Temp\\");
    /* A guest can edit its own environment mirror; that does not change
       the authoritative process state or affect other service outputs. */
    C(kwin_vm_write(vm,KWIN_PROFILE_BASE,u"TMP=Z:\\Fake",sizeof(u"TMP=Z:\\Fake")));
    expect(KFD_GetTempPathW,u"G:\\Local\\Temp\\");
    set(u"tmp",NULL);
    expect(KFD_GetTempPathW,u"F:\\Temp\\");
    set(u"Temp",u"");
    expect(KFD_GetTempPathW,u"D:\\Home\\Tester\\");
    set(u"UserProfile",NULL);
    expect(KFD_GetTempPathW,u"R:\\KamenOS\\Win64\\");
    set(u"TMP",u".\\build/../obj");
    expect(KFD_GetTempPathW,u"D:\\Apps\\Test\\obj\\");
    set(u"TMP",u"\\Cache");
    expect(KFD_GetTempPathW,u"D:\\Cache\\");
    set(u"TMP",u"F:/\u03b1/\U0001f60a//");
    expect(KFD_GetTempPathW,u"F:\\\u03b1\\\U0001f60a\\");
    set(u"TMP",u"Z:\\");
    expect(KFD_GetTempPathW,u"Z:\\");
    const char16_t *bad[]={u"\\\\?\\C:\\Temp",u"\\\\server\\share",u"C:Temp",u"Z:\\..",u"bad*name"};
    for (u32 j=0;j<ARRAY_LEN(bad);j++) {
        set(u"TMP",bad[j]);
        C(!call(KFD_GetTempPathW,OUT,260) && error()==161);
    }
    char16_t limit[264]={0};
    limit[0]='C'; limit[1]=':'; limit[2]='\\';
    for (unsigned j=3;j<259;j++) limit[j]=j==100?'\\':'x';
    set(u"TMP",limit);
    limit[259]='\\';
    expect(KFD_GetTempPathW,limit);
    limit[259]='y';
    set(u"TMP",limit);
    C(!call(KFD_GetTempPathW,OUT,260) && error()==206);
    release();
    start("Z:\\System32\\kernel32.dll");
    expect(KFD_GetWindowsDirectoryW,u"Z:\\");
    expect(KFD_GetSystemDirectoryW,u"Z:\\System32");
    release();
    printf("Directory checks: PASS %u (real handlers, no PE execution)\n",tests);
}
