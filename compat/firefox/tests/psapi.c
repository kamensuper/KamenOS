/* Host tests use the real KamenOS linker, VM, TEB and service gates. Mock
 * physical RAM/register access only. No PE is executed or called by tests. */
#include "kwin_ff_psapi.h"
#include "kwin_bind.h"
#include "../dll/kwin_dll_vm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"psapi.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x400000)
#define DLL UINT64_C(0x182000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16u*PG)
#define OUT (LOW+PG-4)
#define NEED (LOW+64)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define CUR UINT64_MAX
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
static struct kwin_dll_registry reg;
static struct kwin_link_workspace work;
static struct kwin_ff_psapi s;
static struct kwin_pe_plan exe,lib;
static u8 source[8192],app_image[131072],dll_image[131072];
static const char app[]="C:\\Launcher\\Client-Static.exe";
static const char kernel[]="R:\\Win64\\System32\\KERNEL32.dll";
static const char arith[]="C:\\Launcher\\ARith.dll";
static const struct pair { const char *dll,*name; unsigned image; } pairs[]={
#include <psapi_rows.inc>
};
static u64 builtin(void *ctx,const char *dll,const char *name,u16 ordinal) {
    (void)ctx;
    if (!name || ordinal || strcmp(dll,"kernel32.dll")) return 0;
    if (!strcmp(name,"ExitProcess")) return KWIN_BRIDGE_VA+KWIN_EXITPROCESS_OFF;
    if (!strcmp(name,"WriteFile")) return KWIN_BRIDGE_VA+KWIN_WRITEFILE_OFF;
    if (!strcmp(name,"GetStdHandle")) return KWIN_BRIDGE_VA+KWIN_GETSTD_OFF;
    return 0;
}
static size_t read_fixture(const char *file) {
    FILE *f=fopen(file,"rb");
    C(f);
    size_t n=fread(source,1,sizeof source,f);
    C(n && n<sizeof source && feof(f) && !fclose(f));
    return n;
}
static void setup(void) {
    C(!live);
    s=(struct kwin_ff_psapi){0};
    vm=kwin_vm_create();
    C(vm && kwin_vm_map(vm,KWIN_BRIDGE_VA,PG,RX,kwin_bridge_page,PG));
    size_t n=read_fixture("compat/dll/fixtures/client-static.exe");
    C(!kwin_pe_parse(source,n,&exe) && !kwin_pe_check_start(&exe,true));
    C(exe.image_base==APP && !kwin_pe_stage(source,n,&exe,APP,app_image,sizeof app_image));
    C(!kwin_dll_init(&reg,app,APP,exe.image_size,exe.entry_rva,builtin,NULL));
    C(!kwin_ff_psapi_open(&s,&reg,vm) && !s.owner);
    C(!kwin_dll_builtin(&reg,kernel,KWIN_BRIDGE_VA,3*PG));
    C(!kwin_ff_psapi_open(&s,&reg,vm) && !s.owner);
}
static void start(void) {
    setup();
    C(kwin_invoke_map(vm));
    C(kwin_ff_psapi_open(&s,&reg,vm) && s.owner==vm && s.registry==&reg);
    C(!kwin_ff_psapi_open(&s,&reg,vm));
    size_t n=read_fixture("compat/dll/fixtures/arith.dll");
    C(!kwin_dll_stage(&reg,arith,source,n,DLL,&lib,dll_image,sizeof dll_image));
    C(!kwin_dll_link(&reg,&work));
    C(!kwin_link_bind(&exe,app_image,exe.image_size,kwin_dll_resolve,&reg,&work));
    C(kwin_vm_map(vm,APP,exe.headers_size,KWIN_VM_R,app_image,exe.headers_size));
    for (u32 j=0;j<exe.section_count;j++) {
        const struct kwin_pe_section *a=exe.sections+j;
        u32 perms=KWIN_VM_R|(a->flags&KWIN_PE_X?KWIN_VM_X:0)|(a->flags&KWIN_PE_W?KWIN_VM_W:0);
        C(kwin_vm_map(vm,APP+a->rva,a->size,perms,app_image+a->rva,a->size));
    }
    C(kwin_dll_map(&reg,vm));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    /* Distinct registry order and load order catch an accidental sort. */
    const struct kwin_startup_module mod[]={
        {app,APP,exe.image_size,exe.entry_rva},{arith,DLL,lib.image_size,lib.entry_rva},
        {kernel,KWIN_BRIDGE_VA,3*PG,0}
    };
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=exe.image_size,
        .stack_limit=LOW,.stack_top=TOP,.pid=106,.tid=105,
        .image_path=app,.directory="C:\\Launcher",.modules=mod,.module_count=3
    };
    C(kwin_vm_sections_reserve(vm));
    C(kwin_process_map(&p,vm,&req));
    C(!kwin_process_ready(&p));
    C(kwin_vm_seal(vm) && kwin_process_ready(&p));
}
static void names(void) {
    unsigned totals[2]={0},hits[2]={0};
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair f=pairs[i];
        ++totals[f.image];
        u64 va=kwin_ff_psapi_import(&s,f.dll,f.name,0);
        if (va && !f.image) {
            C(!strcmp(f.dll,"kernel32.dll"));
            if (!strcmp(f.name,"QueryFullProcessImageNameW"))
                C(va==kwin_invoke_address(KFPS_QueryFullProcessImageNameW));
            else {
                C(!strcmp(f.name,"IsWow64Process"));
                C(va==kwin_invoke_address(KFPS_IsWow64Process));
            }
            ++hits[f.image];
        } else if (va) {
            C(!strcmp(f.dll,"api-ms-win-core-psapi-l1-1-0.dll"));
            C(!strcmp(f.name,"K32EnumProcessModules"));
            C(va==kwin_invoke_address(KFPS_K32EnumProcessModules));
            C(kwin_vm_check(vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(vm,va,1,KWIN_VM_W));
            ++hits[f.image];
        }
        C(!kwin_ff_psapi_import(&s,f.dll,f.name,1));
    }
    C(totals[0]==324 && totals[1]==235 && hits[0]==2 && hits[1]==1);
    C(kwin_ff_psapi_import(&s,"KERNEL32.dll","K32GetModuleInformation",0));
    C(!kwin_ff_psapi_import(&s,"KERNEL32.dll","K32GetModuleInformationA",0));
    C(!kwin_ff_psapi_import(&s,"api-ms-win-core-psapi-l1-1-1.dll","K32EnumProcessModules",0));
    C(!kwin_ff_psapi_import(&s,"api-ms-win-core-psapi-l1-1-0.dll","K32GetModuleInformation",0));
    C(!kwin_ff_psapi_import(&s,"api-ms-win-core-psapi-l1-1-0.dll","k32EnumProcessModules",0));
    C(!kwin_ff_psapi_import(&s,"psapi.dll","EnumProcessModules",0));
    C(!kwin_ff_psapi_import(&s,"kernel32.dll",NULL,0));
}
static struct regs frame(u32 op,u64 h,u64 b,u64 c,u64 d) {
    return (struct regs){.rax=op,.rcx=h,.rdx=b,.r8=c,.r9=d,
                         .rip=kwin_invoke_address(op)+7,.rsp=TOP-40,.cs=0x23};
}
static u64 call(u32 op,u64 h,u64 b,u64 c,u64 d) {
    struct regs r=frame(op,h,b,c,d);
    C(kwin_ff_psapi_call(&s,&p,&r));
    return r.rax;
}
static u32 error(void) {
    u32 e=0;
    C(kwin_process_read_error(&p,&e));
    return e;
}
static void negative_frames(void) {
    struct regs f=frame(KFPS_K32EnumProcessModules,CUR,OUT,24,NEED);
    struct regs r=f;
    r.cs=0x08; C(!kwin_ff_psapi_call(&s,&p,&r));
    r=f; ++r.rip; C(!kwin_ff_psapi_call(&s,&p,&r));
    r=f; --r.rsp; C(!kwin_ff_psapi_call(&s,&p,&r));
    r=f; r.rax|=UINT64_C(1)<<32; C(!kwin_ff_psapi_call(&s,&p,&r));
    r=f; r.rsp=TOP-8; C(!kwin_ff_psapi_call(&s,&p,&r));
    reg.linked=false; C(!kwin_ff_psapi_call(&s,&p,&f)); reg.linked=true;
    reg.failed=true; C(!kwin_ff_psapi_call(&s,&p,&f)); reg.failed=false;
    ++reg.modules[2].image_size; C(!kwin_ff_psapi_call(&s,&p,&f)); --reg.modules[2].image_size;
    reg.modules[2].path[0]='X'; C(!kwin_ff_psapi_call(&s,&p,&f)); reg.modules[2].path[0]='C';
    --p.layout.module_count; C(!kwin_ff_psapi_call(&s,&p,&f)); ++p.layout.module_count;
    kwin_vm *other=kwin_vm_create(); C(other);
    s.owner=other; C(!kwin_ff_psapi_call(&s,&p,&f)); s.owner=vm;
    kwin_vm_destroy(other);
}
static void enumeration(void) {
    const u32 op=KFPS_K32EnumProcessModules;
    const u64 expected[3]={APP,DLL,KWIN_BRIDGE_VA};
    u64 dst[5],guard[5]; memset(guard,0xcc,sizeof guard);
    u32 bytes=0;
    C(kwin_process_write_error(&p,0x23158));
    C(call(op,CUR,0,0,NEED)==1 && error()==0x23158);
    C(kwin_vm_read(vm,&bytes,NEED,4) && bytes==24);
    for (unsigned i=0;i<=36;i++) {
        C(kwin_vm_write(vm,OUT,guard,sizeof guard));
        C(call(op,CUR,OUT,(UINT64_C(0x9876)<<32)|i,NEED)==1 && error()==0x23158);
        C(kwin_vm_read(vm,&bytes,NEED,4) && bytes==24);
        C(kwin_vm_read(vm,dst,OUT,sizeof dst));
        for (u32 j=0;j<ARRAY_LEN(dst);j++)
            C(dst[j]==(j<3 && j<i/8?expected[j]:guard[j]));
    }
    C(kwin_vm_write(vm,OUT,guard,sizeof guard));
    C(!call(op,CUR,OUT,24,TOP-1) && error()==998);
    C(!call(op,CUR,OUT,24,0) && error()==998);
    C(!call(op,CUR,OUT,24,APP) && error()==998);
    C(!call(op,CUR,OUT,24,OUT+7) && error()==87);
    C(kwin_vm_read(vm,dst,OUT,sizeof dst) && !memcmp(dst,guard,sizeof dst));
    C(kwin_vm_write(vm,NEED,guard,4));
    C(!call(op,CUR,TOP-20,24,NEED) && error()==998);
    C(!call(op,CUR,APP,24,NEED) && error()==998);
    C(!call(op,CUR,UINT64_MAX-8,24,NEED) && error()==998);
    C(!call(op,CUR,0,24,NEED) && error()==998);
    C(!call(op,0,OUT,24,NEED) && error()==6);
    C(!call(op,UINT32_MAX,OUT,24,NEED) && error()==6);
    C(!call(op,UINT64_C(0x5d000004),OUT,24,NEED) && error()==6);
    C(!call(op,DLL,OUT,24,NEED) && error()==6);
    C(kwin_vm_read(vm,&bytes,NEED,4) && bytes==0xcccccccc);
    /* User-writable PEB and LDR records must not affect host validation. */
    C(kwin_vm_write(vm,p.layout.ldr+0x58+0x30,guard,8));
    C(kwin_vm_write(vm,p.layout.peb+0x18,guard,8));
    C(call(op,CUR,OUT,UINT32_MAX,NEED)==1);
    C(kwin_vm_read(vm,dst,OUT,sizeof dst) && !memcmp(dst,expected,sizeof expected));
}
static void text(u32 op,u64 module,const char *value) {
    const unsigned length=(unsigned)strlen(value);
    u16 out[300],guard[300]; memset(guard,0xcc,sizeof guard);
    for (u32 cap=1;cap<=length+2;cap++) {
        C(kwin_vm_write(vm,OUT,guard,sizeof guard));
        u32 n=cap>length?length:cap-1;
        C(call(op,CUR,module,OUT,cap)==n);
        C(kwin_vm_read(vm,out,OUT,sizeof out));
        for (u32 j=0;j<n;j++) C(out[j]==(u8)value[j]);
        C(!out[n] && out[n+1]==0xcccc);
    }
    C(!call(op,CUR,module,OUT,0) && error()==122);
    C(!call(op,CUR,module,APP,300) && error()==998);
    C(!call(op,CUR,module,TOP-2,300) && error()==998);
    C(!call(op,CUR,DLL+1,OUT,300) && error()==6);
}
static void info(void) {
    const u32 op=KFPS_K32GetModuleInformation;
    const u64 bases[]={APP,DLL,KWIN_BRIDGE_VA};
    const u64 sizes[]={exe.image_size,lib.image_size,3*PG};
    const u64 entries[]={APP+exe.entry_rva,0,0};
    u64 out[4],guard[4]; memset(guard,0xcc,sizeof guard);
    C(kwin_vm_write(vm,OUT,guard,sizeof guard));
    C(!call(op,CUR,DLL,OUT,23) && error()==122);
    C(!call(op,CUR,0,OUT,24) && error()==6);
    C(!call(op,CUR,DLL+1,OUT,24) && error()==6);
    C(!call(op,CUR,DLL,APP,24) && error()==998);
    C(!call(op,CUR,DLL,TOP-23,24) && error()==998);
    C(kwin_vm_read(vm,out,OUT,sizeof out) && !memcmp(out,guard,sizeof out));
    for (u32 i=0;i<3;i++) {
        C(call(op,CUR,bases[i],OUT,24)==1);
        C(kwin_vm_read(vm,out,OUT,sizeof out));
        C(out[0]==bases[i] && out[1]==sizes[i] && out[2]==entries[i] && out[3]==guard[3]);
    }
}
static void self_query(void) {
    const u32 query=KFPS_QueryFullProcessImageNameW, wow=KFPS_IsWow64Process;
    u16 out[300],guard[300]; memset(guard,0xcc,sizeof guard);
    const char *names[]={app,"\\??\\C:\\Launcher\\Client-Static.exe"};
    for (u32 flag=0;flag<2;flag++) {
        const char *expected=names[flag];
        u32 n=(u32)strlen(expected),cap=0;
        C(kwin_vm_write(vm,OUT,guard,sizeof guard));
        C(kwin_vm_write(vm,NEED,&n,4));
        C(!call(query,CUR,flag,OUT,NEED) && error()==122);
        C(kwin_vm_read(vm,&cap,NEED,4) && cap==n);
        C(kwin_vm_read(vm,out,OUT,sizeof out) && !memcmp(out,guard,sizeof out));
        cap=n+1u;
        C(kwin_vm_write(vm,NEED,&cap,4));
        C(!call(query,CUR,flag,TOP-2,NEED) && error()==998);
        C(!call(query,CUR,flag,APP,NEED) && error()==998);
        C(!call(query,CUR,flag,NEED-1,NEED) && error()==87);
        C(!call(query,CUR,flag,OUT,APP) && error()==998);
        C(!call(query,CUR,flag,OUT,0) && error()==998);
        C(!call(query,0,flag,OUT,NEED) && error()==6);
        C(!call(query,CUR,2,OUT,NEED) && error()==87);
        C(kwin_vm_read(vm,&cap,NEED,4) && cap==n+1u);
        C(kwin_vm_read(vm,out,OUT,sizeof out) && !memcmp(out,guard,sizeof out));
        C(kwin_process_write_error(&p,0x32af));
        C(call(query,CUR,(UINT64_C(0x4567)<<32)|flag,OUT,NEED)==1 && error()==0x32af);
        C(kwin_vm_read(vm,&cap,NEED,4) && cap==n);
        C(kwin_vm_read(vm,out,OUT,sizeof out));
        for (u32 i=0;i<n;i++) C(out[i]==(u8)expected[i]);
        C(!out[n] && out[n+1]==0xcccc);
    }
    C(kwin_vm_write(vm,OUT,guard,sizeof guard));
    C(!call(wow,UINT32_MAX,OUT,0,0) && error()==6);
    C(!call(wow,CUR,APP,0,0) && error()==998);
    C(!call(wow,CUR,TOP-3,0,0) && error()==998);
    C(kwin_vm_read(vm,out,OUT,sizeof out) && !memcmp(out,guard,sizeof out));
    C(call(wow,CUR,OUT,0,0)==1);
    C(kwin_vm_read(vm,out,OUT,sizeof out) && !out[0] && !out[1] && out[2]==0xcccc);
}
static void aliases(void) {
    const u64 one=KWIN_VM_SEC_BASE+PG-6, two=one+KWIN_VM_SEC_BYTES;
    const u32 enumop=KFPS_K32EnumProcessModules, query=KFPS_QueryFullProcessImageNameW;
    C(kwin_vm_section_init(vm,0,2,true));
    C(kwin_vm_section_bind(vm,0,0,0,2,RW));
    C(kwin_vm_section_bind(vm,1,0,0,2,RW));
    u8 before[120],after[120]; memset(before,0x88,sizeof before);
    C(kwin_vm_write(vm,one,before,sizeof before));
    C(!call(enumop,CUR,one,24,two+7) && error()==87);
    C(kwin_vm_read(vm,after,two,sizeof after) && !memcmp(before,after,sizeof after));
    C(call(enumop,CUR,one,24,two+24)==1);
    C(kwin_vm_read(vm,after,two,sizeof after) && after[24]==24 && after[25]==0 && after[28]==0x88);
    u32 cap=260;
    memcpy(before+35,&cap,4);
    C(kwin_vm_write(vm,two,before,sizeof before));
    C(!call(query,CUR,0,one,two+35) && error()==87);
    C(kwin_vm_read(vm,after,one,sizeof after) && !memcmp(before,after,sizeof after));
    C(kwin_vm_write(vm,two+100,&cap,4));
    C(call(query,CUR,1,one,two+100)==1);
    C(kwin_vm_read(vm,&cap,two+100,4) && cap==4u+strlen(app));
    C(kwin_vm_section_unbind(vm,0) && kwin_vm_section_unbind(vm,1));
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    setup();
    C(kwin_vm_map(vm,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_ff_psapi_open(&s,&reg,vm) && !s.owner);
    kwin_vm_destroy(vm);
    start();
    names(); negative_frames(); enumeration(); info(); self_query(); aliases();
    text(KFPS_K32GetModuleFileNameExW,0,app);
    text(KFPS_K32GetModuleFileNameExW,DLL,arith);
    text(KFPS_K32GetModuleFileNameExW,KWIN_BRIDGE_VA,kernel);
    text(KFPS_K32GetModuleBaseNameW,0,"Client-Static.exe");
    text(KFPS_K32GetModuleBaseNameW,DLL,"ARith.dll");
    text(KFPS_K32GetModuleBaseNameW,KWIN_BRIDGE_VA,"KERNEL32.dll");
    kwin_process_release(&p);
    kwin_vm_destroy(vm);
    C(!live);
    printf("PSAPI: %u checks, 2 EXE + 1 mozglue imports, no PE execution\n",tests);
}
