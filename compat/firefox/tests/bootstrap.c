/* Host tests use the real KamenOS linker, VM, TEB and service gates. Mock
 * physical RAM/register access only. No PE is executed or called by tests. */
#include "kwin_ff_bootstrap.h"
#include "kwin_bind.h"
#include "../dll/kwin_dll_vm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"bootstrap.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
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
static struct kwin_memory *memory;
u64 tsc_hz=2000000000;
int tz_offset_min;
static u64 ticks=1234567;
u64 time_us(void) { return ticks; }
u64 time_ms(void) { return ticks/1000; }
u64 clock_epoch_at(u64 ms) { return 1700000000+ms/1000; }
static struct kwin_process p;
static struct kwin_dll_registry reg;
static struct kwin_link_workspace work;
static struct kwin_ff_boot s;
static struct kwin_pe_plan exe,lib;
static u8 source[8192],app_image[131072],dll_image[131072];
static const char app[]="C:\\Launcher\\Client-Static.exe";
static const char kernel[]="R:\\Win64\\System32\\KERNEL32.dll";
static const char arith[]="C:\\Launcher\\ARith.dll";
static const struct pair { const char *dll,*name; unsigned image,expected; } pairs[]={
#include <boot_rows.inc>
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
    s=(struct kwin_ff_boot){0};
    vm=kwin_vm_create();
    C(vm && kwin_vm_map(vm,KWIN_BRIDGE_VA,PG,RX,kwin_bridge_page,PG));
    size_t n=read_fixture("compat/dll/fixtures/client-static.exe");
    C(!kwin_pe_parse(source,n,&exe) && !kwin_pe_check_start(&exe,true));
    C(exe.image_base==APP && !kwin_pe_stage(source,n,&exe,APP,app_image,sizeof app_image));
    C(!kwin_dll_init(&reg,app,APP,exe.image_size,exe.entry_rva,builtin,NULL));
    C(!kwin_ff_boot_enable(&s,vm) && !s.owner);
    C(!kwin_dll_builtin(&reg,kernel,KWIN_BRIDGE_VA,3*PG));
    C(!kwin_ff_boot_enable(&s,vm) && !s.owner);
}
static void start(void) {
    setup();
    C(kwin_invoke_map(vm));
    C(kwin_ff_boot_enable(&s,vm) && s.owner==vm);
    C(!kwin_ff_boot_enable(&s,vm));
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
    memory=kwin_memory_open(&p,exe.image_size);
    C(memory && !kwin_process_ready(&p));
    C(kwin_vm_seal(vm) && kwin_process_ready(&p));
}
static void names(void) {
    unsigned hits[5]={0},total=0;
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair *f=&pairs[i];
        u64 va=kwin_ff_boot_import(&s,f->dll,f->name,0);
        C(va==kwin_invoke_address(f->expected));
        C(!kwin_ff_boot_import(&s,f->dll,f->name,1));
        if (va) { hits[f->image]++; ++total; }
    }
    C(total==40 && hits[0]==16 && hits[1]==10 && hits[2]==8 && hits[3]==4 && hits[4]==2);
    C(!kwin_ff_boot_import(&s,"kernel32.dll","NtReadVirtualMemory",0));
    C(!kwin_ff_boot_import(&s,"api-ms-win-core-sysinfo-l1-2-0.dll","GetSystemInfo",0));
    C(!kwin_ff_boot_import(&s,"ntdll.dll","ntQueryVirtualMemory",0));
    C(!kwin_ff_boot_import(&s,"kernel32.dll",NULL,0));
    C(!kwin_ff_boot_import(&s,NULL,"GetSystemInfo",0));
}
static struct regs frame(u64 op,u64 a,u64 b,u64 c,u64 d,u64 e,u64 f) {
    struct regs r={.rax=op,.rcx=a,.rdx=b,.r8=c,.r9=d,
                   .rip=kwin_invoke_address((u32)op)+7,.rsp=TOP-72,.cs=0x23};
    C(kwin_vm_write(vm,r.rsp+40,&e,8) && kwin_vm_write(vm,r.rsp+48,&f,8));
    return r;
}
static u64 call(u64 op,u64 a,u64 b,u64 c,u64 d,u64 e,u64 f) {
    struct regs r=frame(op,a,b,c,d,e,f);
    C(kwin_ff_boot_call(&s,&p,memory,&r));
    return r.rax;
}
#define ONE(name,a) call(KFB_##name,a,0,0,0,0,0)
#define TWO(name,a,b) call(KFB_##name,a,b,0,0,0,0)
#define NTQ(a,b,c,d,e,f) call(KFB_NtQueryVirtualMemory,a,b,c,d,e,f)
#define READ(h,x,y,z,n) call(KFB_ReadProcessMemory,h,x,y,z,n,0)
#define NTREAD(h,x,y,z,n) call(KFB_NtReadVirtualMemory,h,x,y,z,n,0)
static u32 error_code(void) {
    u32 e=0;
    C(kwin_process_read_error(&p,&e));
    return e;
}
static u64 get(u64 addr) {
    u64 v;
    C(kwin_vm_read(vm,&v,addr,8));
    return v;
}
static void put(u64 addr,u64 value) { C(kwin_vm_write(vm,addr,&value,8)); }
static void gates(void) {
    struct regs good=frame(KFB_NtQueryVirtualMemory,CUR,APP,0,OUT,48,NEED);
    struct regs r=good;
    r.cs=0x08; C(!kwin_ff_boot_call(&s,&p,memory,&r));
    r=good; r.rip++; C(!kwin_ff_boot_call(&s,&p,memory,&r));
    r=good; r.rsp--; C(!kwin_ff_boot_call(&s,&p,memory,&r));
    r=good; r.rax|=UINT64_C(1)<<32; C(!kwin_ff_boot_call(&s,&p,memory,&r));
    r=good; r.rsp=TOP-40; C(!kwin_ff_boot_call(&s,&p,memory,&r));
    struct kwin_process foreign=p;
    C(!kwin_ff_boot_call(&s,&foreign,memory,&good));
    C(!kwin_ff_boot_call(&s,&p,NULL,&good));
    C(!kwin_ff_boot_op(KFB_NtQueryVirtualMemory-1));
    C(!kwin_ff_boot_op(KFB_FlushInstructionCache+1));
}
static void memory_tests(void) {
    struct kwin_memory_basic info;
    C(kwin_process_write_error(&p,0x55));
    put(OUT,0x112233); put(NEED,0x1234);
    C(NTQ(1,APP,0,OUT,48,NEED)==0xc0000008u);
    C(NTQ(CUR,APP,4,OUT,48,NEED)==0xc0000003u);
    C(NTQ(CUR,KWIN_VM_END,0,OUT,48,NEED)==0xc000000du);
    C(NTQ(CUR,APP,0,OUT,47,NEED)==0xc0000004u);
    C(NTQ(CUR,APP,0,OUT,48,OUT+40)==0xc000000du);
    C(NTQ(CUR,APP,0,APP,48,NEED)==0xc0000005u);
    C(NTQ(CUR,APP,0,OUT,48,TOP-4)==0xc0000005u);
    C(get(OUT)==0x112233 && get(NEED)==0x1234 && error_code()==0x55);
    C(!NTQ(CUR,APP+exe.entry_rva,0,OUT,48,NEED));
    C(get(NEED)==48 && kwin_vm_read(vm,&info,OUT,48));
    C(info.allocation==APP && info.type==0x1000000 && info.protect==0x20);
    C(!NTQ(CUR,DLL+1,0,OUT,48,0) && kwin_vm_read(vm,&info,OUT,48));
    C(info.allocation==DLL && info.type==0x1000000 && info.protect==2);
    /* Even a scribbled guest LDR record is never an authority. */
    put(p.layout.ldr+0x58+0x120+0x30,LOW);
    C(TWO(RtlPcToFileHeader,DLL+5,NEED)==DLL && get(NEED)==DLL);
    C(TWO(RtlPcToFileHeader,APP+15,NEED)==APP && get(NEED)==APP);
    C(!TWO(RtlPcToFileHeader,LOW,NEED) && !get(NEED));
    C(!TWO(RtlPcToFileHeader,UINT64_MAX,NEED) && !get(NEED));
    C(!NTQ(CUR,0,0,OUT,48,0) && kwin_vm_read(vm,&info,OUT,48) && info.state==0x10000);
    C(error_code()==0x55);
    C(!call(KFB_VirtualAllocEx,0,0,PG,0x3000,4,0) && error_code()==6);
    C(!call(KFB_VirtualAllocEx,CUR,0,PG,0x3000,0x40,0) && error_code()==87);
    u64 v=call(KFB_VirtualAllocEx,CUR,0,3*PG,0x2000,4,0);
    C(v==KWIN_MEMORY_VA && !NTQ(CUR,v+12,0,OUT,48,NEED));
    C(kwin_vm_read(vm,&info,OUT,48) && info.state==0x2000 && info.region==3*PG);
    C(call(KFB_VirtualAllocEx,CUR,v,2*PG,0x1000,4,0)==v);
    C(!NTQ(CUR,v+2,0,OUT,48,NEED) && kwin_vm_read(vm,&info,OUT,48));
    C(info.state==0x1000 && info.protect==4 && info.type==0x20000 && info.region==2*PG);
    C(kwin_vm_check(vm,v,2*PG,RW) && !kwin_vm_check(vm,v,1,KWIN_VM_X));
    C(call(KFB_VirtualProtectEx,CUR,v,PG,2,NEED,0)==1 && (u32)get(NEED)==4);
    C(!kwin_vm_check(vm,v,1,KWIN_VM_W) && !kwin_vm_check(vm,v,1,KWIN_VM_X));
    C(!call(KFB_VirtualProtectEx,CUR,v,PG,0x20,NEED,0) && error_code()==87);
    C(!call(KFB_VirtualProtectEx,CUR,APP,PG,4,NEED,0) && error_code()==487);
    C(call(KFB_VirtualFreeEx,CUR,v,0,0x8000,0,0)==1 && !kwin_vm_check(vm,v,1,KWIN_VM_R));
}
static void copies(void) {
    C(kwin_process_write_error(&p,0x788));
    C(NTREAD(CUR,APP,OUT,512,NEED)==0 && get(NEED)==512 && get(OUT)==get(APP));
    C(NTREAD(0,APP,OUT,8,NEED)==0xc0000008u);
    C(NTREAD(CUR,APP,APP,8,NEED)==0x8000000du);
    C(NTREAD(CUR,APP,OUT,16,OUT+8)==0xc000000du);
    C(NTREAD(CUR,APP,OUT,16,TOP)==0xc0000005u);
    C(NTREAD(CUR,0,0,0,NEED)==0 && !get(NEED));
    C(NTREAD(CUR,UINT64_MAX,OUT,16,0)==0x8000000du && error_code()==0x788);
    put(OUT,0x55); put(NEED,0x66);
    C(!READ(CUR,TOP-4,OUT,8,NEED) && error_code()==299 && get(OUT)==0x55 && get(NEED)==0x66);
    C(!READ(CUR,APP,OUT,UINT64_MAX,0) && error_code()==299);
    C(!READ(1,APP,OUT,8,0) && error_code()==6);
    C(READ(CUR,APP,OUT,25,0)==1 && get(OUT)==get(APP));
    C(READ(CUR,OUT,OUT+1,25,NEED)==1 && get(OUT+1)==get(APP) && get(NEED)==25);
    C(!TWO(IsBadReadPtr,APP,12) && TWO(IsBadReadPtr,TOP-4,8) && !TWO(IsBadReadPtr,0,0));
    const u64 one=KWIN_VM_SEC_BASE,two=one+KWIN_VM_SEC_BYTES;
    C(kwin_vm_section_init(vm,0,2,true));
    C(kwin_vm_section_bind(vm,0,0,0,2,RW) && kwin_vm_section_bind(vm,1,0,0,2,RW));
    C(!NTQ(CUR,one,0,OUT,48,NEED));
    struct kwin_memory_basic info;
    C(kwin_vm_read(vm,&info,OUT,48) && info.type==0x40000 && info.allocation==one);
    put(one,0x1122334455667788);
    C(NTQ(CUR,APP,0,one,48,two+41)==0xc000000du);
    C(NTREAD(CUR,APP,one,16,two+8)==0xc000000du);
    C(NTREAD(CUR,one,two+1,8,NEED)==0 && get(one+1)==0x1122334455667788);
    C(kwin_vm_section_unbind(vm,0) && kwin_vm_section_unbind(vm,1));
}
static void lists(void) {
    u64 h=LOW+80,x=h+32,y=x+16;
    put(h,UINT64_MAX); put(h+8,UINT64_MAX);
    C(!ONE(InitializeSListHead,h) && !get(h) && !get(h+8));
    C(!TWO(InterlockedPushEntrySList,h,x) && !get(x) && get(h+8)==x && get(h)==0x10001);
    C(TWO(InterlockedPushEntrySList,h,y)==x && get(y)==x && get(h+8)==y && get(h)==0x20002);
    C(ONE(InterlockedFlushSList,h)==y && !get(h+8) && get(h)==0x30000 && get(y)==x);
    C(!ONE(InterlockedFlushSList,h));
    struct regs r=frame(KFB_InterlockedPushEntrySList,h,h,0,0,0,0);
    C(!kwin_ff_boot_call(&s,&p,memory,&r));
    r=frame(KFB_InitializeSListHead,h+8,0,0,0,0,0);
    C(!kwin_ff_boot_call(&s,&p,memory,&r));
    r=frame(KFB_InterlockedPushEntrySList,h,APP,0,0,0,0);
    C(!kwin_ff_boot_call(&s,&p,memory,&r) && !get(h+8));
}
static void misc(void) {
    C(!ONE(GetSystemInfo,OUT) && !ONE(GetNativeSystemInfo,OUT+128));
    for (u64 j=0;j<48;j+=8) C(get(OUT+j)==get(OUT+128+j));
    C((u32)get(OUT)==9 && get(OUT)>>32==PG && get(OUT+8)==KWIN_VM_LOW);
    C(get(OUT+16)==KWIN_VM_END-1 && get(OUT+24)==1 && (u32)get(OUT+32)==1);
    C(get(OUT+32)>>32==8664 && (u32)get(OUT+40)==65536 && get(OUT+40)>>32);
    C(!ONE(GetCurrentProcessorNumber,0) && !ONE(FlushProcessWriteBuffers,0));
    C(ONE(FlushInstructionCache,CUR)==1 && !ONE(FlushInstructionCache,0) && error_code()==6);
    C(!call(KFB_FlushInstructionCache,CUR,TOP,12,0,0,0) && error_code()==998);
    C(TWO(GetCurrentPackageFullName,NEED,0)==15700 && TWO(GetCurrentPackageFullName,0,0)==87);
    C(ONE(RtlNtStatusToDosError,0xc0000008)==6 && ONE(RtlNtStatusToDosError,0xc0000022)==5);
    C(ONE(RtlNtStatusToDosError,0xc0000005)==998 && ONE(RtlNtStatusToDosError,0xc007007b)==123);
    C(ONE(RtlNtStatusToDosError,0xc0009999)==317 && ONE(RtlNtStatusToDosError,0)==0);
    C(ONE(QueryUnbiasedInterruptTime,OUT)==1 && get(OUT)==ticks*10);
    ++ticks;
    C(!ONE(QueryUnbiasedInterruptTimePrecise,OUT) && get(OUT)==ticks*10);
    C(!ONE(QueryUnbiasedInterruptTime,APP) && error_code()==998);
    C(ONE(RtlQueryPerformanceCounter,OUT) && get(OUT));
    const u64 before=get(OUT);
    C(ONE(RtlQueryPerformanceCounter,OUT) && get(OUT)>=before);
    C(!ONE(GetSystemTimePreciseAsFileTime,OUT) &&
      get(OUT)==UINT64_C(116444736000000000)+UINT64_C(17000000000000000)+ticks*10);
    struct regs alloc={.rax=0x284,.rcx=KWIN_HEAP_VA,.r8=32};
    C(kwin_memory_call(memory,&alloc) && alloc.rax);
    C(!ONE(LocalFree,alloc.rax) && ONE(LocalFree,alloc.rax)==alloc.rax);
    C(!ONE(LocalFree,0));
    struct regs r=frame(KFB_EncodePointer,APP,0,0,0,0,0);
    bool encoded=kwin_ff_boot_call(&s,&p,memory,&r);
#ifdef KWIN_GUARD_DENY_RDRAND
    C(!encoded && !s.key);
#else
    u32 a,b,c,d;
    __asm__ volatile ("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1),"c"(0));
    if (c&(1u<<30)) C(encoded);
#endif
    if (encoded) {
        C(s.key && r.rax!=APP && ONE(DecodePointer,r.rax)==APP);
        const u64 words[]={0,UINT64_MAX,1,0x12345678,APP,DLL,UINT64_C(0x9fe12831587)};
        for (u32 i=0;i<ARRAY_LEN(words);++i) {
            u64 code=ONE(EncodePointer,words[i]);
            C(ONE(DecodePointer,code)==words[i] && code==ONE(EncodePointer,words[i]));
        }
    }
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    setup();
    C(kwin_vm_map(vm,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_ff_boot_enable(&s,vm) && !s.owner);
    kwin_vm_destroy(vm);
    start();
    names(); gates(); memory_tests(); copies(); lists(); misc();
    kwin_ff_boot_release(&s);
    C(!s.key && !s.owner && !kwin_ff_boot_import(&s,"kernel32.dll","GetSystemInfo",0));
    kwin_memory_close(memory);
    kwin_process_release(&p);
    kwin_vm_destroy(vm);
    C(!live);
    printf("Bootstrap: %u checks, 40/806 signed ordinary import slots; no PE execution\n",tests);
}
