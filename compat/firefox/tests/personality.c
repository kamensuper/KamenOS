/* Only hardware and the kernel allocator are modeled. Exercise production
 * API frames, startup, private profile, sealed page checks and TEB errors. */
#include "compat/firefox/kwin_ff_personality.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uchar.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"personality.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define OUT (LOW+PG-2)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
static unsigned tests,live;
static bool fail_alloc;
static _Alignas(4096) u64 root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) {
    if (fail_alloc) { fail_alloc=false; return NULL; }
    void *p=malloc(n); C(p); ++live; return p;
}
void kfree(void *p) { C(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; C(false); }
static kwin_vm *vm;
static struct kwin_process p;
static struct kwin_profile *profile;
static struct kwin_ff_personality service;
static const struct pair { const char *dll,*name; u32 op; } rows[]={
#include <personality_rows.inc>
};
static void setup(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm_test_efer=0x501;
    C(!live);
    vm=kwin_vm_create();
    C(vm && !kwin_ff_personality_enable(&service,vm));
    C(kwin_invoke_map(vm));
    C(kwin_ff_personality_enable(&service,vm) && !kwin_ff_personality_enable(&service,vm));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,"MZ",2));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const char app[]="C:\\Mozilla\\firefox.exe";
    const struct kwin_startup_module mod[]={{app,APP,2*PG,PG}};
    const char *const envp[]={"KAMENOS=1","USERPROFILE=C:\\KamenOS"};
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=106,.tid=105,
        .image_path=app,.directory="C:\\Mozilla",
        .env=envp,.env_count=2,.modules=mod,.module_count=1
    };
    C(kwin_process_map(&p,vm,&req));
    C(kwin_ff_personality_peb(&p,true) && !kwin_ff_personality_peb(&p,true));
    profile=kwin_profile_open(&p,&req);
    C(profile && kwin_vm_seal(vm) && kwin_process_ready(&p));
    C(kwin_ff_personality_peb(&p,false) && !kwin_ff_personality_peb(&p,true));
    u32 q[4]={0};
    C(kwin_vm_read(vm,q,p.layout.peb+0x118,16));
    C(q[0]==10 && !q[1] && q[2]==19045 && q[3]==2);
}
static void names(void) {
    unsigned hits=0;
    for (unsigned i=0;i<ARRAY_LEN(rows);i++) {
        const struct pair *e=rows+i;
        u64 va=kwin_ff_personality_import(&service,e->dll,e->name,0);
        C(!kwin_ff_personality_import(&service,e->dll,e->name,1));
        C(va==(e->op?kwin_invoke_address(e->op):0));
        if (va) {
            C(kwin_ff_personality_op(e->op) && kwin_vm_check(vm,va,8,RX) && !kwin_vm_check(vm,va,1,KWIN_VM_W));
            ++hits;
        }
    }
    C(hits==5 && ARRAY_LEN(rows)==806);
    C(!kwin_ff_personality_import(&service,"kernel32.dll","GetEnvironmentVariableA",0));
    C(!kwin_ff_personality_import(&service,"kernel32.dll","GetVersionExA",0));
    C(!kwin_ff_personality_import(&service,"kernel32.dll","GetVersionexW",0));
    C(!kwin_ff_personality_import(&service,"ntdll.dll","GetProductInfo",0));
    C(!kwin_ff_personality_import(&service,"kernel32.dll",NULL,0));
    C(!kwin_ff_personality_op(UINT64_C(0x1000001d2)));
}
static struct regs frame(u32 op,u64 x,u64 y,u64 z) {
    return (struct regs){.rax=op,.rcx=x,.rdx=y,.r8=z,.rip=kwin_invoke_address(op)+7,.rsp=TOP-104,.cs=0x23};
}
static u64 call(u32 op,u64 x,u64 y,u64 z) {
    struct regs r=frame(op,x,y,z);
    C(kwin_ff_personality_call(&service,&p,profile,&r));
    return r.rax;
}
#define GET(x) call(KFPE_GetVersionExW,x,0,0)
#define MASK(m,t,c) call(KFPE_VerSetConditionMask,m,t,c)
#define VERIFY(x,t,m) call(KFPE_VerifyVersionInfoW,x,t,m)
#define ENV(x,y,n) call(KFPE_GetEnvironmentVariableA,x,y,n)
static u32 err(void) { u32 v; C(kwin_process_read_error(&p,&v)); return v; }
static void put(u64 at,const void *ptr,u32 n) { C(kwin_vm_write(vm,at,ptr,n)); }
static void put32(u64 at,u32 v) { put(at,&v,sizeof v); }
static u32 get32(u64 at) { u32 val=0; C(kwin_vm_read(vm,&val,at,sizeof val)); return val; }
static u64 product(u64 major,u64 dest) {
    u64 address=TOP-104+40;
    put(address,&dest,sizeof dest);
    return call(KFPE_GetProductInfo,major,0,0);
}
static void version_tests(void) {
    u8 output[288]; memset(output,0xdd,sizeof output);
    put(OUT,output,sizeof output);
    put32(OUT,276);
    C(kwin_process_write_error(&p,0xc0ffee));
    C(GET(OUT)==1 && err()==0xc0ffee);
    C(get32(OUT)==276 && get32(OUT+4)==10 && !get32(OUT+8) && get32(OUT+12)==19045 && get32(OUT+16)==2);
    C(kwin_vm_read(vm,output,OUT,sizeof output));
    for (int i=20;i<276;i++) C(!output[i]);
    C(get32(OUT+276)==0xdddddddd);
    put32(OUT,284);
    C(GET(OUT)==1 && !get32(OUT+276) && get32(OUT+280)==0x10000 && get32(OUT+284)==0xdddddddd);
    put32(OUT,283); C(!GET(OUT) && err()==87 && get32(OUT)==283);
    C(!GET(0) && err()==998);
    put32(TOP-16,284); put32(TOP-12,0xdeadbeef);
    C(!GET(TOP-16) && err()==998 && get32(TOP-12)==0xdeadbeef);
    put32(OUT,1234); C(product(6,OUT)==1 && !get32(OUT));
    put32(OUT,1234); C(product(10,OUT)==1 && !get32(OUT));
    put32(OUT,1234); C(!product(5,OUT) && err()==87 && get32(OUT)==1234);
    C(!product(10,0) && err()==87 && !product(10,APP) && err()==998);
    put32(OUT,284); C(GET(OUT)==1);
    /* A guest's PEB is informational, not the source of authority. */
    put32(p.layout.peb+0x118,99);
    C(!kwin_ff_personality_peb(&p,false) && GET(OUT)==1 && get32(OUT+4)==10);
    put32(p.layout.peb+0x118,10); C(kwin_ff_personality_peb(&p,false));
    u64 packed=0;
    for (u32 j=0;j<8;j++) {
        u32 flag=1u<<j,op=flag==64?6:1;
        packed=MASK(packed,flag,op);
        C(((packed>>(3*j))&7u)==op);
    }
    C(VERIFY(OUT,255,packed)==1);
    C(MASK(packed,1024,1)==packed && MASK(packed,3,1)==packed &&
      MASK(packed,64,3)==packed && MASK(packed,1,7)==packed);
    C(MASK(UINT64_C(1)<<60,2,3)==(UINT64_C(1)<<60)+24);
    C(!VERIFY(OUT,1,0) && err()==87 && !VERIFY(OUT,256,packed) && err()==87);
    C(!VERIFY(TOP-280,2,packed) && err()==998);
    C(!VERIFY(OUT,64,1u<<18) && err()==87);
    put32(OUT,276); C(!VERIFY(OUT,255,packed) && err()==87); put32(OUT,284);
    const u32 version=2|1|32|16;
    u64 ge=MASK(MASK(MASK(MASK(0,2,3),1,3),32,3),16,3);
    C(VERIFY(OUT,version,ge)==1);
    C(!VERIFY(OUT,version,MASK(ge,2,2)) && err()==1150);
    put32(OUT+4,6); put32(OUT+8,3); put32(OUT+276,0x00010002);
    C(VERIFY(OUT,version,ge)==1);
    put32(OUT+12,19046);
    C(!VERIFY(OUT,version|4,MASK(ge,4,3)) && err()==1150);
    C(VERIFY(OUT,version|4,MASK(ge,4,4))==1);
    put32(OUT+4,10); C(!VERIFY(OUT,version,ge) && err()==1150);
    put32(OUT+8,0); C(!VERIFY(OUT,version,ge) && err()==1150);
    C(VERIFY(OUT,version,MASK(ge,2,4))==1);
    put32(OUT+276,0); put32(OUT+4,11);
    C(!VERIFY(OUT,version,ge) && err()==1150 && VERIFY(OUT,2,MASK(0,2,5))==1);
    put32(OUT+280,0x30004);
    C(!VERIFY(OUT,64,packed) && err()==1150);
    C(!VERIFY(OUT,64,MASK(0,64,7)) && err()==1150);
    C(!VERIFY(OUT,128,packed) && err()==1150);
}
static void env_set(const char16_t *value,u32 n) {
    put(LOW,u"Probe",12);
    if (value) put(LOW+128,value,n);
    struct regs r=frame(0x214,LOW,value?LOW+128:0,0);
    C(kwin_profile_call(profile,&r) && r.rax==1);
}
static void env_tests(void) {
    put(LOW,"kamenOS",8); C(ENV(LOW,0,0)==2 && ENV(LOW,OUT,2)==1 && (get32(OUT)&65535u)=='1');
    const char16_t value[]=u"X\u20ac\u00df\u0410\U0001f423";
    env_set(value,sizeof value);
    put(LOW,"pROBE",6);
    put32(OUT,0xddccbbaa); C(ENV(LOW,OUT,5)==6 && get32(OUT)==0xddccbbaa);
    C(ENV(LOW,OUT,6)==5 && get32(OUT)==0x3fdf8058 && (get32(OUT+4)&65535u)=='?');
    C(!ENV(LOW,APP,6) && err()==998);
    C(!ENV(LOW,TOP-5,6) && err()==998);
    C(!ENV(UINT64_MAX,OUT,9) && err()==998);
    C(ENV(LOW,LOW,6)==5 && get32(LOW)==0x3fdf8058);
    put(LOW,"probe",6);
    fail_alloc=true; C(!ENV(LOW,OUT,6) && err()==8);
    env_set(u"",2);
    put(LOW,"probe",6); C(ENV(LOW,0,0)==1 && !ENV(LOW,OUT,2) && !err());
    env_set(NULL,0);
    put(LOW,"probe",6); C(!ENV(LOW,OUT,6) && err()==203);
    put(LOW,"x=y",4); C(!ENV(LOW,OUT,6) && err()==203);
    u8 key[128]; memset(key,'A',sizeof key);
    put(LOW,key,sizeof key); C(!ENV(LOW,OUT,6) && err()==87);
}
static void guards(void) {
    struct regs r=frame(KFPE_GetVersionExW,OUT,0,0);
    r.rip++; C(!kwin_ff_personality_call(&service,&p,profile,&r)); r.rip--;
    r.cs=0; C(!kwin_ff_personality_call(&service,&p,profile,&r)); r.cs=0x23;
    r.rsp++; C(!kwin_ff_personality_call(&service,&p,profile,&r));
    r=frame(KFPE_GetProductInfo,10,0,0); r.rsp=TOP-40;
    C(!kwin_ff_personality_call(&service,&p,profile,&r)); /* fifth argument unmapped */
    r=frame(KFPE_GetEnvironmentVariableA,LOW,OUT,10);
    C(!kwin_ff_personality_call(&service,&p,NULL,&r));
    kwin_vm *other=kwin_vm_create(); C(other);
    struct kwin_ff_personality mismatch={other};
    C(!kwin_ff_personality_call(&mismatch,&p,profile,&r));
    kwin_vm_destroy(other);
}
int main(void) {
    setup(); names(); version_tests(); env_tests(); guards();
    kwin_profile_close(profile); kwin_process_release(&p); kwin_vm_destroy(vm);
    C(!live);
    printf("Win64 personality: %u checks, 5/806 exact imports (2 launcher, 3 mozglue), PEB, masks, CP1252, guards and cleanup: PASS\n",tests);
    return 0;
}
