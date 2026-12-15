/* Only hardware and the kernel allocator are modeled. Exercise production
 * API frames, startup, private profile, sealed page checks and TEB errors. */
#include "compat/firefox/kwin_ff_registry.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uchar.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"registry.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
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
static struct kwin_ff_registry service;
static const struct pair { const char *dll,*name; u32 op; } rows[]={
#include <registry_rows.inc>
};
static void setup(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm_test_efer=0x501;
    C(!live);
    vm=kwin_vm_create();
    C(vm && !kwin_ff_registry_enable(&service,vm));
    C(kwin_invoke_map(vm));
    C(kwin_ff_registry_enable(&service,vm) && !kwin_ff_registry_enable(&service,vm));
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
    profile=kwin_profile_open(&p,&req);
    C(profile && kwin_vm_seal(vm) && kwin_process_ready(&p));
}
static void names(void) {
    unsigned hits=0;
    for (unsigned i=0;i<ARRAY_LEN(rows);i++) {
        const struct pair *e=rows+i;
        u64 va=kwin_ff_registry_import(&service,e->dll,e->name,0);
        C(!kwin_ff_registry_import(&service,e->dll,e->name,1));
        C(va==(e->op?kwin_invoke_address(e->op):0));
        if (va) {
            C(kwin_ff_registry_op(e->op) && kwin_vm_check(vm,va,8,RX) && !kwin_vm_check(vm,va,1,KWIN_VM_W));
            ++hits;
        }
    }
    C(hits==6 && ARRAY_LEN(rows)==806);
    C(!kwin_ff_registry_import(&service,"kernel32.dll","RegCloseKey",0));
    C(!kwin_ff_registry_import(&service,"api-ms-win-core-registry-l1-1-0.dll","RegOpenKeyExA",0));
    C(!kwin_ff_registry_import(&service,"api-ms-win-core-registry-l1-1-0.dll","regclosekey",0));
    C(!kwin_ff_registry_import(&service,"api-ms-win-core-registry-l1-1-0.dll",NULL,0));
    C(!kwin_ff_registry_op(UINT64_C(0x1000001d7)));
}
#define CU UINT64_C(0xffffffff80000001)
#define LM UINT64_C(0xffffffff80000002)
#define FULL 0xf003f
#define READ 0x20019
#define KEY (LOW+128)
#define NAME (LOW+2560)
#define INPUT (LOW+8*PG)
#define TYPE (LOW+3072)
#define SIZE (LOW+3076)
#define HANDLE (LOW+3080)
#define DISP (LOW+3088)
#define ZERO 0x20000000u
#define OP(name,...) call(KFREG_##name,(const u64[9]){__VA_ARGS__})
#define OPEN(h,k,r) OP(RegOpenKeyExW,h,k,0,r,HANDLE)
#define CREATE(h,k,r) OP(RegCreateKeyExW,h,k,0,0,0,r,0,HANDLE,DISP)
#define CLOSE(h) OP(RegCloseKey,h)
#define SET(h,n,t,d,b) OP(RegSetValueExW,h,n,0,t,d,b)
#define QUERY(h,n) OP(RegQueryValueExW,h,n,0,TYPE,OUT,SIZE)
#define GET(h,k,n,f) OP(RegGetValueW,h,k,n,f,TYPE,OUT,SIZE)
#define LIT(at,x) put(at,x,sizeof(x))
static void put(u64 at,const void *ptr,u32 n) { C(kwin_vm_write(vm,at,ptr,n)); }
static void put32(u64 at,u32 v) { put(at,&v,sizeof v); }
static u32 get32(u64 at) { u32 v; C(kwin_vm_read(vm,&v,at,4)); return v; }
static u64 get64(u64 at) { u64 v; C(kwin_vm_read(vm,&v,at,8)); return v; }
static bool check(u64 at,const void *src,u32 bytes) {
    u8 copy[256];
    return bytes<=sizeof copy && kwin_vm_read(vm,copy,at,bytes) && !memcmp(copy,src,bytes);
}
static struct regs frame(u32 op) {
    return (struct regs){.rax=op,.rip=kwin_invoke_address(op)+7,.rsp=TOP-104,.cs=0x23};
}
static u64 call(u32 op,const u64 *a) {
    struct regs r=frame(op);
    r.rcx=a[0]; r.rdx=a[1]; r.r8=a[2]; r.r9=a[3];
    put(r.rsp+40,a+4,40);
    C(kwin_ff_registry_call(&service,&p,profile,&r));
    return r.rax;
}
static void guards(void) {
    struct regs r=frame(KFREG_RegCreateKeyExW);
    r.rip++; C(!kwin_ff_registry_call(&service,&p,profile,&r)); r.rip--;
    r.cs=0; C(!kwin_ff_registry_call(&service,&p,profile,&r)); r.cs=0x23;
    r.rsp++; C(!kwin_ff_registry_call(&service,&p,profile,&r));
    r.rsp=TOP-40; C(!kwin_ff_registry_call(&service,&p,profile,&r));
    r=frame(KFREG_RegOpenKeyExW);
    kwin_vm *other=kwin_vm_create(); C(other);
    struct kwin_ff_registry mismatch={other,NULL};
    C(!kwin_ff_registry_call(&mismatch,&p,profile,&r));
    kwin_vm_destroy(other);
    C(!service.store && !CLOSE(CU) && CLOSE(0)==6 && !service.store);
    fail_alloc=true; C(OPEN(CU,0,READ)==8 && !service.store);
    C(!OPEN(CU,0,READ) && get64(HANDLE)==CU);
    LIT(KEY,u"");
    C(!OPEN(LM,KEY,READ) && get64(HANDLE)==LM);
    C(OPEN(0x80000001,0,READ)==6 && OPEN(CU,UINT64_MAX,READ)==998);
    C(CREATE(CU,0,FULL)==87 && CREATE(CU,KEY,0x300)==87 && OPEN(LM,0,0x200)==50);
    C(OPEN(LM,0,FULL)==5 && SET(LM,0,0,0,0)==5);
    C(OP(RegCreateKeyExW,CU,KEY,0,0,2,FULL,0,HANDLE,DISP)==50);
    C(OP(RegCreateKeyExW,CU,KEY,0,0,0,FULL,KEY,HANDLE,DISP)==50);
    LIT(KEY,u"New\\Node");
    C(OP(RegCreateKeyExW,CU,KEY,0,0,0,FULL,0,HANDLE,HANDLE+4)==87);
    C(OP(RegCreateKeyExW,CU,KEY,0,0,0,FULL,0,HANDLE,APP)==998);
    C(OPEN(CU,KEY,READ)==2 && CREATE(LM,KEY,READ)==5);
    LIT(KEY,u"New\\\\Node");
    C(CREATE(CU,KEY,FULL)==123);
    LIT(KEY,u"New"); C(OPEN(CU,KEY,READ)==2); /* staged suffix rolled back */
    LIT(KEY,u"漢"); C(CREATE(CU,KEY,READ)==50);
    char16_t path[1026]; for (unsigned i=0;i<1025;i++) path[i]='x';
    path[1025]=0; LIT(KEY,path); C(CREATE(CU,KEY,FULL)==206);
    path[256]=0; LIT(KEY,path); C(CREATE(CU,KEY,FULL)==206);
    for (unsigned i=0;i<33;i++) { path[2*i]='x'; path[2*i+1]='\\'; }
    path[66]=0; LIT(KEY,path); C(CREATE(CU,KEY,FULL)==206);
    LIT(KEY,u"x"); C(OPEN(CU,KEY,READ)==2);
}
static u64 keys(void) {
    LIT(KEY,u"Software\\Cómpat\\Тест");
    C(OPEN(CU,KEY,READ)==2);
    C(!CREATE(CU,KEY,FULL) && get32(DISP)==1);
    u64 key=get64(HANDLE);
    LIT(KEY,u"SOFTWARE\\CÓMPAT\\тЕСТ");
    C(!CREATE(CU,KEY,FULL) && get32(DISP)==2);
    u64 dup=get64(HANDLE);
    C(dup && dup!=key && !CLOSE(dup) && CLOSE(dup)==6);
    C(OPEN(LM,KEY,READ)==2);
    C(!OPEN(CU,KEY,READ|0x100) && get64(HANDLE)!=dup);
    u64 ro=get64(HANDLE);
    C(SET(ro,0,3,INPUT,2)==5 && OPEN(ro,0,FULL)==5 && OPEN(dup,0,READ)==6);
    LIT(KEY,u"New");
    C(CREATE(ro,KEY,FULL)==5 && OPEN(key,KEY,READ)==2);
    C(!CLOSE(ro));
    C(!OPEN(key,0,2));
    u64 wo=get64(HANDLE);
    C(OP(RegQueryValueExW,wo,0,0,0,0,0)==5 && !CLOSE(wo));
    C(!CREATE(key,KEY,READ));
    C(!CLOSE(get64(HANDLE)));
    LIT(KEY,u"Software\\Cómpat\\Тест\\New");
    C(!OPEN(CU,KEY,READ) && !CLOSE(get64(HANDLE)));
    return key;
}
static void values(u64 key) {
    LIT(NAME,u"counter"); put32(INPUT,42);
    C(!SET(key,NAME,4,INPUT,4));
    LIT(NAME,u"COUNTER");
    C(!OP(RegQueryValueExW,key,NAME,0,TYPE,0,SIZE));
    C(get32(TYPE)==4 && get32(SIZE)==4);
    C(!OP(RegQueryValueExW,key,NAME,0,0,0,0));
    C(OP(RegQueryValueExW,key,NAME,1,TYPE,OUT,SIZE)==87);
    C(OP(RegQueryValueExW,key,NAME,0,TYPE,OUT,0)==87);
    C(OP(RegQueryValueExW,key,NAME,0,TYPE,TYPE,SIZE)==87);
    put32(OUT,0xfeed); put32(SIZE,2);
    C(QUERY(key,NAME)==234 && get32(SIZE)==4 && get32(OUT)==0xfeed);
    C(!QUERY(key,NAME) && get32(OUT)==42);
    C(!GET(key,0,NAME,0x18));
    put32(OUT,0xffffffff);
    C(GET(key,0,NAME,2|ZERO)==1630 && get32(OUT)==0);
    put32(OUT,0xffffffff);
    C(GET(key,0,NAME,0x30000|ZERO)==87 && get32(OUT)==0);
    C(GET(key,KEY,NAME,0x20000)==50);
    C(OP(RegQueryValueExW,key,NAME,0,TYPE,APP,SIZE)==998);
    C(OP(RegQueryValueExW,key,NAME,0,TYPE,OUT,TYPE)==87);
    C(SET(key,NAME,4,INPUT,2)==13 && SET(key,NAME,11,INPUT,4)==13);
    C(SET(key,NAME,9,INPUT,2)==50 && SET(key,NAME,3,INPUT,65537)==234);
    C(SET(key,NAME,1,INPUT,3)==13 && SET(key,NAME,3,0,1)==87);
    C(SET(key,NAME,3,TOP-2,4)==998 && SET(key,NAME,3,UINT64_MAX,4)==998);
    fail_alloc=true; C(SET(key,NAME,3,INPUT,4)==8);
    C(!QUERY(key,NAME) && get32(OUT)==42 && get32(TYPE)==4); /* still previous */
    C(!SET(key,NAME,3,INPUT,2));
    C(GET(key,0,NAME,0x18)==1629 && GET(key,0,NAME,0x48)==1629);
    C(!GET(key,0,NAME,8) && get32(TYPE)==3 && get32(SIZE)==2);
    C(!SET(key,NAME,3,INPUT,4)); put32(SIZE,4); C(!GET(key,0,NAME,0x18));
    C(!SET(key,NAME,0,0,0) && !GET(key,0,NAME,1) && !get32(SIZE) && !get32(TYPE));
    LIT(NAME,u""); C(QUERY(key,NAME)==2);
    u64 q=UINT64_C(0xdeadbeef1ee70bad); put(INPUT,&q,8);
    C(!SET(key,0,11,INPUT,8)); put32(SIZE,8);
    C(!GET(key,0,NAME,0x48) && get64(OUT)==q && get32(TYPE)==11);
    LIT(KEY,u"software\\cómpat\\Тест");
    C(!GET(CU,KEY,0,0x10000) && get64(OUT)==q);
    LIT(NAME,u"unknown"); put32(SIZE,4); put32(OUT,0xffffffff);
    C(GET(CU,KEY,NAME,ZERO)==2 && get32(OUT)==0);
    put32(SIZE,65541); C(GET(CU,KEY,NAME,ZERO)==206);
    put32(SIZE,4); C(OP(RegGetValueW,CU,KEY,NAME,ZERO,TYPE,TOP-2,SIZE)==998);
}
static void strings(u64 key) {
    LIT(NAME,u"text"); LIT(INPUT,u"ab");
    C(!SET(key,NAME,1,INPUT,4)); /* raw, unterminated */
    put32(SIZE,16); put32(OUT+4,0xffffffff);
    C(!QUERY(key,NAME) && get32(SIZE)==4 && get32(OUT+4)==0xffffffff);
    C(GET(key,0,NAME,ZERO)==234 && get32(SIZE)==6 && !get32(OUT));
    C(!GET(key,0,NAME,2) && get32(SIZE)==6 && get32(OUT+4)==0xffff0000);
    C(!SET(key,NAME,7,INPUT,4));
    put32(SIZE,16);
    C(!GET(key,0,NAME,32) && get32(SIZE)==8 && !get32(OUT+4));
    C(!SET(key,NAME,7,0,0));
    C(!GET(key,0,NAME,32) && get32(SIZE)==4 && !get32(OUT));
    C(!SET(key,NAME,1,0,0));
    C(!GET(key,0,NAME,0xffff) && get32(SIZE)==2);
    const char16_t raw[]=u"%userprofile%\\%unknown%\\foo";
    const char16_t expected[]=u"C:\\KamenOS\\%unknown%\\foo";
    LIT(INPUT,raw);
    C(!SET(key,NAME,2,INPUT,sizeof raw));
    put32(SIZE,256);
    C(!QUERY(key,NAME) && get32(TYPE)==2 && get32(SIZE)==sizeof raw && check(OUT,raw,sizeof raw));
    C(GET(key,0,NAME,4)==87);
    C(!GET(key,0,NAME,0x10000004) && get32(TYPE)==2 && check(OUT,raw,sizeof raw));
    C(!GET(key,0,NAME,2) && get32(TYPE)==1 && get32(SIZE)==sizeof expected && check(OUT,expected,sizeof expected));
    fail_alloc=true; C(GET(key,0,NAME,0)==8);
    LIT(INPUT,u"USERPROFILE"); LIT(INPUT+128,u"D:\\%KAMENOS%");
    struct regs r=frame(0x214); r.rcx=INPUT; r.rdx=INPUT+128;
    C(kwin_profile_call(profile,&r) && r.rax==1);
    const char16_t changed[]=u"D:\\%KAMENOS%\\%unknown%\\foo";
    put32(SIZE,256);
    C(!GET(key,0,NAME,0) && get32(SIZE)==sizeof changed && check(OUT,changed,sizeof changed));
    C(!OP(RegGetValueW,key,0,NAME,0,TYPE,0,SIZE) && get32(SIZE)==sizeof changed);
}
static void quotas(u64 key) {
    u64 handles[47];
    for (unsigned i=0;i<47;i++) { C(!OPEN(key,0,READ)); handles[i]=get64(HANDLE); }
    LIT(KEY,u"Failed");
    C(CREATE(key,KEY,FULL)==8);
    for (unsigned i=0;i<47;i++) C(!CLOSE(handles[i]));
    C(OPEN(key,KEY,READ)==2);
    for (unsigned i=0;i<125;i++) {
        char16_t v[]={ 'q',(char16_t)(0x20+i/10),(char16_t)('0'+i%10),0 };
        LIT(NAME,v);
        C(!SET(key,NAME,3,INPUT,12));
    }
    LIT(NAME,u"Full"); C(SET(key,NAME,3,INPUT,1)==8);
    LIT(NAME,u"Counter"); C(!SET(key,NAME,3,INPUT,1));
    for (unsigned i=0;i<86;i++) {
        char16_t k[]={'Y',(char16_t)('0'+i/10),(char16_t)('0'+i%10),0};
        LIT(KEY,k); C(!CREATE(CU,KEY,FULL)); C(!CLOSE(get64(HANDLE)));
    }
    LIT(KEY,u"Full"); C(CREATE(CU,KEY,FULL)==8 && OPEN(CU,KEY,READ)==2);
    C(!CLOSE(key));
}
static void bytes_quota(void) {
    /* Four distinct values just below the total, then quota denial. */
    for (unsigned i=0;i<4;i++) {
        char16_t n[]={'x',(char16_t)('0'+i),0};
        LIT(NAME,n); C(!SET(CU,NAME,3,LOW,65400));
    }
    LIT(NAME,u"extra"); C(SET(CU,NAME,3,LOW,545)==8);
    C(!SET(CU,NAME,3,LOW,544)); /* 4 * 65400 + 544 = 262144 */
    LIT(NAME,u"X1"); C(!SET(CU,NAME,3,0,0));
    LIT(NAME,u"another"); C(!SET(CU,NAME,3,LOW,65400));
}
static void teardown(void) {
    kwin_ff_registry_release(&service);
    kwin_ff_registry_release(&service);
    C(!service.store && !service.owner && !kwin_ff_registry_enable(&service,vm));
    kwin_profile_close(profile); kwin_process_release(&p); kwin_vm_destroy(vm);
    C(!live);
}
int main(void) {
    setup(); names();
    C(kwin_process_write_error(&p,0xc0ffee));
    guards();
    u64 key=keys();
    values(key); strings(key); quotas(key);
    u32 error=0; C(kwin_process_read_error(&p,&error) && error==0xc0ffee);
    teardown();
    setup();
    LIT(KEY,u"Software");
    C(OPEN(CU,KEY,READ)==2 && CLOSE(key)==6); /* previous launch is gone */
    bytes_quota();
    teardown();
    printf("Win64 registry: %u checks, 6/806 exact mozglue imports, HKCU, typing, expansion, quota, isolation, guards and cleanup: PASS\n",tests);
    return 0;
}
