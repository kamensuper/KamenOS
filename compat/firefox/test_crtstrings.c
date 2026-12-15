/* No guest code executes. Use the actual VM, service frame decoder and
 * authoritative primary/secondary-thread TEB helpers on inert user data. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kwin_crtstrings.h"
#include "kwin_ntstrings.h"
#include "../dll/kwin_bytes.h"

#define CHECK(v) do { ++assertions; if (!(v)) {fprintf(stderr,"crtstrings:%u: %s\n",__LINE__,#v);exit(1);} } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP-16*PG)
#define A (LOW+PG-7)
#define B (LOW+PG+17)
#define DATA (LOW+PG*2)
#define OTHER (LOW+PG*4)
#define WIDE (LOW+PG*6)
#define HUGE UINT64_C(0x10000000)
#define HOLE UINT64_C(0x80000000)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)

static unsigned assertions,live;
static int fail_after=-1;
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
static _Alignas(4096) u64 root[512];
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void klog(const char *msg,...) { (void)msg; CHECK(false); }
void *kmalloc_try(size_t n) {
    if (!fail_after) return NULL;
    if (fail_after>0) --fail_after;
    void *p=malloc(n);
    CHECK(p);
    ++live;
    return p;
}
void kfree(void *p) { CHECK(p && live); --live; free(p); }

struct process {
    struct kwin_process p;
    struct kwin_ntstrings nt;
    struct kwin_crtstrings crt;
    struct kwin_memory *memory;
};
static struct process client,other;
static kwin_vm *vm;
static void setup(struct process *c) {
    kwin_vm *v=kwin_vm_create();
    CHECK(v && kwin_vm_map(v,APP,PG,KWIN_VM_R,"MZ",2));
    CHECK(kwin_vm_map(v,APP+PG,PG,RX,NULL,0));
    CHECK(kwin_vm_map(v,LOW,PG,RW,NULL,0));
    CHECK(kwin_vm_map(v,LOW+PG,15*PG,RW,NULL,0));
    CHECK(kwin_vm_map(v,HUGE,KWIN_CRT_SCAN_BYTES+PG,RW,NULL,0));
    CHECK(kwin_process_fixture(&c->p,v,"C:\\Mozilla\\firefox.exe",APP,2*PG,PG,LOW,TOP));
    CHECK(!kwin_crtstrings_enable(&c->crt,v));
    CHECK(kwin_invoke_map(v) && kwin_ntstrings_enable(&c->nt,v));
    fail_after=0; CHECK(!kwin_crtstrings_enable(&c->crt,v)); fail_after=-1;
    CHECK(!c->crt.owner);
    CHECK(kwin_crtstrings_enable(&c->crt,v) && c->crt.owner==v);
    CHECK(!kwin_crtstrings_enable(&c->crt,v));
    CHECK(kwin_vm_check(v,KWIN_CRT_ERRNO_BASE,PG,RW));
    CHECK(!kwin_vm_check(v,KWIN_CRT_ERRNO_BASE,1,KWIN_VM_X));
    c->memory=kwin_memory_open(&c->p,2*PG); CHECK(c->memory);
    CHECK(kwin_memory_owned_by(c->memory,&c->p));
#ifdef KWIN_VM_SEC_BASE
    CHECK(kwin_vm_sections_reserve(v));
#endif
    CHECK(kwin_vm_seal(v) && kwin_process_ready(&c->p));
}
static void release(struct process *c) {
    kwin_vm *v=c->p.vm;
    kwin_memory_close(c->memory);
    kwin_process_release(&c->p);
    kwin_vm_destroy(v);
    *c=(struct process){0};
}
static struct regs frame(u32 op,u64 a,u64 b,u64 c,u64 d) {
    return (struct regs){.rax=op,.rcx=a,.rdx=b,.r8=c,.r9=d,
                         .rip=kwin_invoke_address(op)+7,.cs=0x23,.rsp=TOP-40};
}
static bool service(struct regs *r) {
    return kwin_crtstrings_call(&client.crt,&client.p,client.memory,r);
}
static u64 run(u32 op,u64 a,u64 b,u64 c,u64 d) {
    struct regs r=frame(op,a,b,c,d);
    CHECK(service(&r));
    CHECK(r.rcx==a && r.rdx==b && r.r8==c && r.r9==d &&
          r.rsp==TOP-40 && r.rip==kwin_invoke_address(op)+7);
    return r.rax;
}
static void denied(u32 op,u64 a,u64 b,u64 c,u64 d) {
    struct regs r=frame(op,a,b,c,d); CHECK(!service(&r));
}
#define CALL(name,a,b,c,d) run(KCRT_##name,a,b,c,d)
#define DENY(name,a,b,c,d) denied(KCRT_##name,a,b,c,d)
static void put(u64 at,const void *ptr,u32 n) { CHECK(kwin_vm_write(vm,at,ptr,n)); }
static void matches(u64 at,const void *expected,u32 n) {
    u8 data[2048];
    CHECK(n<=sizeof data && kwin_vm_read(vm,data,at,n));
    CHECK(!memcmp(data,expected,n));
}
static u64 ptr_at(u64 at) { u64 v; CHECK(kwin_vm_read(vm,&v,at,8)); return v; }
static i32 error_at(u64 at) { i32 v; CHECK(kwin_vm_read(vm,&v,at,4)); return v; }
static void ascii(u64 at,const char *s) { put(at,s,(u32)strlen(s)+1); }
static void wide(u64 at,const char *s) {
    u16 bytes[1024]={0};
    CHECK(strlen(s)<ARRAY_LEN(bytes));
    for (u32 j=0;s[j];j++) bytes[j]=(u8)s[j];
    put(at,bytes,(u32)(2*(strlen(s)+1)));
}
static void want_wide(u64 at,const char *s) {
    u16 bytes[1024]={0};
    CHECK(strlen(s)<ARRAY_LEN(bytes));
    for (u32 j=0;s[j];j++) bytes[j]=(u8)s[j];
    matches(at,bytes,(u32)(2*(strlen(s)+1)));
}
static void gates(void) {
    struct kwin_crtstrings s={0};
    CHECK(!kwin_crtstrings_enable(&s,vm));
    CHECK(!kwin_memory_owned_by(client.memory,&other.p));
    CHECK(!kwin_memory_owned_by(NULL,&client.p));
    CHECK(!kwin_memory_owned_by(client.memory,NULL));
    struct regs r=frame(KCRT__errno,0,0,0,0);
    CHECK(!kwin_crtstrings_call(&s,&client.p,client.memory,&r));
    CHECK(!kwin_crtstrings_call(&client.crt,&other.p,other.memory,&r));
    CHECK(!kwin_crtstrings_call(&client.crt,&client.p,other.memory,&r));
    CHECK(!kwin_crtstrings_call(&client.crt,&client.p,NULL,&r));
    ++r.rip; CHECK(!service(&r)); --r.rip;
    r.cs=0x8; CHECK(!service(&r)); r.cs=0x23;
    r.rsp+=1; CHECK(!service(&r)); r.rsp-=1;
    r.rax|=UINT64_C(1)<<32; CHECK(!service(&r));
    CHECK(!kwin_crtstrings_op(0x38f) && !kwin_crtstrings_op(0x3af));
    denied(0x38f,0,0,0,0); denied(0x3af,0,0,0,0); denied(0x3b9,0,0,0,0);
    client.crt.initial_locale=false;
    DENY(tolower,'A',0,0,0);
    CHECK(!kwin_crtstrings_import(&client.crt,"ntdll.dll","RtlFreeHeap",0));
    client.crt.initial_locale=true;
    kwin_vm *v=kwin_vm_create();
    CHECK(v && kwin_vm_map(v,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    CHECK(!kwin_crtstrings_enable(&s,v)); kwin_vm_destroy(v);
    v=kwin_vm_create(); CHECK(v && kwin_invoke_map(v));
    CHECK(kwin_vm_map(v,KWIN_CRT_ERRNO_BASE,PG,RW,NULL,0));
    CHECK(!kwin_crtstrings_enable(&s,v)); kwin_vm_destroy(v);
#define STRING "API-MS-WIN-CRT-STRING-L1-1-0.DLL"
#define RUNTIME "api-ms-win-crt-runtime-l1-1-0.dll"
#define HEAP "api-ms-win-crt-heap-l1-1-0.dll"
#define NTDLL "ntdll.dll"
#define VALID(name,id,argc,provider) \
    CHECK(kwin_crtstrings_op(id)); \
    CHECK(kwin_crtstrings_import(&client.crt,provider,#name,0)==kwin_invoke_address(id)); \
    CHECK(!kwin_crtstrings_import(&client.crt,provider,#name,1)); \
    CHECK(!kwin_crtstrings_import(&client.crt,"kernel32.dll",#name,0)); \
    CHECK(!kwin_crtstrings_import(&client.crt,provider,NULL,0));
    KWIN_CRTSTR_APIS(VALID)
#undef VALID
    CHECK(!kwin_crtstrings_import(&client.crt,STRING,"Strlen",0));
    CHECK(!kwin_crtstrings_import(&client.crt,STRING,"_errno",0));
    CHECK(!kwin_crtstrings_import(&client.crt,"api-ms-win-crt-string-l1-1-1.dll","strlen",0));
    CHECK(!kwin_crtstrings_import(&client.crt,"ucrtbase.dll","malloc",0));
    CHECK(!kwin_crtstrings_import(&client.crt,HEAP,"_set_new_handler",0));
#undef STRING
#undef RUNTIME
#undef HEAP
#undef NTDLL
}
static void errors(void) {
    CHECK(kwin_process_write_error(&client.p,0xdeadbeef));
    const u64 e=CALL(_errno,0,0,0,0);
    CHECK(e==KWIN_CRT_ERRNO_BASE && !error_at(e));
    CHECK(kwin_crtstrings_error(&client.crt,&client.p,56));
    CHECK(error_at(e)==56);
    CHECK(!kwin_crtstrings_error(&client.crt,&other.p,72));
    CHECK(kwin_crtstrings_error(&other.crt,&other.p,73));
    CHECK(error_at(e)==56);
    u32 other_error;
    CHECK(kwin_vm_read(other.p.vm,&other_error,e,4) && other_error==73);
    struct kwin_thread_view t={.teb=LOW+10*PG,.tid=12};
    client.p.active=&t;
    const u64 e2=CALL(_errno,0,0,0,0);
    CHECK(e!=e2 && !error_at(e2));
    CHECK(kwin_crtstrings_error(&client.crt,&client.p,96));
    CHECK(error_at(e2)==96 && error_at(e)==56);
    t.tid=13; DENY(_errno,0,0,0,0); t.tid=12;
    t.teb+=PG; DENY(_errno,0,0,0,0); t.teb-=PG;
    CHECK(kwin_crtstrings_drop_thread(&client.crt,&client.p));
    CHECK(!error_at(e2));
    t.tid=13; CHECK(CALL(_errno,0,0,0,0)==e2);
    CHECK(kwin_crtstrings_drop_thread(&client.crt,&client.p));
    t.teb=HOLE; DENY(_errno,0,0,0,0);
    for (u32 i=1;i<=KWIN_CRT_THREADS;i++) {
        t.teb=HUGE+i*PG; t.tid=1000+i;
        if (i==KWIN_CRT_THREADS) DENY(_errno,0,0,0,0);
        else CHECK(CALL(_errno,0,0,0,0)==e+4*i);
    }
    for (u32 i=1;i<KWIN_CRT_THREADS;i++) {
        t.teb=HUGE+i*PG; t.tid=1000+i;
        CHECK(kwin_crtstrings_drop_thread(&client.crt,&client.p));
    }
    client.p.active=NULL;
    CHECK(CALL(_errno,0,0,0,0)==e && error_at(e)==56);
    u32 error;
    CHECK(kwin_process_read_error(&client.p,&error) && error==0xdeadbeef);
}

static void heap_ops(void) {
    const u64 e=CALL(_errno,0,0,0,0);
    CHECK(!CALL(_set_new_mode,1,0,0,0)); CHECK(CALL(_set_new_mode,1,0,0,0)==1);
    DENY(_set_new_mode,2,0,0,0);
    CHECK(!CALL(_callnewh,4096,0,0,0));
    CHECK(!CALL(free,0,0,0,0)); CHECK(error_at(e)==56);
    u64 p=CALL(malloc,0,0,0,0);
    CHECK(p && !(p&15)); CHECK(!CALL(free,p,0,0,0));
    p=CALL(calloc,64,16,0,0);
    CHECK(p && !(p&15)); matches(p,(u8[1024]){0},1024);
    CHECK(kwin_vm_check(vm,p,1024,RW) && !kwin_vm_check(vm,p,1024,KWIN_VM_X));
    ascii(p,"keep");
    const u64 barrier=CALL(malloc,512,0,0,0);
    CHECK(barrier && barrier!=p);
    u64 moved=CALL(realloc,p,2048,0,0);
    CHECK(moved && moved!=p);
    matches(moved,"keep",5);
    DENY(free,p,0,0,0); DENY(free,moved+1,0,0,0);
    DENY(realloc,DATA,24,0,0);
    CHECK(!CALL(realloc,moved,UINT64_MAX,0,0));
    CHECK(error_at(e)==12); matches(moved,"keep",5);
    CHECK(!CALL(realloc,moved,0,0,0));
    CHECK(!CALL(free,barrier,0,0,0));
    CHECK(!CALL(calloc,(UINT64_MAX/2u)+1u,2,0,0));
    CHECK(!CALL(calloc,2,UINT64_MAX,0,0));
    CHECK(!CALL(malloc,UINT64_MAX,0,0,0));
    CHECK(error_at(e)==12);
    p=CALL(realloc,0,64,0,0); CHECK(p && !CALL(free,p,0,0,0));
    CHECK(CALL(_set_new_mode,0,0,0,0)==1);
    p=CALL(RtlAllocateHeap,KWIN_HEAP_VA,8,384,0); CHECK(p);
    matches(p,(u8[384]){0},384); ascii(p,"native");
    CHECK(!CALL(RtlFreeHeap,KWIN_HEAP_VA,0,p+1,0));
    CHECK(!CALL(RtlFreeHeap,0,0,p,0));
    CHECK(!CALL(RtlAllocateHeap,0,0,512,0));
    DENY(RtlAllocateHeap,KWIN_HEAP_VA,4,512,0);
    DENY(RtlReAllocateHeap,KWIN_HEAP_VA,64,p,512);
    DENY(RtlFreeHeap,KWIN_HEAP_VA,2,p,0);
    CHECK(!CALL(RtlReAllocateHeap,KWIN_HEAP_VA,0,p,UINT64_MAX));
    CHECK(CALL(RtlReAllocateHeap,KWIN_HEAP_VA,24,p,512)==p);
    matches(p,"native",7); matches(p+384,(u8[128]){0},128);
    CHECK(CALL(RtlFreeHeap,KWIN_HEAP_VA,0,p,0));
    CHECK(!CALL(RtlFreeHeap,KWIN_HEAP_VA,0,p,0));
    CHECK(!CALL(RtlAllocateHeap,KWIN_HEAP_VA,0,UINT64_MAX,0));
    CHECK(error_at(e)==12);
    u32 error;
    CHECK(kwin_process_read_error(&client.p,&error) && error==0xdeadbeef);
    wide(DATA,"wide copy");
    p=CALL(_wcsdup,DATA,0,0,0);
    CHECK(p && p!=DATA); want_wide(p,"wide copy");
    wide(DATA,"modified"); want_wide(p,"wide copy");
    CHECK(!CALL(free,p,0,0,0));
    DENY(_wcsdup,HOLE,0,0,0);
}
static void characters(void) {
    for (u32 c=0;c<=255;c++) {
        const bool lower=c>='a' && c<='z',upper=c>='A' && c<='Z';
        const bool space=c==' ' || (c>=9 && c<=13);
        const bool hex=(c>='0' && c<='9') || (c>='a' && c<='f') || (c>='A' && c<='F');
        CHECK(!!CALL(islower,c,0,0,0)==lower);
        CHECK(!!CALL(isupper,c,0,0,0)==upper);
        CHECK(!!CALL(isspace,c,0,0,0)==space);
        CHECK(!!CALL(isxdigit,c,0,0,0)==hex);
        CHECK(CALL(tolower,c,0,0,0)==(upper?c+32:c));
        CHECK(CALL(towlower,c,0,0,0)==(upper?c+32:c));
    }
    CHECK(!CALL(isupper,UINT32_MAX,0,0,0));
    CHECK(CALL(tolower,UINT32_MAX,0,0,0)==UINT32_MAX);
    CHECK(CALL(towlower,0x431,0,0,0)==0x431);
    CHECK(CALL(towlower,0xffff,0,0,0)==0xffff);
    DENY(islower,256,0,0,0); DENY(tolower,UINT32_MAX-1u,0,0,0);
}
static void strings(void) {
    const u64 odd=LOW+PG-7;
    ascii(TOP-3,"AZ"); CHECK(CALL(strlen,TOP-3,0,0,0)==2);
    ascii(OTHER,"az"); CHECK(!CALL(_stricmp,TOP-3,OTHER,0,0));
    CHECK((i32)CALL(strcmp,TOP-3,OTHER,0,0)<0);
    CHECK((i32)CALL(strcmp,OTHER,TOP-3,0,0)>0);
    CHECK(!CALL(strncmp,HOLE,OTHER,0,0));
    CHECK(!CALL(wcsncmp,HOLE,OTHER,0,0));
    CHECK(!CALL(_wcsnicmp,HOLE,OTHER,0,0));
    put(TOP-2,"ab",2); ascii(DATA,"abz");
    CHECK(CALL(strnlen,TOP-2,2,0,0)==2);
    CHECK(CALL(__strncnt,TOP-2,2,0,0)==2);
    CHECK(!CALL(strncmp,TOP-2,DATA,2,0));
    DENY(strlen,TOP-2,0,0,0); DENY(strnlen,TOP-2,3,0,0);
    DENY(__strncnt,TOP-2,3,0,0); DENY(strncmp,TOP-2,DATA,3,0);
    ascii(DATA,"hello"); CHECK(CALL(strnlen,DATA,UINT64_MAX,0,0)==5);
    CHECK(CALL(__strncnt,DATA,9,0,0)==5);
    CHECK(CALL(strcpy,OTHER,DATA,0,0)==OTHER); matches(OTHER,"hello",6);
    CHECK(CALL(strncpy,OTHER,DATA,9,0)==OTHER);
    matches(OTHER,"hello\0\0\0",9);
    ascii(OTHER,"xxxx"); CHECK(CALL(strncpy,OTHER,DATA,3,0)==OTHER);
    matches(OTHER,"helx",5);
    CHECK(CALL(strncpy,OTHER,HOLE,0,0)==OTHER);
    CHECK(!CALL(strcpy_s,OTHER,6,DATA,0)); matches(OTHER,"hello",6);
    DENY(strcpy_s,OTHER,5,DATA,0); DENY(strcpy_s,OTHER,0,DATA,0);
    DENY(strcpy,DATA+1,DATA,0,0); DENY(strncpy,DATA+3,DATA,8,0);
    DENY(strncpy,DATA,OTHER,UINT64_MAX,0); DENY(strcpy,APP+PG,DATA,0,0);
    wide(odd,"abraCadabra"); wide(WIDE,"ABRACADABRA");
    CHECK(CALL(wcslen,odd,0,0,0)==11 && CALL(wcsnlen,odd,5,0,0)==5);
    CHECK((i32)CALL(wcscmp,odd,WIDE,0,0)>0);
    CHECK((i32)CALL(wcsncmp,WIDE,odd,1,0)<0);
    CHECK(!CALL(_wcsnicmp,WIDE,odd,123,0));
    CHECK(!CALL(_wcsupr_s,odd,12,0,0));
    CHECK(!CALL(wcscmp,odd,WIDE,0,0));
    DENY(_wcsupr_s,odd,11,0,0);
    CHECK(CALL(wcscpy,OTHER,WIDE,0,0)==OTHER); want_wide(OTHER,"ABRACADABRA");
    CHECK(CALL(wcsncpy,OTHER,WIDE,15,0)==OTHER);
    matches(OTHER+22,(u8[8]){0},8);
    wide(WIDE,"yes"); wide(OTHER,"terday");
    CHECK(!CALL(wcscat_s,WIDE,10,OTHER,0)); want_wide(WIDE,"yesterday");
    DENY(wcscat_s,WIDE,10,OTHER,0); DENY(wcscat_s,WIDE,8,OTHER,0);
    CHECK(!CALL(wcscpy_s,WIDE,7,OTHER,0)); want_wide(WIDE,"terday");
    CHECK(!CALL(wcsncpy_s,WIDE,4,OTHER,3)); want_wide(WIDE,"ter");
    CHECK(!CALL(wcsncpy_s,WIDE,7,OTHER,UINT64_MAX)); want_wide(WIDE,"terday");
    CHECK(CALL(wcsncpy_s,WIDE,4,OTHER,UINT64_MAX)==80); want_wide(WIDE,"ter");
    CHECK(CALL(wcsncpy_s,WIDE,1,OTHER,UINT64_MAX)==80); want_wide(WIDE,"");
    CHECK(!CALL(wcsncpy_s,WIDE,7,0,0)); want_wide(WIDE,"");
    DENY(wcsncpy_s,WIDE,4,OTHER,4); DENY(wcsncpy_s,WIDE,0,OTHER,1);
    DENY(wcscpy_s,OTHER+2,20,OTHER,0);
    wide(TOP-6,"xy"); CHECK(CALL(wcslen,TOP-6,0,0,0)==2);
    put(TOP-2,"xy",2); CHECK(CALL(wcsnlen,TOP-2,1,0,0)==1);
    DENY(wcslen,TOP-2,0,0,0); DENY(wcslen,TOP-1,0,0,0);
    DENY(wcslen,UINT64_MAX,0,0,0); DENY(strnlen,0,1,0,0);
    u8 ff[4096]; memset(ff,0xff,sizeof ff);
    for (u32 i=0;i<KWIN_CRT_SCAN_BYTES;i+=4096) put(HUGE+i,ff,4096);
    DENY(strlen,HUGE,0,0,0);
    CHECK(CALL(strnlen,HUGE,KWIN_CRT_SCAN_BYTES,0,0)==KWIN_CRT_SCAN_BYTES);
    CHECK(CALL(wcsnlen,HUGE,KWIN_CRT_SCAN_BYTES/2,0,0)==KWIN_CRT_SCAN_BYTES/2);
    DENY(wcsnlen,HUGE,KWIN_CRT_SCAN_BYTES,0,0);
}

static void searches(void) {
    ascii(DATA,"one/two"); ascii(OTHER,"/:");
    CHECK(CALL(strcspn,DATA,OTHER,0,0)==3);
    ascii(OTHER,""); CHECK(CALL(strcspn,DATA,OTHER,0,0)==7);
    wide(DATA,"one/two"); wide(OTHER,"/:");
    CHECK(CALL(wcspbrk,DATA,OTHER,0,0)==DATA+6);
    wide(OTHER,"@"); CHECK(!CALL(wcspbrk,DATA,OTHER,0,0));
    put(DATA,(u16[]){'A',0xffff,0x401,0x1234,0},10);
    put(OTHER,(u16[]){0x401,0x4321,0},6);
    CHECK(CALL(wcspbrk,DATA,OTHER,0,0)==DATA+4);
    wide(DATA,"..first:second|third.."); wide(OTHER,".:"); wide(WIDE,"A/B");
    CHECK(CALL(wcstok_s,DATA,OTHER,A,0)==DATA+4);
    want_wide(DATA+4,"first"); CHECK(ptr_at(A)==DATA+16);
    wide(OTHER,"/"); CHECK(CALL(wcstok_s,WIDE,OTHER,B,0)==WIDE);
    want_wide(WIDE,"A"); CHECK(ptr_at(B)==WIDE+4);
    wide(OTHER,"|");
    CHECK(CALL(wcstok_s,0,OTHER,A,0)==DATA+16);
    want_wide(DATA+16,"second"); CHECK(ptr_at(A)==DATA+30);
    wide(OTHER,".");
    CHECK(CALL(wcstok_s,0,OTHER,A,0)==DATA+30);
    want_wide(DATA+30,"third"); CHECK(!CALL(wcstok_s,0,OTHER,A,0));
    CHECK(!CALL(wcstok_s,0,OTHER,A,0));
    CHECK(CALL(wcstok_s,0,OTHER,B,0)==WIDE+4); want_wide(WIDE+4,"B");
    CHECK(!CALL(wcstok_s,0,OTHER,B,0));
    wide(DATA,".a.b");
    DENY(wcstok_s,DATA,OTHER,APP,0); want_wide(DATA,".a.b");
    DENY(wcstok_s,DATA,OTHER,DATA,0); want_wide(DATA,".a.b");
    DENY(wcstok_s,0,OTHER,0,0); DENY(wcstok_s,DATA,HOLE,A,0);
    wide(DATA,"..."); CHECK(!CALL(wcstok_s,DATA,OTHER,A,0));
    CHECK(ptr_at(A)==DATA+6);
    wide(OTHER,""); CHECK(CALL(wcstok_s,DATA,OTHER,A,0)==DATA);
    want_wide(DATA,"...");
}

#ifdef KWIN_CRT_GRAPH
#ifndef KWIN_HAVE_LINK_INSPECT
static uint64_t reject(void *ctx,const char *dll,const char *name,uint16_t ord) {
    (void)ctx; (void)dll; (void)name; (void)ord;
    return 0;
}
#endif
/* Audit using the original hashes and the launcher's PE inspector. Do not
 * publish a single IAT entry, map a PE, or execute a guest instruction. */
static struct kwin_link_workspace work;
static bool seen[0x400];
static void graph(const char *dir) {
    static const char *names[]={"firefox.exe","mozglue.dll","msvcp140.dll",
                                "vcruntime140.dll","vcruntime140_1.dll"};
    static const u32 counts[][2]={{14,15},{4,24},{0,15},{0,5},{0,4}};
    for (u32 j=0;j<ARRAY_LEN(names);j++) {
        char path[2048];
        int n=snprintf(path,sizeof path,"%s/%s",dir,names[j]);
        CHECK(n>0 && (size_t)n<sizeof path);
        FILE *f=fopen(path,"rb"); CHECK(f && !fseek(f,0,SEEK_END));
        long len=ftell(f); CHECK(len>0 && len<KWIN_PE_MAX_BYTES && !fseek(f,0,SEEK_SET));
        size_t bytes=(size_t)len;
        u8 *raw=malloc(bytes); CHECK(raw && fread(raw,1,bytes,f)==bytes && !fclose(f));
        struct kwin_pe_plan p;
        CHECK(!kwin_pe_parse(raw,bytes,&p));
        u8 *img=malloc(p.image_size); CHECK(img);
        CHECK(!kwin_pe_stage(raw,bytes,&p,p.image_base,img,p.image_size));
        free(raw);
        u8 *saved=malloc(p.iat_size); CHECK(saved); memcpy(saved,img+p.iat_rva,p.iat_size);
#ifdef KWIN_HAVE_LINK_INSPECT
        CHECK(kwin_link_inspect(&p,img,p.image_size,&work)==KWIN_LINK_OK);
#else
        CHECK(kwin_link_bind(&p,img,p.image_size,reject,NULL,&work)==KWIN_LINK_UNRESOLVED);
#endif
        u32 nt=0,crt=0,k=0;
        for (u32 i=0;i<work.table_count;i++) {
            const struct kwin_link_table *t=&work.tables[i];
            char dll[KWIN_LINK_MAX_DLL];
            CHECK(kdbasename((const char *)img+t->dll,t->dll_bytes,dll));
            for (u32 b=0;b+8<t->bytes;b+=8) {
                CHECK(k<work.slot_count);
                const struct kwin_link_slot *slot=&work.slots[k++];
                const char *name=slot->name_bytes?(const char *)img+slot->name_rva+2:NULL;
                const u16 ord=name?0:(u16)slot->name_rva;
                const u64 a=kwin_ntstrings_import(&client.nt,dll,name,ord);
                const u64 c=kwin_crtstrings_import(&client.crt,dll,name,ord);
                CHECK(!a || !c);
                if (!a && !c) continue;
                if (a) ++nt; else ++crt;
                u64 target=a?a:c;
                CHECK(target>=KWIN_THUNK_VA && target<KWIN_THUNK_VA+KWIN_THUNK_BYTES);
                CHECK((target-KWIN_THUNK_VA)%KWIN_THUNK_LEN==0);
                CHECK(kwin_vm_check(vm,target,KWIN_THUNK_LEN,RX));
                CHECK(!kwin_vm_check(vm,target,KWIN_THUNK_LEN,KWIN_VM_W));
                u32 op=(u32)((target-KWIN_THUNK_VA)/KWIN_THUNK_LEN)+KWIN_OP_LOW;
                CHECK((a && op>=0x380 && op<=0x38d) || (c && kwin_crtstrings_op(op)));
                seen[op]=true;
            }
        }
        printf("%s: %u NT-string + %u CRT/heap service slots of %u; IAT untouched\n",names[j],nt,crt,k);
        CHECK(k==work.slot_count && nt==counts[j][0] && crt==counts[j][1]);
        CHECK(!memcmp(saved,img+p.iat_rva,p.iat_size));
        free(saved); free(img);
    }
#define CRT_SEEN(name,id,argc,provider) CHECK(seen[id]);
    KWIN_CRTSTR_APIS(CRT_SEEN)
#undef CRT_SEEN
#define NT_SEEN(name,id,argc) CHECK(seen[id]);
    KWIN_NTSTR_APIS(NT_SEEN)
#undef NT_SEEN
}
#endif
#ifdef KWIN_VM_SEC_BASE
static void aliases(void) {
    const u64 low=KWIN_VM_SEC_BASE,high=low+KWIN_VM_SEC_BYTES;
    CHECK(kwin_vm_section_init(vm,0,2,true));
    CHECK(kwin_vm_section_bind(vm,0,0,0,2,RW));
    CHECK(kwin_vm_section_bind(vm,1,0,0,2,RW));
    ascii(low,"alias check");
    DENY(strcpy,high+1,low,0,0); DENY(strncpy,high+1,low,8,0);
    DENY(strcpy_s,high+1,32,low,0); matches(low,"alias check",12);
    CHECK(CALL(strcpy,high+12,low,0,0)==high+12);
    matches(low+12,"alias check",12);
    wide(low,"alias"); wide(OTHER,"i");
    DENY(wcscpy,high+2,low,0,0); DENY(wcsncpy,high+2,low,4,0);
    DENY(wcscpy_s,high+2,12,low,0); DENY(wcsncpy_s,high+2,12,low,3);
    DENY(wcscat_s,high,12,low,0);
    DENY(wcstok_s,low,OTHER,high,0);
    DENY(wcstok_s,low,high+4,A,0);
    want_wide(low,"alias");
    CHECK(!CALL(wcscpy_s,high+12,12,low,0)); want_wide(low+12,"alias");
    CHECK(kwin_vm_section_unbind(vm,1)); CHECK(kwin_vm_section_unbind(vm,0));
}
#endif

int main(int argc,char **argv) {
    kwin_vm_test_cr3=(u64)(uintptr_t)root;
    setup(&client); setup(&other); vm=client.p.vm;
    gates(); errors(); heap_ops(); characters(); strings(); searches();
#ifdef KWIN_VM_SEC_BASE
    aliases();
#endif
#ifdef KWIN_CRT_GRAPH
    CHECK(argc==2); graph(argv[1]);
#else
    (void)argv; CHECK(argc==1);
#endif
    u32 error;
    CHECK(kwin_process_read_error(&client.p,&error) && error==0xdeadbeef);
    release(&other); release(&client);
    CHECK(!live);
    printf("CRT strings: %u checks, 40 exact services, two VMs, no leaked VM resources\n",assertions);
}
