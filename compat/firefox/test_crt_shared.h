/* Host-only fixture with KamenOS' real Win64 page, process and heap
 * implementations. No PE branch and no host OS command-line forwarding. */
#pragma once
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kwin_crtbytes.h"
#include "kwin_crtstrings.h"
#include "../dll/kwin_bytes.h"

#define CHECK(v) do { ++assertions; if (!(v)) {fprintf(stderr,"%s:%u: %s\n",__FILE__,__LINE__,#v);exit(1);} } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP-16*PG)
#define A (LOW+PG-7)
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
static kwin_vm *vm;
static struct kwin_process proc;
static struct kwin_crtstrings crt;
static struct kwin_memory *memory;
static const char name[]="C:\\Program Files\\Mozilla Firefox\\firefox.exe";
static void begin(const char *const *env,u32 count) {
    kwin_vm_test_cr3=(u64)(uintptr_t)root;
    vm=kwin_vm_create();
    CHECK(vm && kwin_vm_map(vm,APP,PG,KWIN_VM_R,"MZ",2));
    CHECK(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    CHECK(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    CHECK(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    CHECK(kwin_vm_map(vm,HUGE,KWIN_CRT_SCAN_BYTES+PG,RW,NULL,0));
    const struct kwin_startup_module mod={name,APP,2*PG,PG};
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,.stack_limit=LOW,.stack_top=TOP,
        .pid=9001,.tid=9901,.image_path=name,.directory="C:\\Mozilla",
        .env=env,.env_count=count,.modules=&mod,.module_count=1
    };
    CHECK(kwin_process_map(&proc,vm,&req));
    CHECK(kwin_invoke_map(vm) && kwin_crtstrings_enable(&crt,vm));
    memory=kwin_memory_open(&proc,2*PG);
    CHECK(memory);
}
static void seal(void) {
    CHECK(kwin_vm_seal(vm) && kwin_process_ready(&proc));
    CHECK(kwin_process_write_error(&proc,0xdeadbeef));
    CHECK(kwin_crtstrings_error(&crt,&proc,73));
}
static void finish(void) {
    u32 e;
    CHECK(kwin_process_read_error(&proc,&e) && e==0xdeadbeef);
    kwin_memory_close(memory);
    kwin_process_release(&proc);
    kwin_vm_destroy(vm);
    crt=(struct kwin_crtstrings){0}; vm=NULL;
    CHECK(!live);
}
static struct regs frame(u32 op,u64 a,u64 b,u64 c,u64 d) {
    return (struct regs){.rax=op,.rcx=a,.rdx=b,.r8=c,.r9=d,
                         .rip=kwin_invoke_address(op)+7,.cs=0x23,.ss=0x1b,.vec=0x80,
                         .rflags=0x202,.rsp=TOP-40};
}
static inline void put(u64 at,const void *ptr,u32 n) { CHECK(kwin_vm_write(vm,at,ptr,n)); }
static inline void matches(u64 at,const void *expected,u32 n) {
    u8 data[2048];
    CHECK(n<=sizeof data && kwin_vm_read(vm,data,at,n));
    CHECK(!memcmp(data,expected,n));
}
static inline u64 ptr_at(u64 at) { u64 v; CHECK(kwin_vm_read(vm,&v,at,8)); return v; }
static inline i32 error_at(u64 at) { i32 v; CHECK(kwin_vm_read(vm,&v,at,4)); return v; }
static inline void ascii(u64 at,const char *s) { put(at,s,(u32)strlen(s)+1); }
static inline void wide(u64 at,const char *s) {
    u16 bytes[1024]={0};
    CHECK(strlen(s)<ARRAY_LEN(bytes));
    for (u32 j=0;s[j];j++) bytes[j]=(u8)s[j];
    put(at,bytes,(u32)(2*(strlen(s)+1)));
}
static inline void want_wide(u64 at,const char *s) {
    u16 bytes[1024]={0};
    CHECK(strlen(s)<ARRAY_LEN(bytes));
    for (u32 j=0;s[j];j++) bytes[j]=(u8)s[j];
    matches(at,bytes,(u32)(2*(strlen(s)+1)));
}

#ifdef KWIN_CRT_GRAPH
typedef u64 (*test_resolver)(const char *,const char *,u16);
typedef bool (*test_owner)(u64);
static struct kwin_link_workspace work;
static bool seen[0x400];
static void graph(const char *dir,test_resolver resolve,test_owner owner,const u32 counts[5]) {
    static const char *names[]={"firefox.exe","mozglue.dll","msvcp140.dll",
                                "vcruntime140.dll","vcruntime140_1.dll"};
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
        CHECK(kwin_link_inspect(&p,img,p.image_size,&work)==KWIN_LINK_OK);
        u32 found=0,k=0;
        for (u32 i=0;i<work.table_count;i++) {
            const struct kwin_link_table *t=&work.tables[i];
            char dll[KWIN_LINK_MAX_DLL];
            CHECK(kdbasename((const char *)img+t->dll,t->dll_bytes,dll));
            for (u32 b=0;b+8<t->bytes;b+=8) {
                CHECK(k<work.slot_count);
                const struct kwin_link_slot *slot=&work.slots[k++];
                const char *symbol=slot->name_bytes?(const char *)img+slot->name_rva+2:NULL;
                const u16 ord=symbol?0:(u16)slot->name_rva;
                const u64 target=resolve(dll,symbol,ord);
                if (!target) continue;
                CHECK(!kwin_crtstrings_import(&crt,dll,symbol,ord));
                ++found;
                CHECK(target>=KWIN_THUNK_VA && target<KWIN_THUNK_VA+KWIN_THUNK_BYTES);
                CHECK((target-KWIN_THUNK_VA)%KWIN_THUNK_LEN==0);
                CHECK(kwin_vm_check(vm,target,KWIN_THUNK_LEN,RX));
                CHECK(!kwin_vm_check(vm,target,KWIN_THUNK_LEN,KWIN_VM_W));
                u32 op=(u32)((target-KWIN_THUNK_VA)/KWIN_THUNK_LEN)+KWIN_OP_LOW;
                CHECK(owner(op) && op<ARRAY_LEN(seen) && kcrt_exact(vm,op));
                seen[op]=true;
            }
        }
        printf("%s: %u exact service sites of %u; IAT untouched\n",names[j],found,k);
        CHECK(k==work.slot_count && found==counts[j]);
        CHECK(!memcmp(saved,img+p.iat_rva,p.iat_size));
        free(saved); free(img);
    }
}
#define CRT_SEEN(symbol,id,argc,provider) CHECK(seen[id]);
#endif
