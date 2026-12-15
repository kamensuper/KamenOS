/* Host-only: route lookup, link atomicity, and real virtual mappings.
 * Never execute the PE images on the host. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kwin_apiset.h"
#include "kwin_invoke.h"
#include "kwin_bind.h"
#include "../dll/kwin_dll_vm.h"
#include "../dll/kwin_bytes.h"
#include "fixture.h"
#define CHECK(test) do { ++assertions; if (!(test)) { \
    fprintf(stderr,"kwin_apiset:%d %s\n",__LINE__,#test); exit(1); } } while (0)
#define PG 4096u
#define CORE 0x60000000ull
#define EXE 0x400000ull
#define DATA 0x70000000ull
#define DLL 0x180000000ull
#define PATH "C:\\KamenOS\\"
#define KPATH "C:\\Windows\\System32\\KERNEL32.dll"
#define MAX_BYTES (128u*1024u)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
static _Alignas(4096) u64 kernel_root[512];
static unsigned assertions,live;
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); if (p) ++live; return p; }
void kfree(void *p) { CHECK(live && p); --live; free(p); }
void klog(const char *fmt,...) { (void)fmt; CHECK(false); }

static struct kwin_dll_registry reg;
static struct kwin_link_workspace work;
static struct kwin_pe_plan plan;
static u8 first[MAX_BYTES],staged[MAX_BYTES];
static kwin_vm *vm;
static int missing=-1;
static bool address_mismatch;
static u64 resolve(void *ctx,const char *dll,const char *name,u16 ord) {
    (void)ctx;
    if (strcmp(dll,"kernel32.dll") || !name || ord) return 0;
    if (!strcmp(name,"ExitProcess")) return CORE+KWIN_EXITPROCESS_OFF;
    for (u32 j=0;j<KWIN_CONTRACT_FUNCTIONS;j++) {
        const struct kwin_contract_function *f=&kwin_contracts[j];
        if (!strcmp(name,f->name)) {
            if (missing==(int)j) return address_mismatch?DATA:0;
            return kwin_invoke_address(f->op);
        }
    }
    return 0;
}
static void create(void) {
    CHECK(!live);
    vm=kwin_vm_create();
    CHECK(vm && kwin_vm_map(vm,CORE,PG,RX,NULL,0));
    CHECK(kwin_vm_map(vm,DATA,PG,RW,NULL,0));
    CHECK(!kwin_dll_init(&reg,PATH "Contracts.exe",EXE,0x6000,0x1000,resolve,NULL));
    CHECK(!kwin_apiset_enable(&reg,vm)); /* no builtin */
    CHECK(!kwin_dll_builtin(&reg,KPATH,CORE,3*PG));
    CHECK(!kwin_apiset_enable(&reg,vm)); /* no mapped implementation */
    CHECK(!reg.route);
}
static void release(void) {
    kwin_vm_destroy(vm);
    vm=NULL;
    CHECK(!live);
}
static void denied(void) {
    for (u32 k=0;k<3;k++) {
        create();
        const u32 perms[]={KWIN_VM_R,RW,RX};
        CHECK(kwin_vm_map(vm,KWIN_THUNK_VA,KWIN_THUNK_BYTES,perms[k],NULL,0));
        CHECK(!kwin_apiset_enable(&reg,vm)); /* address or bytes aren't the service */
        CHECK(!reg.route);
        release();
    }
    create();
    CHECK(kwin_invoke_map(vm));
    for (u32 i=0;i<KWIN_CONTRACT_FUNCTIONS;i++) {
        missing=(int)i;
        address_mismatch=false;
        CHECK(!kwin_apiset_enable(&reg,vm) && !reg.route);
        address_mismatch=true;
        CHECK(!kwin_apiset_enable(&reg,vm) && !reg.route);
    }
    missing=-1;
    CHECK(!kwin_dll_builtin(&reg,PATH "api-ms-win-core-heap-l1-1-0.dll",DLL,PG));
    CHECK(!kwin_apiset_enable(&reg,vm) && !reg.route);
    release();
    create();
    CHECK(kwin_invoke_map(vm));
    CHECK(kwin_vm_seal(vm));
    CHECK(!kwin_apiset_enable(&reg,vm) && !reg.route);
    release();
    create();
    CHECK(kwin_invoke_map(vm));
    CHECK(!kwin_dll_link(&reg,&work));
    CHECK(!kwin_apiset_enable(&reg,vm) && !reg.route);
    release();
}
static void matrix(void) {
    u32 count=0;
    char upper[128],changed[128];
    for (u32 i=0;i<KWIN_CONTRACT_FUNCTIONS;i++) {
        const struct kwin_contract_function *f=&kwin_contracts[i];
        struct kwin_dll_module *host=kwin_dll_find(&reg,f->contract);
        CHECK(host==&reg.modules[1] && host->kind==KWIN_DLL_BUILTIN);
        CHECK(!kwin_dll_resolve(&reg,f->contract,NULL,1));
        CHECK(!kwin_dll_resolve(&reg,f->contract,NULL,0));
        CHECK(!kwin_dll_resolve(&reg,f->contract,f->name,2));
        CHECK(!kwin_dll_resolve(&reg,f->contract,"ExitProcess",0));
        CHECK(!kwin_dll_resolve(&reg,f->contract,"ContractData",0));
        CHECK(!kwin_dll_resolve(&reg,f->contract,"",0));
        if (!i || strcmp(kwin_contracts[i-1].contract,f->contract)) ++count;
        size_t n=strlen(f->contract);
        CHECK(n<sizeof upper && n>7);
        for (size_t j=0;j<=n;j++) {
            char c=f->contract[j];
            upper[j]=c>='a'&&c<='z'?(char)(c-'a'+'A'):c;
        }
        CHECK(kwin_dll_find(&reg,upper)==host);
        upper[n-4]=0; /* optional suffix */
        CHECK(kwin_dll_resolve(&reg,upper,f->name,0)==kwin_invoke_address(f->op));
        for (size_t j=0;j<n;j++) {
            memcpy(changed,f->contract,n+1);
            changed[j]='z'; /* skip substitution if unchanged */
            if (changed[j]!=f->contract[j]) {
                CHECK(!kwin_dll_find(&reg,changed));
                CHECK(!kwin_dll_resolve(&reg,changed,f->name,0));
            }
        }
        size_t len=strlen(f->name);
        CHECK(len<sizeof changed);
        for (size_t j=0;j<len;j++) {
            memcpy(changed,f->name,len+1);
            changed[j]='_';
            CHECK(!kwin_dll_resolve(&reg,f->contract,changed,0));
        }
        for (u32 j=0;j<KWIN_CONTRACT_FUNCTIONS;j++) {
            const struct kwin_contract_function *other=&kwin_contracts[j];
            u64 va=kwin_dll_resolve(&reg,f->contract,other->name,0);
            CHECK(va==(!strcmp(f->contract,other->contract)?kwin_invoke_address(other->op):0));
        }
    }
    CHECK(count==KWIN_CONTRACT_COUNT);
    const char *invalid[]={
        "api-ms-win-core-errorhandling-l1-1-02.dll","api-ms-win-core-sysinfo-l1-1-9",
        "api-ms-win-core-memory-l1-1-0.dll.dll","ext-ms-win-core-heap-l1-1-0.dll",
        "api-ms-win-crt-runtime-l1-1-0.dll","api-ms-win-core-winrt-l1-1-0.dll",
        "api-ms-win-core-heap-l1-1-0.dll.","..\\api-ms-win-core-heap-l1-1-0.dll",
        "C:\\Windows\\System32\\api-ms-win-core-heap-l1-1-0.dll"
    };
    for (u32 i=0;i<ARRAY_LEN(invalid);i++) CHECK(!kwin_dll_find(&reg,invalid[i]));
}
static void client(const u8 *file,size_t size,bool good) {
    CHECK(!kwin_pe_parse(file,size,&plan) && !kwin_pe_check_start(&plan,true));
    CHECK(!kwin_pe_stage(file,size,&plan,EXE,staged,sizeof staged));
    memcpy(first,staged,plan.image_size);
    enum kwin_link_status rc=kwin_link_bind(&plan,staged,sizeof staged,kwin_dll_resolve,&reg,&work);
    if (!good) {
        CHECK(rc==KWIN_LINK_UNRESOLVED);
        CHECK(!memcmp(staged,first,plan.image_size));
        return;
    }
    CHECK(!rc && work.table_count==10 && work.slot_count==38);
    u64 found=0;
    for (u32 i=0;i<work.slot_count;i++) {
        u64 va=work.slots[i].target;
        CHECK(kwin_vm_check(vm,va,1,RX) && !kwin_vm_check(vm,va,1,KWIN_VM_W));
        if (va==CORE+KWIN_EXITPROCESS_OFF) continue;
        u32 k=0;
        while (k<37 && va!=kwin_invoke_address(kwin_contracts[k].op)) ++k;
        CHECK(k<37 && !(found&(1ull<<k)));
        found|=1ull<<k;
    }
    CHECK(found==((1ull<<37)-1));
}
static void accepted(void) {
    create();
    CHECK(kwin_invoke_map(vm));
    client(api_client,sizeof api_client,false); /* disabled by default */
    CHECK(kwin_apiset_enable(&reg,vm) && reg.route);
    CHECK(!kwin_apiset_enable(&reg,vm));
    CHECK(kwin_dll_builtin(&reg,PATH "api-ms-win-core-heap-l1-1-0.dll",DLL,PG)==KWIN_DLL_PATH);
    CHECK(kwin_dll_builtin(&reg,PATH "EXT-UNKNOWN.dll",DLL,PG)==KWIN_DLL_PATH);
    CHECK(kwin_dll_stage(&reg,PATH "data.dll",api_data,sizeof api_data,DLL,&plan,
                         staged,sizeof staged)==KWIN_DLL_EXPORTS && reg.count==2);
    matrix();
    CHECK(!kwin_dll_link(&reg,&work));
    client(api_client,sizeof api_client,true);
    client(api_badversion,sizeof api_badversion,false);
    client(api_badsymbol,sizeof api_badsymbol,false);
    CHECK(kwin_vm_seal(vm));
    u64 args[12]={DATA},value=0;
    u32 error=0;
    for (u32 j=0;j<KWIN_CONTRACT_FUNCTIONS;j++) {
        const char *s=kwin_contracts[j].contract;
        CHECK(kwin_vm_write(vm,DATA,s,strlen(s)+1));
        CHECK(kwin_dll_call(&reg,vm,0x243,args,&value,&error) && value==CORE);
        CHECK(reg.modules[1].refs==1);
        args[0]=CORE;
        CHECK(kwin_dll_call(&reg,vm,0x245,args,&value,&error) && value==1);
        CHECK(!reg.modules[1].refs);
        args[0]=DATA;
    }
    release();
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(kernel_root);
    denied(); accepted();
    printf("kwin_apiset: %u checks, 37x37 function matrix, 9 exact contracts, 0 live mappings\n",
           assertions);
    return 0;
}
