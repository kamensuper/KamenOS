/* Data-only host test. KamenOS provider opcodes are checked, not executed.
 * Real namespace routing is verified independently by the QEMU loader. */
#include "compat/firefox/kwin_ff_moz.h"
#include "compat/dll/kwin_bytes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks,live;
#define C(x) do { ++checks; if (!(x)) { fprintf(stderr,"runtime:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
static _Alignas(4096) u64 root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); C(p); ++live; return p; }
void kfree(void *p) { C(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; C(false); }
static u8 raw_a[KFR_RAW],image_a[KFR_SIZE];
static u8 raw_b[KFP_RAW],image_b[KFP_SIZE];
static u8 raw_c[KFC_RAW],image_c[KFC_SIZE];
static u8 raw_m[KFM_RAW],image_m[KFM_SIZE],dest[KFM_ALL];
static struct kwin_link_workspace workspace;
static struct kwin_pe_plan plan[4];
static struct kwin_ff_moz proof;
static struct kwin_ff_pair_input items[4];
struct symbol { const char *name; u32 op; };
static const struct symbol imports[]={
    {"GetCurrentProcessId",0x200},{"GetCurrentThreadId",0x201},{"GetLastError",0x204},
    {"SetLastError",0x205},{"GetModuleHandleW",0x241},{"GetModuleFileNameW",0x247},
    {"LoadLibraryExW",0x24b},{"terminate",0x252},{"abort",0x253},
    {"__stdio_common_vsprintf",0x256},{"__stdio_common_vsprintf_s",0x257},
    {"RtlPcToFileHeader",0x2ad},{"EncodePointer",0x2ae},{"InterlockedPushEntrySList",0x2b1},
    {"InterlockedFlushSList",0x2b2},{"FlsAlloc",0x2c1},{"FlsFree",0x2c2},
    {"FlsGetValue",0x2c3},{"FlsSetValue",0x2c4},{"QueryPerformanceCounter",0x300},
    {"GetSystemTimeAsFileTime",0x304},{"strncmp",0x39f},{"strcpy_s",0x3ad},
    {"malloc",0x3b2},{"calloc",0x3b3},{"free",0x3b5},{"RtlLookupFunctionEntry",0x3c9},
    {"RtlUnwindEx",0x3cd},{"RtlUnwind",0x3ce},{"RaiseException",0x3cf},
    {"InitializeCriticalSectionEx",0x3db},{"EnterCriticalSection",0x3dc},
    {"LeaveCriticalSection",0x3de},{"DeleteCriticalSection",0x3df},{"atol",0x3ec},
#define DIRECT(name,idx,rva,ord,gfid,site,branch) {#name,0}
#define API(name,op) {#name,op}
#include "../kwin_ff_trio_imports.inc"
#undef DIRECT
#undef API
};
static const struct symbol mozilla[]={
#define LOCAL(name,idx,rva,ord,gfid,width,first,n) {name,0}
#define API(name,op) {name,op}
#include "../kwin_ff_moz_imports.inc"
#undef API
#undef LOCAL
};
struct query { u32 calls,skip,wrong; };
static bool provider(void *ctx,const char *dll,const char *name,u16 ordinal,u64 *address) {
    struct query *q=ctx;
    C(q && !ordinal && dll && name && *name && address && strcmp(dll,"vcruntime140.dll"));
    ++q->calls;
    for (u32 j=0;j<ARRAY_LEN(mozilla);++j) {
        if (strcmp(mozilla[j].name,name)) continue;
        *address=q->calls==q->skip?0:kwin_invoke_address(mozilla[j].op);
        if (q->calls==q->wrong) *address=*address?*address+8:kwin_invoke_address(0x201);
        return true;
    }
    for (u32 j=0;j<ARRAY_LEN(imports);++j) {
        if (strcmp(imports[j].name,name)) continue;
        *address=q->calls==q->skip?0:kwin_invoke_address(imports[j].op);
        if (q->calls==q->wrong) *address=*address?*address+8:kwin_invoke_address(0x201);
        return true;
    }
    return false;
}
static bool audit(kwin_vm *vm,struct query *q) {
    q->calls=0;
    return kwin_ff_moz_audit(vm,items,&workspace,provider,q,&proof);
}
static bool bind(kwin_vm *vm,struct query *q,u8 *out,size_t bytes) {
    q->calls=0;
    return kwin_ff_moz_bind(vm,items,&workspace,provider,q,out,bytes,&proof);
}
static void setup(u32 i,const char *file,u8 *raw,size_t n,u8 *image,size_t bytes,u64 base) {
    FILE *f=fopen(file,"rb");
    C(f && fread(raw,1,n,f)==n && fgetc(f)==EOF && !fclose(f));
    C(!kwin_pe_parse(raw,n,plan+i));
    C(!kwin_pe_stage(raw,n,plan+i,base,image,bytes));
    items[i]=(struct kwin_ff_pair_input){plan+i,raw,image,n,bytes};
}
int main(int argc,char **argv) {
    C(argc==5);
    setup(0,argv[1],raw_a,sizeof raw_a,image_a,sizeof image_a,KFR_BASE);
    setup(1,argv[2],raw_b,sizeof raw_b,image_b,sizeof image_b,KFP_BASE);
    setup(2,argv[3],raw_c,sizeof raw_c,image_c,sizeof image_c,KFC_BASE);
    setup(3,argv[4],raw_m,sizeof raw_m,image_m,sizeof image_m,KFM_BASE);
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *vm=kwin_vm_create();
    struct query q={0};
    C(vm && !audit(vm,&q));
    C(kwin_invoke_map(vm));
    C(audit(vm,&q));
    u32 count=0;
    for (u32 j=0;j<KFM_COUNT;++j) count+=!!mozilla[j].op;
    C(q.calls==410 && proof.code==45 && proof.data==4 && proof.external==count);
    C(proof.fixups==644 && proof.sites==71 && proof.delayed==27);
    C(proof.trio.pair.local==5 && proof.trio.local==18 && proof.trio.pair.first.resolved==35);
    C(!kwin_ff_moz_service(&proof,"kernel32.dll","__CxxFrameHandler4",0));
    C(!kwin_ff_moz_route("vcruntime140.dll","__C_specific_handler"));
    C(!kwin_ff_moz_route("api-ms-win-crt-runtime-l1-1-0.dll","CreateThread"));
    C(kwin_ff_moz_route("api-ms-win-core-synch-l1-1-0.dll","EnterCriticalSection"));
    memset(dest,0x4a,sizeof dest);
    C(!bind(vm,&q,NULL,0));
    C(!bind(vm,&q,dest,sizeof dest-1));
    C(!bind(vm,&q,image_m,sizeof dest));
    C(!bind(vm,&q,(u8 *)&proof,sizeof dest));
    C(!bind(vm,&q,(u8 *)&workspace,sizeof dest));
    C(!bind(vm,&q,raw_m,sizeof dest));
    static const u32 changed[]={0,0x53640,0x52090,0xa2458,0xa2468,0xadff0,0xae040,
        0xaa9d8,0xaaad8,0xaaa30,0x7d1b7,0x92b60,0xae330,0xae49c,0x9ac90,0xa24f8,0xb6000,
        0xb8000,KFM_SIZE-1};
    for (u32 j=0;j<ARRAY_LEN(changed);++j) {
        image_m[changed[j]]^=1;C(!audit(vm,&q) && !q.calls);image_m[changed[j]]^=1;
    }
    raw_m[KFM_RAW-1]^=1; C(!audit(vm,&q)); raw_m[KFM_RAW-1]^=1;
    image_c[0x94608]^=1; C(!audit(vm,&q)); image_c[0x94608]^=1;
    image_b[0x4350]^=1; C(!audit(vm,&q)); image_b[0x4350]^=1;
    image_a[0x1a920]^=1; C(!audit(vm,&q)); image_a[0x1a920]^=1;
    ++plan[3].entry_rva; C(!audit(vm,&q)); --plan[3].entry_rva;
    --items[3].length; C(!audit(vm,&q)); ++items[3].length;
    /* Check every Mozilla service for a wrong ABI, one-at-a-time.
     * Sample missing-provider controls from the start, middle and end. */
    for (u32 j=225;j<=410;++j) {
        q.wrong=j;
        C(!audit(vm,&q));
        q.wrong=0;
    }
    for (u32 j=225;j<=410;j+=37) {
        q.skip=j;
        C(audit(vm,&q) && proof.external<count);
        C(!bind(vm,&q,dest,sizeof dest));
        q.skip=0;
    }
    q.wrong=411;
    C(!bind(vm,&q,dest,sizeof dest));
    q.wrong=0;
    for (u32 j=0;j<sizeof dest;++j) C(dest[j]==0x4a);
    C(audit(vm,&q));
    if (kwin_ff_moz_complete(&proof)) {
        C(bind(vm,&q,dest,sizeof dest) && count==186);
        for (u32 j=0;j<KFM_COUNT;++j)
            C(kd64(dest+KFC_ALL+proof.offsets[j])==proof.addresses[j]);
        C(kd64(dest+KFC_ALL+0xaaa30)==KFC_BASE+0x94608);
        C(kd64(dest+KFC_ALL+0xaaa48)==KFC_BASE+0x94670);
        C(kd64(dest+KFC_ALL+0xaab50)==KFR_BASE+0x1a920);
        C(kd64(dest+KFC_ALL+0xaaba8)==KFP_BASE+0x4350);
        C(!memcmp(dest+KFC_ALL,image_m,0xaa578));
        C(!memcmp(dest+KFC_ALL+0xaae38,image_m+0xaae38,KFM_SIZE-0xaae38));
    } else C(!bind(vm,&q,dest,sizeof dest));
    kwin_vm_destroy(vm);
    C(!live);
    printf("Mozilla ABI: %u checks, 644 fixed DIR64, %u/186 fixture descriptors, 45 code + 4 BSS, "
           "71 references, 27 unmodified delay entries. No DLL execution.\n",checks,count);
    return 0;
}
