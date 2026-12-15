/* Data-only host test. KamenOS provider opcodes are checked, not executed.
 * Real namespace routing is verified independently by the QEMU loader. */
#include "compat/firefox/kwin_ff_trio.h"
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
static u8 raw_c[KFC_RAW],image_c[KFC_SIZE],dest[KFC_ALL];
static struct kwin_link_workspace workspace;
static struct kwin_pe_plan plan[3];
static struct kwin_ff_trio proof;
static struct kwin_ff_pair_input items[3];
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
struct query { u32 calls,skip,wrong; };
static bool provider(void *ctx,const char *dll,const char *name,u16 ordinal,u64 *address) {
    struct query *q=ctx;
    C(q && !ordinal && dll && name && *name && address && strcmp(dll,"vcruntime140.dll"));
    ++q->calls;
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
    return kwin_ff_trio_audit(vm,items,&workspace,provider,q,&proof);
}
static bool bind(kwin_vm *vm,struct query *q,u8 *out,size_t bytes) {
    q->calls=0;
    return kwin_ff_trio_bind(vm,items,&workspace,provider,q,out,bytes,&proof);
}
static void setup(u32 i,const char *file,u8 *raw,size_t n,u8 *image,size_t bytes,u64 base) {
    FILE *f=fopen(file,"rb");
    C(f && fread(raw,1,n,f)==n && fgetc(f)==EOF && !fclose(f));
    C(!kwin_pe_parse(raw,n,plan+i));
    C(!kwin_pe_stage(raw,n,plan+i,base,image,bytes));
    items[i]=(struct kwin_ff_pair_input){plan+i,raw,image,n,bytes};
}
int main(int argc,char **argv) {
    C(argc==4);
    setup(0,argv[1],raw_a,sizeof raw_a,image_a,sizeof image_a,KFR_BASE);
    setup(1,argv[2],raw_b,sizeof raw_b,image_b,sizeof image_b,KFP_BASE);
    setup(2,argv[3],raw_c,sizeof raw_c,image_c,sizeof image_c,KFC_BASE);
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *vm=kwin_vm_create();
    struct query q={0};
    C(vm && !audit(vm,&q));
    C(kwin_invoke_map(vm));
    C(audit(vm,&q));
    u32 count=0;
    for (u32 j=KFR_COUNT+KFC_LOCAL;j<ARRAY_LEN(imports);++j) count+=!!imports[j].op;
    C(q.calls==224 && proof.local==18 && proof.external==count && proof.fixups==1013);
    C(proof.pair.local==5 && proof.pair.external==22 && proof.pair.first.resolved==35);
    C(proof.addresses[0]==KFR_BASE+0x1200 && proof.addresses[1]==KFR_BASE+0x1a920);
    C(proof.addresses[17]==KFP_BASE+0x4350);
    C(!kwin_ff_trio_service(&proof,"kernel32.dll","__CxxFrameHandler4",0));
    C(!kwin_ff_trio_route("vcruntime140.dll","__C_specific_handler"));
    C(!kwin_ff_trio_route("api-ms-win-crt-runtime-l1-1-0.dll","CreateThread"));
    memset(dest,0x4a,sizeof dest);
    C(!bind(vm,&q,NULL,0));
    C(!bind(vm,&q,dest,sizeof dest-1));
    C(!bind(vm,&q,image_c,sizeof dest));
    C(!bind(vm,&q,(u8 *)&workspace,sizeof dest));
    C(!bind(vm,&q,(u8 *)&proof,sizeof dest));
    C(!bind(vm,&q,(u8 *)items,sizeof dest));
    C(!bind(vm,&q,(u8 *)raw_a,sizeof dest));
    for (u32 j=1;j<=224;j++) {
        q.skip=j;
        C(audit(vm,&q) && q.calls==224 && !kwin_ff_trio_complete(&proof));
        C(!kwin_ff_trio_permits(&proof,0x200));
        C(!kwin_ff_trio_service(&proof,"kernel32.dll","GetCurrentProcessId",0));
        if (j==1 || j==57 || j==58 || j==113 || j==224) C(!bind(vm,&q,dest,sizeof dest));
        q.skip=0;
        q.wrong=j;
        C(!audit(vm,&q));
        q.wrong=0;
    }
    static const u32 changed[]={0,0x60710,0x609aa,0x60960,0x63000,0x63268,0x632f0,
                               0x63638,0x63648,0x927c0,0x96000,0x9c000,KFC_SIZE-1};
    for (u32 j=0;j<ARRAY_LEN(changed);++j) {
        image_c[changed[j]]^=1;C(!audit(vm,&q) && !q.calls);image_c[changed[j]]^=1;
    }
    raw_c[KFC_RAW-1]^=1; C(!audit(vm,&q)); raw_c[KFC_RAW-1]^=1;
    raw_b[KFP_RAW-1]^=1; C(!audit(vm,&q)); raw_b[KFP_RAW-1]^=1;
    image_a[0x1a920]^=1; C(!audit(vm,&q)); image_a[0x1a920]^=1;
    ++plan[2].entry_rva; C(!audit(vm,&q)); --plan[2].entry_rva;
    --items[2].length; C(!audit(vm,&q)); ++items[2].length;
    q.wrong=225;
    C(!bind(vm,&q,dest,sizeof dest));
    q.wrong=0;
    for (u32 j=0;j<sizeof dest;++j) C(dest[j]==0x4a);
    if (count==167) {
        C(bind(vm,&q,dest,sizeof dest) && kwin_ff_trio_complete(&proof));
        for (u32 j=0;j<KFC_COUNT;++j)
            C(kd64(dest+KFR_SIZE+KFP_SIZE+proof.offsets[j])==proof.addresses[j]);
        C(kwin_ff_trio_service(&proof,"kernel32.dll","GetCurrentProcessId",0)==kwin_invoke_address(0x200));
        C(kwin_ff_trio_service(&proof,"kernel32.dll","pow",0)==kwin_invoke_address(0x27a));
        C(!kwin_ff_trio_service(&proof,"kernel32.dll","pow",1));
        C(!kwin_ff_trio_permits(&proof,0x411));
    } else {
        C(!bind(vm,&q,dest,sizeof dest));
    }
    kwin_vm_destroy(vm);
    C(!live);
    printf("Trio ABI: %u checks, 1351 DIR64, %u/224 typed fixture slots, 23 direct tails; data-only, no DLL execution.\n",
            checks,count+57);
    return 0;
}
