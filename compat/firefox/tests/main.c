/* Data-only host test. KamenOS provider opcodes are checked, not executed.
 * Real namespace routing is verified independently by the QEMU loader. */
#include "compat/firefox/kwin_ff_main.h"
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
static u8 raw_m[KFM_RAW],image_m[KFM_SIZE];
static u8 raw_x[KFX_RAW],image_x[KFX_SIZE],dest[KFX_ALL];
static struct kwin_link_workspace workspace;
static struct kwin_pe_plan plan[5];
static struct kwin_ff_main proof;
static struct kwin_ff_pair_input items[5];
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
static const struct symbol launcher[]={
#define LOCAL(name,idx,rva,ord,gfid,width,first,n) {name,0}
#define API(name,op) {name,op}
#include "../kwin_ff_main_imports.inc"
#undef API
#undef LOCAL
};
struct query { u32 calls,skip,wrong; };
static bool provider(void *ctx,const char *dll,const char *name,u16 ordinal,u64 *address) {
    struct query *q=ctx;
    C(q && !ordinal && dll && name && *name && address && strcmp(dll,"vcruntime140.dll"));
    ++q->calls;
    for (u32 j=0;j<ARRAY_LEN(launcher);++j) {
        if (!launcher[j].op || strcmp(launcher[j].name,name)) continue;
        *address=q->calls==q->skip?0:kwin_invoke_address(launcher[j].op);
        if (q->calls==q->wrong) *address=*address?*address+8:kwin_invoke_address(0x201);
        return true;
    }
    for (u32 j=0;j<ARRAY_LEN(mozilla);++j) {
        if (!mozilla[j].op || strcmp(mozilla[j].name,name)) continue;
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
    return kwin_ff_main_audit(vm,items,&workspace,provider,q,&proof);
}
static bool bind(kwin_vm *vm,struct query *q,u8 *out,size_t bytes) {
    q->calls=0;
    return kwin_ff_main_bind(vm,items,&workspace,provider,q,out,bytes,&proof);
}
static void setup(u32 i,const char *file,u8 *raw,size_t n,u8 *image,size_t bytes,u64 base) {
    FILE *f=fopen(file,"rb");
    C(f && fread(raw,1,n,f)==n && fgetc(f)==EOF && !fclose(f));
    C(!kwin_pe_parse(raw,n,plan+i));
    C(!kwin_pe_stage(raw,n,plan+i,base,image,bytes));
    items[i]=(struct kwin_ff_pair_input){plan+i,raw,image,n,bytes};
}
static struct kwin_dll_registry reg,view;
static u8 linked[KFX_ALL];
static void registry(void) {
    static const char *names[]={"vcruntime140.dll","vcruntime140_1.dll","msvcp140.dll",
                                    "mozglue.dll","firefox.exe"};
    static const u64 bases[]={KFR_BASE,KFP_BASE,KFC_BASE,KFM_BASE,KFX_BASE};
    static const u32 dep[]={0,4,12,28,60};
    const u32 idx[]={2,3,4,5,0};
    u32 start=0;
    for (u32 j=0;j<5;++j) {
        struct kwin_dll_module *m=reg.modules+idx[j];
        m->kind=j==4?KWIN_DLL_MAIN:KWIN_DLL_PRIVATE;
        m->plan=plan+j;
        m->base=bases[j];m->entry_rva=plan[j].entry_rva;m->image_size=plan[j].image_size;
        strcpy(m->name,names[j]);m->refs=1;m->pinned=true;
        m->image=linked+start;
        memcpy(m->image,items[j].image,m->image_size);
        start+=m->image_size;
        if (j==4) continue;
        const u8 *ptr=m->image+kd32(m->image+60)+24;
        m->directory=kd32(ptr+112);m->directory_bytes=kd32(ptr+116);
        const u8 *e=m->image+m->directory;
        m->first_ordinal=kd32(e+16);m->functions=kd32(e+20);m->names=kd32(e+24);
        m->eat=kd32(e+28);m->npt=kd32(e+32);m->ordinal_table=kd32(e+36);
    }
    C(start==KFX_ALL);
    reg.builtin=kwin_ff_main_service;reg.route=kwin_ff_main_route;reg.count=12;
    reg.modules[1]=(struct kwin_dll_module){.name="kernel32.dll",.base=KWIN_THUNK_VA,
        .kind=KWIN_DLL_BUILTIN,.image_size=8192,.pinned=true,.refs=1};
    reg.modules[6]=(struct kwin_dll_module){.name="ntdll.dll",.base=0x60014000,
        .kind=KWIN_DLL_BUILTIN,.image_size=4096,.pinned=true,.refs=1};
    for (u32 j=7;j<12;++j) {
        reg.modules[j].kind=KWIN_DLL_BUILTIN;
        reg.modules[j].image_size=4096;
        reg.modules[j].base=j==7?0x4e130000:0x4e134000+(j-8)*4096;
        strcpy(reg.modules[j].name,"example.dll");
    }
    C(!kwin_ff_main_registry(&proof,&reg,&reg,&workspace));
    --reg.count; C(!kwin_ff_main_registry(&proof,&reg,&view,&workspace)); ++reg.count;
    ++reg.modules[4].names;C(!kwin_ff_main_registry(&proof,&reg,&view,&workspace)); --reg.modules[4].names;
    ++proof.addresses[0];C(!kwin_ff_main_registry(&proof,&reg,&view,&workspace)); --proof.addresses[0];
    ++proof.offsets[323];C(!kwin_ff_main_registry(&proof,&reg,&view,&workspace)); --proof.offsets[323];
    for (u32 j=0;j<5;++j) C(!memcmp(reg.modules[idx[j]].image,items[j].image,items[j].length));
    C(!reg.linked && !reg.failed);
    C(kwin_ff_main_registry(&proof,&reg,&view,&workspace));
    C(reg.linked && !reg.failed && !reg.ctx && reg.order_count==4);
    C(!memcmp(linked,dest,KFX_ALL));
    for (u32 j=0;j<5;++j) {
        C(reg.modules[idx[j]].dependencies==dep[j]);
        if (j<4) C(reg.order[j]==idx[j]);
    }
    C(!kwin_ff_main_registry(&proof,&reg,&view,&workspace));
}

int main(int argc,char **argv) {
    C(argc==6);
    setup(0,argv[1],raw_a,sizeof raw_a,image_a,sizeof image_a,KFR_BASE);
    setup(1,argv[2],raw_b,sizeof raw_b,image_b,sizeof image_b,KFP_BASE);
    setup(2,argv[3],raw_c,sizeof raw_c,image_c,sizeof image_c,KFC_BASE);
    setup(3,argv[4],raw_m,sizeof raw_m,image_m,sizeof image_m,KFM_BASE);
    setup(4,argv[5],raw_x,sizeof raw_x,image_x,sizeof image_x,KFX_BASE);
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *vm=kwin_vm_create();
    struct query q={0};
    C(vm && !audit(vm,&q));
    C(kwin_invoke_map(vm));
    C(audit(vm,&q));
    u32 count=0;
    for (u32 j=0;j<KFX_COUNT;++j) count+=!!launcher[j].op;
    C(q.calls==646 && proof.code==86 && proof.data==2 && proof.external==count);
    C(proof.fixups==561 && proof.sites==383 && proof.delayed==78);
    C(proof.moz.trio.pair.local==5 && proof.moz.trio.local==18 && proof.moz.trio.pair.first.resolved==35);
    C(!kwin_ff_main_service(&proof,"kernel32.dll","__CxxFrameHandler4",0));
    C(!kwin_ff_main_route("vcruntime140.dll","__C_specific_handler"));
    C(!kwin_ff_main_route("api-ms-win-crt-runtime-l1-1-0.dll","CreateThread"));
    C(kwin_ff_main_route("api-ms-win-core-synch-l1-1-0.dll","EnterCriticalSection"));
    memset(dest,0x4a,sizeof dest);
    C(!bind(vm,&q,NULL,0));
    C(!bind(vm,&q,dest,sizeof dest-1));
    C(!bind(vm,&q,image_m,sizeof dest));
    C(!bind(vm,&q,(u8 *)&proof,sizeof dest));
    C(!bind(vm,&q,(u8 *)&workspace,sizeof dest));
    C(!bind(vm,&q,raw_m,sizeof dest));
    static const u32 changed[]={0,0x3aeb0,0x34a80,0x38120,0x6d9b0,0x6d9c0,0x6da38,
        0x6f9d8,0x6faf0,0x6fb18,0x6fb38,0x6fd58,0x6fe40,0x62090,0x75428,0x755a0,0x68b30,
        0x7a000,0x109000,KFX_SIZE-1};
    for (u32 j=0;j<ARRAY_LEN(changed);++j) {
        image_x[changed[j]]^=1;C(!audit(vm,&q) && !q.calls);image_x[changed[j]]^=1;
    }
    raw_x[KFX_RAW-1]^=1; C(!audit(vm,&q)); raw_x[KFX_RAW-1]^=1;
    image_m[0xb138c]^=1; C(!audit(vm,&q)); image_m[0xb138c]^=1;
    image_c[0x94608]^=1; C(!audit(vm,&q)); image_c[0x94608]^=1;
    image_b[0x4350]^=1; C(!audit(vm,&q)); image_b[0x4350]^=1;
    image_a[0x1a920]^=1; C(!audit(vm,&q)); image_a[0x1a920]^=1;
    ++plan[3].entry_rva; C(!audit(vm,&q)); --plan[3].entry_rva;
    --items[3].length; C(!audit(vm,&q)); ++items[3].length;
    /* Check every launcher service for a wrong ABI, one-at-a-time.
     * Sample missing-provider controls from the start, middle and end. */
    for (u32 j=411;j<=646;++j) {
        q.wrong=j;
        C(!audit(vm,&q));
        q.wrong=0;
    }
    for (u32 j=411;j<=646;j+=37) {
        q.skip=j;
        C(audit(vm,&q) && proof.external<count);
        C(!bind(vm,&q,dest,sizeof dest));
        q.skip=0;
    }
    q.wrong=647;
    C(!bind(vm,&q,dest,sizeof dest));
    q.wrong=0;
    for (u32 j=0;j<sizeof dest;++j) C(dest[j]==0x4a);
    C(audit(vm,&q));
    if (kwin_ff_main_complete(&proof)) {
        C(bind(vm,&q,dest,sizeof dest) && count==236);
        for (u32 j=0;j<KFX_COUNT;++j)
            C(kd64(dest+KFM_ALL+proof.offsets[j])==proof.addresses[j]);
        C(kd64(dest+KFM_ALL+0x6fb18)==KFM_BASE+0xb138c);
        C(kd64(dest+KFM_ALL+0x6fd58)==KFC_BASE+0x94670);
        C(kd64(dest+KFM_ALL+0x70208)==KFR_BASE+0x1a920);
        C(kd64(dest+KFM_ALL+0x70248)==KFP_BASE+0x4350);
        C(!memcmp(dest+KFM_ALL,image_x,0x6f9d8));
        C(!memcmp(dest+KFM_ALL+0x70490,image_x+0x70490,KFX_SIZE-0x70490));
        registry();
    } else C(!bind(vm,&q,dest,sizeof dest));
    kwin_vm_destroy(vm);
    C(!live);
    printf("Firefox ABI: %u checks, 561 fixed DIR64, %u/236 fixture rows, 86 code + 2 BSS, "
           "383 references, 78 unmodified delay entries. No PE execution.\n",checks,count);
    return 0;
}
