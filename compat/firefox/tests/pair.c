/* Data-only host test. KamenOS provider opcodes are checked, not executed.
 * Real namespace routing is verified independently by the QEMU loader. */
#include "compat/firefox/kwin_ff_pair.h"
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
static u8 raw_a[KFR_RAW],image_a[KFR_SIZE],copy_a[KFR_SIZE];
static u8 raw_b[KFP_RAW],image_b[KFP_SIZE],copy_b[KFP_SIZE];
static struct kwin_link_workspace workspace;
static struct kwin_pe_plan plan[2];
static struct kwin_ff_pair proof;
static struct kwin_ff_pair_input items[2];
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
    {"LeaveCriticalSection",0x3de},{"DeleteCriticalSection",0x3df},{"atol",0x3ec}
};
struct query { u32 calls,skip,wrong; };
static bool provider(void *ctx,const char *dll,const char *name,u16 ordinal,u64 *address) {
    struct query *q=ctx;
    C(q && !ordinal && dll && name && *name && address && strcmp(dll,"vcruntime140.dll"));
    ++q->calls;
    for (u32 j=0;j<ARRAY_LEN(imports);++j) {
        if (strcmp(imports[j].name,name)) continue;
        *address=q->calls==q->skip?0:kwin_invoke_address(imports[j].op)+(q->calls==q->wrong?8:0);
        return true;
    }
    return false;
}
static bool audit(kwin_vm *vm,struct query *q) {
    q->calls=0;
    return kwin_ff_pair_audit(vm,items,&workspace,provider,q,&proof);
}
static bool bind(kwin_vm *vm,struct query *q,u8 *a,u8 *b) {
    q->calls=0;
    return kwin_ff_pair_bind(vm,items,&workspace,provider,q,a,KFR_SIZE,b,KFP_SIZE,&proof);
}
static void setup(u32 i,const char *file,u8 *raw,size_t n,u8 *image,size_t bytes,u64 base) {
    FILE *f=fopen(file,"rb");
    C(f && fread(raw,1,n,f)==n && fgetc(f)==EOF && !fclose(f));
    C(!kwin_pe_parse(raw,n,plan+i));
    C(!kwin_pe_stage(raw,n,plan+i,base,image,bytes));
    items[i]=(struct kwin_ff_pair_input){plan+i,raw,image,n,bytes};
}
int main(int argc,char **argv) {
    C(argc==3);
    setup(0,argv[1],raw_a,sizeof raw_a,image_a,sizeof image_a,KFR_BASE);
    setup(1,argv[2],raw_b,sizeof raw_b,image_b,sizeof image_b,KFP_BASE);
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *vm=kwin_vm_create();
    struct query q={0};
    C(vm && !audit(vm,&q));
    C(kwin_invoke_map(vm));
    C(audit(vm,&q) && q.calls==57 && proof.first.resolved==35 && proof.local==5 &&
        proof.external==22 && proof.fixups==142 && proof.first.fixups==196);
    C(!bind(vm,&q,image_a,copy_b) && !bind(vm,&q,copy_a,image_b));
    C(!bind(vm,&q,copy_a,copy_a) && !bind(vm,&q,raw_a,copy_b));
    C(!bind(vm,&q,(u8 *)&workspace,copy_b));
    memset(copy_a,0x45,sizeof copy_a);
    memset(copy_b,0x39,sizeof copy_b);
    for (u32 i=1;i<=57;++i) {
        q.skip=i;
        C(audit(vm,&q) && proof.first.resolved+proof.external==56);
        C(!bind(vm,&q,copy_a,copy_b));
        q.skip=0;q.wrong=i;
        C(!audit(vm,&q));
        q.wrong=0;
    }
    q.wrong=58; /* recheck failed after a complete first audit */
    C(!bind(vm,&q,copy_a,copy_b));
    q.wrong=0;
    for (u32 i=0;i<sizeof copy_a;++i) C(copy_a[i]==0x45);
    for (u32 i=0;i<sizeof copy_b;++i) C(copy_b[i]==0x39);
    static const u32 bad_b[]={0,0x44a0,0x4cab,0x4cb1,0x4cb7,0x4cbd,0x4cd0,0x5050,0x5098,
                             0x5100,0x8040,0x9000,0xb000,0xb137,KFP_SIZE-1};
    for (u32 i=0;i<ARRAY_LEN(bad_b);++i) {
        image_b[bad_b[i]]^=1;C(!audit(vm,&q) && !q.calls);image_b[bad_b[i]]^=1;
    }
    raw_b[KFP_RAW-1]^=1;C(!audit(vm,&q));raw_b[KFP_RAW-1]^=1;
    image_a[0x1a920]^=1;C(!audit(vm,&q));image_a[0x1a920]^=1;
    ++plan[1].entry_rva;C(!audit(vm,&q));--plan[1].entry_rva;
    --items[1].length;C(!audit(vm,&q));++items[1].length;
    C(bind(vm,&q,copy_a,copy_b) && q.calls==92);
    for (u32 j=0;j<35;++j) C(kd64(copy_a+proof.first.offsets[j])==proof.first.addresses[j]);
    for (u32 j=0;j<27;++j) C(kd64(copy_b+proof.offsets[j])==proof.addresses[j]);
    C(!memcmp(copy_b,image_b,0x5000) && !memcmp(copy_b+0x5100,image_b+0x5100,KFP_SIZE-0x5100));
    C(kd64(copy_b+0x5088)==KFR_BASE+0x1f020 && kd64(copy_b+0x5090)==KFR_BASE+0x1220 &&
      kd64(copy_b+0x5098)==KFR_BASE+0x1a920 && kd64(copy_b+0x50a0)==KFR_BASE+0x1db00 &&
      kd64(copy_b+0x50a8)==KFR_BASE+0x11e0);
    C(!kwin_ff_runtime_service(&proof.first,"kernel32.dll","memcpy",0));
    kwin_vm_destroy(vm);
    C(!live);
    printf("Pair ABI: %u checks, 338 DIR64, 57 services, 5 direct tails, transactional only, no PE execution.\n",checks);
    return 0;
}
