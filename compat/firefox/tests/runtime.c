/* Signed DLL as read-only data. Test incomplete binding with a single real
 * checked GetCurrentProcessId thunk. Never create ersatz exception services. */
#include "compat/firefox/kwin_ff_runtime.h"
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
static u8 raw[KFR_RAW],image[KFR_SIZE],copy[KFR_SIZE];
static struct kwin_link_workspace workspace;
static struct kwin_pe_plan plan;
static struct kwin_ff_runtime result;
static u32 lookups;
static bool query(void *ctx,const char *dll,const char *name,u16 ordinal,u64 *address) {
    C(!ordinal && dll && name && *name && address);
    ++lookups;
    if (!strcmp(dll,"kernel32.dll") && !strcmp(name,"GetCurrentProcessId")) {
        if (!ctx) return false;
        *address=*(const u64 *)ctx;
    } else *address=0;
    return true;
}
static bool audit(const kwin_vm *vm,u64 *address) {
    lookups=0;
    return kwin_ff_runtime_audit(vm,&plan,raw,sizeof raw,image,sizeof image,
                                &workspace,query,address,&result);
}
int main(int argc,char **argv) {
    C(argc==2);
    FILE *f=fopen(argv[1],"rb");
    C(f && fread(raw,1,sizeof raw,f)==sizeof raw && fgetc(f)==EOF && !fclose(f));
    C(!kwin_pe_parse(raw,sizeof raw,&plan));
    C(!kwin_pe_stage(raw,sizeof raw,&plan,KFR_BASE,image,sizeof image));
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *vm=kwin_vm_create();
    C(vm);
    u64 address=kwin_invoke_address(0x200);
    C(!audit(vm,&address)); /* no RX bridge yet */
    C(kwin_invoke_map(vm));
    C(audit(vm,&address) && lookups==35 && result.resolved==1);
    C(result.fixups==196 && result.originals==3 && result.owner==vm);
    C(result.addresses[13]==address && result.offsets[13]==0x20018);
    for (unsigned j=0;j<KFR_COUNT;j++) {
        C(result.offsets[j]>=0x20000 && result.offsets[j]<0x20148 &&
          !(result.offsets[j]&7) && (j==13 || !result.addresses[j]));
        for (unsigned k=0;k<j;k++) C(result.offsets[j]!=result.offsets[k]);
    }
    memset(copy,0x55,sizeof copy);
    C(!kwin_ff_runtime_bind(vm,&plan,raw,sizeof raw,image,sizeof image,
                             &workspace,query,&address,copy,sizeof copy));
    for (unsigned j=0;j<sizeof copy;j+=8) C(kd64(copy+j)==UINT64_C(0x5555555555555555));
    C(!kwin_ff_runtime_bind(vm,&plan,raw,sizeof raw,image,sizeof image,
                             &workspace,query,&address,image,sizeof image));
    C(!audit(vm,NULL));
    u64 wrong=kwin_invoke_address(0x201);
    C(!audit(vm,&wrong));
    wrong=address+1;
    C(!audit(vm,&wrong));
    C(!kwin_ff_runtime_audit(vm,&plan,raw,sizeof raw-1,image,sizeof image,
                              &workspace,query,&address,&result));
    C(!kwin_ff_runtime_audit(vm,&plan,raw,sizeof raw,image,sizeof image-1,
                              &workspace,query,&address,&result));
    plan.entry_rva++;
    C(!audit(vm,&address) && !lookups);
    plan.entry_rva--;
    raw[KFR_RAW-1]^=1;
    C(!audit(vm,&address) && !lookups);
    raw[KFR_RAW-1]^=1;
    const u32 changed[]={0x1ba60,0x1f011,0x1f021,0x1f031,0x20018,0x20178,
                         0x21c30,0x26040,0x2b000,0x2b1a0,0x2b238,KFR_SIZE-1};
    for (unsigned j=0;j<ARRAY_LEN(changed);j++) {
        image[changed[j]]^=1;
        C(!audit(vm,&address) && !lookups);
        image[changed[j]]^=1;
    }
    C(audit(vm,&address) && result.resolved==1);
    kwin_vm_destroy(vm);
    C(!live);
    printf("Leaf ABI: %u checks, 196 DIR64, three signed defaults, no partial IAT, no PE execution.\n",checks);
}
