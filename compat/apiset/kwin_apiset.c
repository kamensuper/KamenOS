/* Contract routing is local to the process and off by default. See
 * https://learn.microsoft.com/windows/win32/apiindex/windows-apisets */
#include "kwin_apiset.h"
#include "../dll/kwin_dll_vm.h"
#include "kwin_invoke.h"
#include "kwin_memory.h"
#include "kwin_time.h"
#define API(name,id) ID_##name=id,
#define MODULE(name,id,n) ID_##name=id,
enum { KWIN_PROCESS_APIS(API) KWIN_MEMORY_APIS(API) KWIN_TIME_APIS(API)
       KWIN_DLL_APIS(MODULE) };
#undef API
#undef MODULE

#define ROUTE(contract,api) {contract,#api,ID_##api},
const struct kwin_contract_function kwin_contracts[KWIN_CONTRACT_FUNCTIONS]={
#include "contracts.inc"
};
#undef ROUTE
#define HOST "kernel32.dll"

static const char *route(const char *contract,const char *symbol) {
    /* The loader has already canonicalized case and the optional extension.
     * Function names are case-sensitive. No ordinal or dotted path lookup. */
    for (u32 i=0;i<ARRAY_LEN(kwin_contracts);i++) {
        const struct kwin_contract_function *f=&kwin_contracts[i];
        if (!strcmp(contract,f->contract) && (!symbol || !strcmp(symbol,f->name)))
            return HOST;
    }
    return NULL;
}
bool kwin_apiset_enable(struct kwin_dll_registry *r,const kwin_vm *vm) {
    if (!r || r->linked || r->route || !r->builtin || !vm || kwin_vm_cr3(vm))
        return false;
    struct kwin_dll_module *m=kwin_dll_find(r,HOST);
    if (!m || m->kind!=KWIN_DLL_BUILTIN) return false;
    for (u32 i=0;i<ARRAY_LEN(kwin_contracts);i++) {
        const struct kwin_contract_function *f=&kwin_contracts[i];
        const u64 va=kwin_invoke_address(f->op);
        u8 bytes[KWIN_THUNK_LEN];
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)f->op,(u8)(f->op>>8),0,0,0xcd,0x80,0xc3};
        if (!va || va<m->base || m->image_size<sizeof bytes ||
            va-m->base>m->image_size-sizeof bytes ||
            kwin_dll_resolve(r,HOST,f->name,0)!=va ||
            !kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_W) ||
            !kwin_vm_read(vm,bytes,va,sizeof bytes) ||
            memcmp(bytes,expected,sizeof bytes)) return false;
    }
    return kwin_dll_route(r,route);
}
