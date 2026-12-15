/* Current-process Win64 module queries for the Firefox compatibility lane.
 * Use only a kernel-owned VM, module registry and startup snapshot. No
 * filesystem access or inspection of host/other process address spaces. */
#pragma once
#include "../dll/kwin_dll.h"
#include "kwin_process.h"
#include "kwin_invoke.h"

#define KWIN_FF_PSAPI_APIS(X)               \
    X(K32EnumProcessModules,0x3c0,4)         \
    X(K32GetModuleInformation,0x3c1,4)       \
    X(K32GetModuleFileNameExW,0x3c2,4)       \
    X(K32GetModuleBaseNameW,0x3c3,4)         \
    X(QueryFullProcessImageNameW,0x3c4,4)    \
    X(IsWow64Process,0x3c5,2)
#define KFPS_ID(name,id,count) KFPS_##name=id,
enum { KWIN_FF_PSAPI_APIS(KFPS_ID) };
#undef KFPS_ID

struct kwin_ff_psapi {
    const kwin_vm *owner;
    struct kwin_dll_registry *registry;
};
/* Call after registration of the Kernel32 bridge and RX thunk installation,
 * before linking and sealing. Zero the state at VM creation and discard it
 * with the same registry. No user pointer or module list is cached here. */
bool kwin_ff_psapi_open(struct kwin_ff_psapi *s,struct kwin_dll_registry *reg,
                        const kwin_vm *vm);
u64 kwin_ff_psapi_import(const struct kwin_ff_psapi *s,const char *dll,
                          const char *name,u16 ordinal);
bool kwin_ff_psapi_op(u64 op);
/* The supervisor serializes calls against this process's module lifecycle.
 * False denotes an invalid execution context, not a Win32 failure result. */
bool kwin_ff_psapi_call(const struct kwin_ff_psapi *s,struct kwin_process *p,
                         struct regs *r);
