/* A directory policy for the pre-admitted, sealed Windows x64 module set.
 * User directories refer only to already authorized guest app/system paths. */
#pragma once
#include "../dll/kwin_dll.h"
#include "kwin_invoke.h"
#include "kwin_process.h"

#define KWIN_FF_SEARCH_APIS(X) \
    X(SetDefaultDllDirectories,0x1dd,1) \
    X(SetDllDirectoryW,        0x1de,1) \
    X(AreFileApisANSI,         0x1df,0)
#define KFS_OP(name,op,argc) KFSEARCH_##name=op,
enum kwin_ff_search_op { KWIN_FF_SEARCH_APIS(KFS_OP) };
#undef KFS_OP

struct kwin_ff_search {
    const kwin_vm *owner;
    struct kwin_dll_registry *reg;
};
bool kwin_ff_search_enable(struct kwin_ff_search *s,struct kwin_dll_registry *reg,
                           const kwin_vm *vm);
bool kwin_ff_search_op(u64 op);
u64 kwin_ff_search_import(const struct kwin_ff_search *s,const char *dll,
                           const char *name,u16 ordinal);
bool kwin_ff_search_call(struct kwin_ff_search *s,struct kwin_process *p,struct regs *r);
