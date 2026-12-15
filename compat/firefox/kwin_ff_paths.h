/* Narrow SHLWAPI path editing for Win64 Firefox. Pure guest-buffer
 * transforms; no filesystem, handle, registry or search authority. */
#pragma once
#include "kwin_process.h"
#include "kwin_invoke.h"
#define KWIN_FF_PATH_APIS(X)                 \
    X(PathRemoveFileSpecW, 0x3b9, 1)         \
    X(PathAppendW,         0x3ba, 2)         \
    X(PathMatchSpecW,      0x3c6, 2)
#define KFP_ID(name,id,count) KFP_##name=id,
enum kwin_ff_path_op { KWIN_FF_PATH_APIS(KFP_ID) };
#undef KFP_ID
struct kwin_ff_paths { const kwin_vm *owner; };
bool kwin_ff_paths_enable(struct kwin_ff_paths *s,const kwin_vm *vm);
u64 kwin_ff_paths_import(const struct kwin_ff_paths *s,const char *dll,
                         const char *name,u16 ordinal);
bool kwin_ff_paths_op(u64 op);
bool kwin_ff_paths_call(const struct kwin_ff_paths *s,struct kwin_process *p,struct regs *r);
