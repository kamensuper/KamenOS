/* Process-local Win32 diagnostics for the private KamenOS namespace. */
#pragma once
#include "kwin_invoke.h"
#include "kwin_process.h"

#define KWIN_DIAGNOSTICS_APIS(X) \
    X(IsDebuggerPresent,0x2f3,0) \
    X(OutputDebugStringA,0x2f4,1)
#define KDIAG_OP(name,id,n) KDIAG_##name=id,
enum kwin_diagnostics_op { KWIN_DIAGNOSTICS_APIS(KDIAG_OP) };
#undef KDIAG_OP
struct kwin_diagnostics { const kwin_vm *owner; };
bool kwin_diagnostics_enable(struct kwin_diagnostics *,const kwin_vm *);
void kwin_diagnostics_release(struct kwin_diagnostics *);
bool kwin_diagnostics_op(u64 op);
u64 kwin_diagnostics_import(const struct kwin_diagnostics *,const char *dll,const char *name,u16 ordinal);
bool kwin_diagnostics_call(const struct kwin_diagnostics *,const struct kwin_process *,struct regs *);
