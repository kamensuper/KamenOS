/* Invoked only by the optional, active KamenOS UI owner after WM startup.
 * Neither a resolver result nor a selector grants service authorization. */
#pragma once
#include "kwin_process.h"
#include "kwin_invoke.h"
#include "win_gdi.h"
bool kwin_ff_gdi_op(u64 op);
u64 kwin_ff_gdi_import(const kwin_vm *vm,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_gdi_call(kwin_vm *vm,struct kwin_process *p,struct regs *r);
