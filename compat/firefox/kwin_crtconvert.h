/* Integer-only parsing to guest scalar XMM0. Serialized supervisor state
 * contains temporary integers and the current gate's FX snapshot only. */
#pragma once
#include "kwin_crtstrings.h"
#define KWIN_CRTCONVERT_APIS(X) \
    X(strtod,0x1f0,2,CONVERT) \
    X(strtof,0x1f1,2,CONVERT) \
    X(wcstod,0x1f2,2,CONVERT) \
    X(wcstof,0x1f3,2,CONVERT)
#define KCV_OP(name,id,argc,provider) KCV_##name=id,
enum kwin_crtconvert_op { KWIN_CRTCONVERT_APIS(KCV_OP) };
#undef KCV_OP

struct kwin_crtconvert_work;
struct kwin_crtconvert { kwin_vm *owner; struct kwin_crtconvert_work *work; };
bool kwin_crtconvert_enable(struct kwin_crtconvert *s,kwin_vm *vm);
void kwin_crtconvert_release(struct kwin_crtconvert *s);
bool kwin_crtconvert_op(u64 op);
u64 kwin_crtconvert_import(const struct kwin_crtconvert *s,const char *dll,const char *name,u16 ordinal);
bool kwin_crtconvert_call(struct kwin_crtconvert *s,struct kwin_process *p,
                          struct kwin_crtstrings *crt,struct regs *r);
