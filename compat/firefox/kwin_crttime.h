/* C-locale Win64 time facets. The returned data belongs to the guest CRT
 * heap. No host locale, native pointer or per-VM address reservation. */
#pragma once
#include "kwin_crtstrings.h"
#define KWIN_CRTTIME_APIS(X) \
    X(_Strftime,    0x266,5,TIME) \
    X(_W_Getmonths, 0x267,0,TIME) \
    X(_W_Getdays,   0x268,0,TIME) \
    X(_Getmonths,   0x269,0,TIME) \
    X(_Getdays,     0x26a,0,TIME) \
    X(_W_Gettnames, 0x26b,0,TIME) \
    X(_Wcsftime,    0x26c,5,TIME) \
    X(_Gettnames,   0x26d,0,TIME)
#define KCT_OP(name,id,argc,provider) KCT_##name=id,
enum kwin_crttime_op { KWIN_CRTTIME_APIS(KCT_OP) };
#undef KCT_OP
struct kwin_crttime { kwin_vm *owner; };
bool kwin_crttime_enable(struct kwin_crttime *s,kwin_vm *vm);
bool kwin_crttime_op(u64 op);
u64 kwin_crttime_import(const struct kwin_crttime *s,const char *dll,const char *name,u16 ordinal);
bool kwin_crttime_call(struct kwin_crttime *s,struct kwin_process *p,struct kwin_memory *memory,
                       struct kwin_crtstrings *crt,struct regs *r);
