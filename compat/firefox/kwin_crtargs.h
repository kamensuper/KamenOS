/* C-locale argument vectors and 32/64-bit integer conversions only.
 * One zero-initialized supervisor instance per process. */
#pragma once
#include "kwin_crtstrings.h"
#define KWIN_CRTARG_APIS(X) \
    X(__p___argc            ,0x3e2,0,RUNTIME) \
    X(__p___wargv           ,0x3e3,0,RUNTIME) \
    X(_configure_wide_argv  ,0x3e4,1,RUNTIME) \
    X(_configure_narrow_argv,0x3e5,1,RUNTIME) \
    X(_getpid               ,0x3e6,0,RUNTIME) \
    X(_ltoa_s               ,0x3e7,4,CONVERT) \
    X(wcstoul               ,0x3e8,3,CONVERT) \
    X(_strtoui64            ,0x3e9,3,CONVERT) \
    X(atoi                  ,0x3ea,1,CONVERT) \
    X(strtol                ,0x3eb,3,CONVERT) \
    X(atol                  ,0x3ec,1,CONVERT)
#define KARG_ID(name,id,argc,provider) KARG_##name=id,
enum kwin_crtarg_op { KWIN_CRTARG_APIS(KARG_ID) };
#undef KARG_ID
#define KWIN_CRTARG_BASE UINT64_C(0x4e090000)
#define KWIN_CRTARG_BYTES (26u*4096u)
struct kwin_crtargs {
    kwin_vm *owner;
    u32 configured;
};
bool kwin_crtargs_enable(struct kwin_crtargs *s,kwin_vm *vm);
u64 kwin_crtargs_import(const struct kwin_crtargs *s,const char *dll,
                         const char *name,u16 ordinal);
bool kwin_crtargs_op(u64 op);
/* All three objects must be from the same authoritative process. */
bool kwin_crtargs_call(struct kwin_crtargs *s,struct kwin_process *p,
                       struct kwin_crtstrings *crt,struct regs *r);
