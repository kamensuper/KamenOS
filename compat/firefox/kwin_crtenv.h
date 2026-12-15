/* One serialized private UCRT per process. No inherited host strings. */
#pragma once
#include "kwin_crtstrings.h"
#define KWIN_CRTENV_APIS(X) \
    X(_initialize_wide_environment    ,0x3ed,0,RUNTIME) \
    X(_initialize_narrow_environment  ,0x3ee,0,RUNTIME) \
    X(_get_initial_wide_environment   ,0x3ef,0,RUNTIME) \
    X(__p__environ                    ,0x3f0,0,ENVIRONMENT) \
    X(getenv                          ,0x3f1,1,ENVIRONMENT) \
    X(_wgetenv                        ,0x3f2,1,ENVIRONMENT) \
    X(_putenv                         ,0x3f3,1,ENVIRONMENT) \
    X(_set_app_type                   ,0x3f4,1,RUNTIME) \
    X(_set_fmode                      ,0x3f5,1,STDIO) \
    X(__p__commode                    ,0x3f6,0,STDIO) \
    X(rand_s                          ,0x250,1,UTILITY) \
    X(_time64                         ,0x251,1,TIME)
#define KENV_ID(name,id,argc,provider) KENV_##name=id,
enum kwin_crtenv_op { KWIN_CRTENV_APIS(KENV_ID) };
#undef KENV_ID
#define KWIN_CRTENV_BASE UINT64_C(0x4e0b0000)
#define KWIN_CRTENV_BYTES (44u*4096u)
#define KWIN_CRTENV_COMMODE (KWIN_CRTENV_BASE+8)
struct kwin_crtenv_bank;
struct kwin_crtenv {
    kwin_vm *owner;
    struct kwin_crtenv_bank *bank;
    u32 app_type, fmode;
};
bool kwin_crtenv_enable(struct kwin_crtenv *s,kwin_vm *vm);
void kwin_crtenv_release(struct kwin_crtenv *s);
u64 kwin_crtenv_import(const struct kwin_crtenv *s,const char *dll,const char *name,u16 ordinal);
bool kwin_crtenv_op(u64 op);
bool kwin_crtenv_call(struct kwin_crtenv *s,struct kwin_process *p,
                      struct kwin_crtstrings *crt,struct regs *r);
