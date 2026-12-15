/* One explicit guest NLS profile, independent of host locale or CRT setlocale. */
#pragma once
#include "kwin_process.h"
#include "kwin_invoke.h"
#define KWIN_NLS_APIS(X)                        \
    X(GetStringTypeW,0x16c,4)                   \
    X(LCMapStringEx,0x16d,9)                    \
    X(CompareStringEx,0x16e,9)                  \
    X(GetLocaleInfoEx,0x16f,4)                   \
    X(GetUserDefaultLCID,0x170,0)                \
    X(GetUserDefaultLangID,0x171,0)              \
    X(GetUserDefaultLocaleName,0x172,2)          \
    X(EnumSystemLocalesEx,0x173,4)               \
    X(GetCPInfo,0x175,2)
#define KNLS_ENUM(name,id,nargs) KNLS_##name=id,
enum kwin_nls_op { KWIN_NLS_APIS(KNLS_ENUM) KNLS_RETURN=0x174 };
#undef KNLS_ENUM
struct kwin_locale;
#define KNLS_DEPTH 8u
typedef bool (*kwin_nls_target)(void *ctx,const kwin_vm *owner,u64 dest);
struct kwin_nls_frame {
    const struct kwin_process *process;
    u64 rsp,caller,proc,teb;
    u32 tid;
};
struct kwin_nls {
    kwin_vm *owner;
    const struct kwin_locale *profile;
    kwin_nls_target approved;
    void *policy;
    u32 depth;
    struct kwin_nls_frame frames[KNLS_DEPTH];
};
bool kwin_nls_enable(struct kwin_nls *,kwin_vm *);
/* Supervisor binds once after VM sealing. Never source policy or a target
 * decision from the guest. The sibling live guard supplies this in an
 * admitted session; the isolated GUI lab checks its own verified PE. */
bool kwin_nls_guard(struct kwin_nls *,void *policy,kwin_nls_target approved);
void kwin_nls_release(struct kwin_nls *);
bool kwin_nls_op(u64 op);
u64 kwin_nls_import(const struct kwin_nls *,const char *dll,const char *name,u16 ordinal);
bool kwin_nls_call(struct kwin_nls *,struct kwin_process *,struct regs *);
