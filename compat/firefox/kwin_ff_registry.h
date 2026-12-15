/* One serialized KamenOS x64 guest, one private, volatile registry.
 * Opaque HKEYs never refer to a host key, a path or a loader decision. */
#pragma once
#include "../profile/kwin_profile.h"
#include "kwin_invoke.h"

#define KWIN_FF_REGISTRY_APIS(X) \
    X(RegCloseKey,       0x1d7,1) \
    X(RegCreateKeyExW,   0x1d8,9) \
    X(RegGetValueW,      0x1d9,7) \
    X(RegOpenKeyExW,     0x1da,5) \
    X(RegQueryValueExW,  0x1db,6) \
    X(RegSetValueExW,    0x1dc,6)

#define KFR_OP(name,id,argc) KFREG_##name=id,
enum kwin_ff_registry_op { KWIN_FF_REGISTRY_APIS(KFR_OP) };
#undef KFR_OP

struct kfr_store;
struct kwin_ff_registry { const kwin_vm *owner; struct kfr_store *store; };
bool kwin_ff_registry_enable(struct kwin_ff_registry *s,const kwin_vm *vm);
void kwin_ff_registry_release(struct kwin_ff_registry *s);
bool kwin_ff_registry_op(u64 op);
u64 kwin_ff_registry_import(const struct kwin_ff_registry *s,const char *dll,
                            const char *name,u16 ordinal);
bool kwin_ff_registry_call(struct kwin_ff_registry *s,struct kwin_process *p,
                           const struct kwin_profile *profile,struct regs *r);

#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
/* ADVAPI32 delay-only names. Not ordinary registry API-set grants. */
enum { KFREG_RegDeleteValueW=0x1fa,KFREG_RegDisablePredefinedCache=0x1fb };
u64 kwin_ff_registry_late_import(const struct kwin_ff_registry *s,const char *dll,
                                 const char *name,u16 ordinal);
bool kwin_ff_registry_late_call(struct kwin_ff_registry *s,struct kwin_process *p,
                                struct regs *r);
#endif
