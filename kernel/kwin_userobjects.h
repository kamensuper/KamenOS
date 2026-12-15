/* Process-local, borrowed USER objects. A station or desktop token is never
 * a kernel pointer, native OS handle, or closeable KERNEL32 object. */
#pragma once
#include "kwin_process.h"
#include "kwin_invoke.h"

#define KWIN_USEROBJECT_APIS(X)                 \
    X(GetProcessWindowStation,0x176,0)           \
    X(GetThreadDesktop,0x177,1)                  \
    X(GetUserObjectInformationW,0x178,5)
#define KUO_ENUM(name,id,nargs) KUO_##name=id,
enum kwin_userobject_op { KWIN_USEROBJECT_APIS(KUO_ENUM) };
#undef KUO_ENUM
struct kwin_userobjects {
    kwin_vm *owner;
    u32 station, desktop;
};
bool kwin_userobjects_enable(struct kwin_userobjects *,kwin_vm *);
void kwin_userobjects_release(struct kwin_userobjects *);
bool kwin_userobjects_op(u64 op);
u64 kwin_userobjects_import(const struct kwin_userobjects *,const char *dll,
                            const char *name,u16 ordinal);
bool kwin_userobjects_call(const struct kwin_userobjects *,struct kwin_process *,
                           struct regs *);
