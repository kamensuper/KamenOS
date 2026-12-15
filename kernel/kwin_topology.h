/* One logical CPU is active in the booted KamenOS profile. */
#pragma once
#include "kwin_invoke.h"
#include "kwin_process.h"
#define KWIN_TOPOLOGY_APIS(X)                       \
    X(GetLogicalProcessorInformationEx,0x2f0,3)       \
    X(SetThreadAffinityMask,0x2f1,2)
#define KTO_ENUM(name,id,count) KTO_##name=id,
enum kwin_topology_op { KWIN_TOPOLOGY_APIS(KTO_ENUM) };
#undef KTO_ENUM
struct kwin_topology {
    const kwin_vm *owner;
    u64 active,affinity;
};
bool kwin_topology_enable(struct kwin_topology *,const kwin_vm *);
void kwin_topology_release(struct kwin_topology *);
bool kwin_topology_op(u64 op);
u64 kwin_topology_import(const struct kwin_topology *,const char *dll,const char *name,u16 ordinal);
bool kwin_topology_call(struct kwin_topology *,struct kwin_process *,struct regs *);
