/* KamenOS' declared Windows x64 desktop ABI for the pinned Firefox EXE.
 * A compatibility target, never a claim to be native Windows, to implement
 * every feature of that build, or to have any Microsoft product license. */
#pragma once
#include "../profile/kwin_profile.h"
#include "kwin_invoke.h"

#define KWIN_FF_TARGET_MAJOR 10u
#define KWIN_FF_TARGET_MINOR 0u
#define KWIN_FF_TARGET_BUILD 19045u
#define KWIN_FF_TARGET_PLATFORM 2u  /* VER_PLATFORM_WIN32_NT */
#define KWIN_FF_TARGET_PRODUCT 1u   /* VER_NT_WORKSTATION */
#define KWIN_FF_TARGET_SUITE 0u     /* no optional suites */
#define KWIN_FF_TARGET_SKU 0u       /* PRODUCT_UNDEFINED */

#define KWIN_FF_PERSONALITY_APIS(X) \
    X(GetVersionExW,           0x1d2,1,"kernel32.dll") \
    X(GetProductInfo,          0x1d3,5,"kernel32.dll") \
    X(VerifyVersionInfoW,      0x1d4,3,"kernel32.dll") \
    X(VerSetConditionMask,     0x1d5,3,"api-ms-win-core-sysinfo-l1-2-0.dll") \
    X(GetEnvironmentVariableA, 0x1d6,3,"api-ms-win-core-processenvironment-l1-1-0.dll")

#define KFP_OP(name,id,argc,dll) KFPE_##name=id,
enum kwin_ff_personality_op { KWIN_FF_PERSONALITY_APIS(KFP_OP) };
#undef KFP_OP
struct kwin_ff_personality { const kwin_vm *owner; };
bool kwin_ff_personality_enable(struct kwin_ff_personality *s,const kwin_vm *vm);
bool kwin_ff_personality_op(u64 op);
u64 kwin_ff_personality_import(const struct kwin_ff_personality *s,const char *dll,
                                const char *name,u16 ordinal);
bool kwin_ff_personality_call(const struct kwin_ff_personality *s,struct kwin_process *p,
                              const struct kwin_profile *profile,struct regs *r);

/* The x64 NT version quartet begins at PEB+0x118. Only the trusted kernel
 * snapshot is used to locate the PEB. No guest PEB value ever selects a
 * product profile or changes an API result. Do not seed an existing slot. */
static inline bool kwin_ff_personality_peb(struct kwin_process *p,bool seed) {
    if (!p || !p->snapshot || !p->vm || !p->layout.peb || p->layout.peb<p->layout.teb)
        return false;
    u64 off=p->layout.peb-p->layout.teb;
    if (off>p->layout.bytes || p->layout.bytes-off<0x128u ||
        p->layout.peb>=KWIN_VM_END-0x128u) return false;
    const u32 version[4]={KWIN_FF_TARGET_MAJOR,KWIN_FF_TARGET_MINOR,
                          KWIN_FF_TARGET_BUILD,KWIN_FF_TARGET_PLATFORM};
    u32 current[4];
    u64 addr=p->layout.peb+0x118u;
    u8 *record=p->snapshot+off+0x118u;
    if (!kwin_vm_read(p->vm,current,addr,sizeof current)) return false;
    if (!seed) return !memcmp(current,version,sizeof version) && !memcmp(record,version,sizeof version);
    u32 empty[4]={0};
    if (kwin_vm_cr3(p->vm) || memcmp(current,empty,sizeof empty) || memcmp(record,empty,sizeof empty) ||
        !kwin_vm_write(p->vm,addr,version,sizeof version)) return false;
    memcpy(record,version,sizeof version);
    return true;
}
