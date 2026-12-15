/* Read version metadata only from the two caller-authenticated originals.
 * These are not filesystem search paths. No arbitrary PE, MUI or guest DLL
 * is opened by this provider. Keep immutable source bytes live with the VM. */
#pragma once
#include "kwin_invoke.h"
#include "kwin_pe.h"
#define KWIN_VER_FILE_CONTRACT "api-ms-win-core-version-l1-1-1.dll"
#define KWIN_VER_QUERY_CONTRACT "api-ms-win-core-version-l1-1-0.dll"
#define KWIN_VERSION_APIS(X)                       \
    X(GetFileVersionInfoSizeW,0x373,2)             \
    X(GetFileVersionInfoW,    0x374,4)             \
    X(VerQueryValueW,         0x375,4)
#define KVER_ID(name,id,count) KVER_##name=id,
enum kwin_version_op { KWIN_VERSION_APIS(KVER_ID) };
#undef KVER_ID
enum { KVER_FIELDS=24, KVER_IMAGES=2 };
struct kwin_version_value { u16 key,chars,value,units; };
struct kwin_version_asset {
    const u8 *data;
    u16 bytes,root,translation,table,fields;
    struct kwin_version_value entry[KVER_FIELDS];
};
struct kwin_versions {
    kwin_vm *owner;
    struct kwin_version_asset file[KVER_IMAGES];
};
/* Fresh zeroed state. 0 = firefox.exe, 1 = mozglue.dll. The matching
 * immutable input must be authenticated and parsed BEFORE this call. */
bool kwin_version_add(struct kwin_versions *v,unsigned slot,const struct kwin_pe_plan *plan,
                      const u8 *file,size_t length);
bool kwin_version_enable(struct kwin_versions *v,kwin_vm *vm);
u64 kwin_version_import(const struct kwin_versions *v,const char *dll,const char *name,u16 ordinal);
/* Run only after process admission, with a sealed VM and trusted register
 * frame. false means a gate failure. Otherwise use rax; set the current
 * thread's LastErrorValue only if *error is nonzero. */
bool kwin_version_call(const struct kwin_versions *v,kwin_vm *vm,struct regs *r,u32 *error);

