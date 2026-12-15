/* Pinned leaf-runtime import and relocation proof. The provider namespace
 * remains the only source of service addresses. No admission or entry API. */
#pragma once
#include "kwin_invoke.h"
#include "../dll/kwin_link.h"

#define KFR_SIZE UINT32_C(0x2c000)
#define KFR_BASE UINT64_C(0x182000000)
#define KFR_DRIVER UINT64_C(0x6000a000)
#define KFR_RAW 178616u
#define KFR_COUNT 35u
typedef bool (*kwin_ff_runtime_lookup)(void *ctx,const char *dll,const char *name,
                                      u16 ordinal,u64 *target);
struct kwin_ff_runtime {
    const kwin_vm *owner;
    u64 addresses[KFR_COUNT];
    u32 offsets[KFR_COUNT];
    u32 resolved,fixups,originals;
};
/* Registry route for the isolated signed DLL after the full typed audit.
 * No generic symbol resolution; names must occur in the pinned import set. */
const char *kwin_ff_runtime_contract(const char *contract,const char *name);
u64 kwin_ff_runtime_service(void *ctx,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_runtime_permits(const struct kwin_ff_runtime *s,u64 op);
/* From the verified, relocated, pre-cookie, still-unlinked image. Requires
 * independent buffers; ws is reusable linker scratch, never stack storage.
 * A true result with fewer than KFR_COUNT routes is incomplete by design. */
bool kwin_ff_runtime_audit(const kwin_vm *vm,const struct kwin_pe_plan *plan,
    const u8 *source,size_t bytes,const u8 *image,size_t length,
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    struct kwin_ff_runtime *out);
/* Re-audit on the owning VM and bind a separate scratch image only on full
 * closure. No guess, skip, or substitute target for an unresolved function.
 * Both inputs and live mappings are untouched. Discard out on any failure. */
bool kwin_ff_runtime_bind(const kwin_vm *vm,const struct kwin_pe_plan *plan,
    const u8 *source,size_t bytes,const u8 *image,size_t length,
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    u8 *out,size_t capacity);
