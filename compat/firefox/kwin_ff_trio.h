/* Fixed transaction for the signed compiler runtime chain only. No Firefox
 * executable, mozglue, arbitrary PE, delayed import or page-permission change. */
#pragma once
#include "kwin_ff_pair.h"
#define KFC_BASE UINT64_C(0x181000000)
#define KFC_DRIVER UINT64_C(0x6000e000)
#define KFC_RAW 643512u
#define KFC_SIZE 0x9d000u
#define KFC_COUNT 185u
#define KFC_LOCAL 18u
#define KFC_ALL (KFR_SIZE+KFP_SIZE+KFC_SIZE)
struct kwin_ff_trio {
    struct kwin_ff_pair pair;
    u64 addresses[KFC_COUNT];
    u32 offsets[KFC_COUNT];
    u32 external,local,fixups;
};
/* Input order: primary, VCRUNTIME140_1, MSVCP140. All three authenticated,
 * privately relocated and unaltered. An audit can report missing imports;
 * neither a partial profile nor a partial binding grants entry. */
bool kwin_ff_trio_audit(const kwin_vm *vm,const struct kwin_ff_pair_input items[3],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    struct kwin_ff_trio *out);
bool kwin_ff_trio_bind(const kwin_vm *vm,const struct kwin_ff_pair_input items[3],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    u8 *dest,size_t bytes,struct kwin_ff_trio *out);
bool kwin_ff_trio_complete(const struct kwin_ff_trio *s);
bool kwin_ff_trio_permits(const struct kwin_ff_trio *s,u64 op);
const char *kwin_ff_trio_route(const char *contract,const char *name);
u64 kwin_ff_trio_service(void *ctx,const char *dll,const char *name,u16 ordinal);
