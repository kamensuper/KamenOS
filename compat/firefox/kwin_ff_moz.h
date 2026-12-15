/* Four-image ordinary import transaction. No authorization to execute,
 * modify a signed source, fill a delay IAT or change VM protection. */
#pragma once
#include "kwin_ff_trio.h"
#define KFM_BASE UINT64_C(0x180000000)
#define KFM_DRIVER UINT64_C(0x60010000)
#define KFM_RAW 736384u
#define KFM_SIZE 0xb9000u
#define KFM_COUNT 235u
#define KFM_LOCAL 49u
#define KFM_ALL (KFC_ALL+KFM_SIZE)
struct kwin_ff_moz {
    struct kwin_ff_trio trio;
    u64 addresses[KFM_COUNT];
    u32 offsets[KFM_COUNT];
    u32 external,code,data,fixups,sites,delayed;
};
/* Input order: the trio, then Mozilla mozglue.dll at preferred base.
 * audit validates all local edges even if external services are missing.
 * A complete ordinary binding is not an executable process. */
bool kwin_ff_moz_audit(const kwin_vm *vm,const struct kwin_ff_pair_input items[4],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    struct kwin_ff_moz *out);
bool kwin_ff_moz_bind(const kwin_vm *vm,const struct kwin_ff_pair_input items[4],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    u8 *dest,size_t bytes,struct kwin_ff_moz *out);
bool kwin_ff_moz_complete(const struct kwin_ff_moz *s);
bool kwin_ff_moz_permits(const struct kwin_ff_moz *s,u64 op);
const char *kwin_ff_moz_route(const char *contract,const char *name);
u64 kwin_ff_moz_service(void *ctx,const char *dll,const char *name,u16 ordinal);
