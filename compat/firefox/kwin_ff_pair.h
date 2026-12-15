/* One authenticated VCRUNTIME140 + VCRUNTIME140_1 transaction. No arbitrary
 * module resolution, no export enumeration exposed to the guest and no live
 * image patching. The two compiler runtimes are Firefox init steps 0 and 1. */
#pragma once
#include "kwin_ff_runtime.h"
#define KFP_RAW 50112u
#define KFP_SIZE 0xc000u
#define KFP_BASE UINT64_C(0x183000000)
#define KFP_COUNT 27u
#define KFP_LOCAL 5u
struct kwin_ff_pair_input {
    const struct kwin_pe_plan *plan;
    const u8 *source,*image;
    size_t bytes,length;
};
struct kwin_ff_pair {
    struct kwin_ff_runtime first;
    u64 addresses[KFP_COUNT];
    u32 offsets[KFP_COUNT];
    u32 external,local,fixups;
};
/* Input order: primary VCRUNTIME140 then VCRUNTIME140_1, unmodified stage.
 * A successful audit is not an execution or binding grant. */
bool kwin_ff_pair_audit(const kwin_vm *vm,const struct kwin_ff_pair_input inputs[2],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    struct kwin_ff_pair *out);
/* Both destinations are independent supervisor buffers. Commit both only
 * after all 62 imports and both unlinked images have been checked. */
bool kwin_ff_pair_bind(const kwin_vm *vm,const struct kwin_ff_pair_input inputs[2],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    u8 *first,size_t first_size,u8 *second,size_t second_size,struct kwin_ff_pair *out);
