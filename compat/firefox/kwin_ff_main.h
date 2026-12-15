/* Exact five-image Firefox 157.0 startup transaction. Staging and static
 * dependencies only: no execution grant, delayed resolution or API call. */
#pragma once
#include "kwin_ff_moz.h"
#include "../dll/kwin_dll.h"
#define KFX_BASE UINT64_C(0x140000000)
#define KFX_DRIVER UINT64_C(0x60012000)
#define KFX_RAW 1081984u
#define KFX_SIZE 0x10a000u
#define KFX_COUNT 324u
#define KFX_LOCAL 88u
#define KFX_ALL (KFM_ALL+KFX_SIZE)
struct kwin_ff_main {
    struct kwin_ff_moz moz;
    u64 addresses[KFX_COUNT];
    u32 offsets[KFX_COUNT];
    u32 external,code,data,fixups,sites,delayed;
};
/* Order: vcruntime140, vcruntime140_1, msvcp140, mozglue, firefox.exe.
 * The fifth file is the last in dest, but the main executable in r. */
bool kwin_ff_main_audit(const kwin_vm *,const struct kwin_ff_pair_input items[5],
    struct kwin_link_workspace *,kwin_ff_runtime_lookup,void *,struct kwin_ff_main *);
bool kwin_ff_main_bind(const kwin_vm *,const struct kwin_ff_pair_input items[5],
    struct kwin_link_workspace *,kwin_ff_runtime_lookup,void *,u8 *dest,size_t bytes,
    struct kwin_ff_main *);
bool kwin_ff_main_complete(const struct kwin_ff_main *);
bool kwin_ff_main_permits(const struct kwin_ff_main *,u64 op);
const char *kwin_ff_main_route(const char *contract,const char *name);
u64 kwin_ff_main_service(void *ctx,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_glue_exports(const struct kwin_ff_pair_input *,u32 *dir,u32 *size);
/* Link five staged copies with original IATs via a separate trusted
 * registry view; commit only after every typed address agrees. Caller
 * must still compare the complete stages including CFG and cookies. */
bool kwin_ff_main_registry(const struct kwin_ff_main *proof,struct kwin_dll_registry *r,
                          struct kwin_dll_registry *view,struct kwin_link_workspace *ws);
