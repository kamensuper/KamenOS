#pragma once
#include "kwin_ff_trio.h"
#include "kwin_ff_five.h"
struct kwin_ff_namespace;
typedef bool (*kwin_ff_asset_fn)(struct kwin_ff_namespace *,void *);
bool kwin_ff_trio_run(const struct kwin_ff_pair_input items[3],
    const struct kwin_guard_copy copies[3],const struct kwin_five_guard *guard,
    kwin_ff_asset_fn stage_assets,void *assets);
