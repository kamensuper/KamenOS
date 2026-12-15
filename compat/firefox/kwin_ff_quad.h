#pragma once
#include "kwin_ff_trio_run.h"
#include "kwin_ff_moz.h"
bool kwin_ff_quad_run(const struct kwin_ff_pair_input items[4],
    const struct kwin_guard_copy copies[4],const struct kwin_five_guard *guard,
    kwin_ff_asset_fn stage_assets,void *assets);
