#pragma once
#include "kwin_ff_trio_run.h"
#include "kwin_ff_main.h"
bool kwin_ff_exe_run(const struct kwin_ff_pair_input items[5],
    const struct kwin_guard_copy copies[5],const struct kwin_five_guard *guard,
    kwin_ff_asset_fn stage_assets,void *assets);
