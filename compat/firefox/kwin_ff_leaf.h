/* Explicit firmware diagnostic only. This is not a Firefox process launch. */
#pragma once
#include "kwin_ff_five.h"
enum kwin_leaf_result {
    KFL_BLOCKED=1, KFL_MISSING, KFL_PREPARED, KFL_HALTED, KFL_ATTACHED, KFL_DETACHED
};
enum kwin_leaf_result kwin_ff_leaf_run(const struct kwin_guard_input *input,
    const struct kwin_guard_copy *copy,const struct kwin_five_guard *g,
    const u8 *raw,size_t raw_size);
