/* Explicit, isolated signed runtime pair diagnostic. No unapproved PEs. */
#pragma once
#include "kwin_ff_five.h"
#include "kwin_ff_pair.h"
#define KFP_DRIVER UINT64_C(0x6000c000)
#define KFP_RETURN0 (KFP_DRIVER+0x40)
#define KFP_RETURN1 (KFP_DRIVER+0x90)
bool kwin_ff_duo_run(const struct kwin_guard_input inputs[2],
                     const struct kwin_guard_copy copies[2],const struct kwin_five_guard *g,
                     const u8 *a,size_t na,const u8 *b,size_t nb);
