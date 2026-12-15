/* NT 100ns deadline conversion shared by timers and SRW waits. */
#pragma once
#include "k.h"
#include "../wintime/calendar.h"
static inline bool kwin_ff_interval(u64 due,u64 now,u64 *us) {
    u64 relative;
    if (due>>63) relative=0-due; /* unsigned magnitude incl. INT64_MIN */
    else {
        /* Absolute UTC to this system's monotonic clock. KamenOS has no
         * system suspend or wall-clock adjustment in the guest service. */
        u64 epoch=clock_epoch_at(now/1000),ft;
        const i64 bias=(i64)tz_offset_min*60;
        if ((bias>0 && epoch<(u64)bias) || (bias<0 && epoch>UINT64_MAX-(u64)(-bias))) return false;
        epoch=bias>0 ? epoch-(u64)bias : epoch+(u64)(-bias);
        if (!kwin_epoch_to_ft(epoch,(unsigned)(now%1000000),&ft)) return false;
        relative=due>ft ? due-ft : 0;
    }
    /* Always round up: a sub-microsecond deadline cannot fire early. */
    *us=relative/10+(relative%10!=0);
    return true;
}
