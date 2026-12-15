/* The kernel build discovers C files in this directory. The same sources are exercised
 * outside a guest by compat/wintime/Makefile. */
#include "kwin_time.h"
#include "../compat/wintime/calendar.c"
#include "../compat/wintime/time_vm.c"

bool kwin_time_filetime_utc(u64 *out) { return out && sample_filetime(false,out); }
