#pragma once
#include <stdint.h>
#include <stdbool.h>

/* Byte layout matches Windows x64 SYSTEMTIME; FILETIME is transported as
 * eight little-endian bytes through the VM copy API, not unaligned casts. */
typedef struct {
    uint16_t year, month, day_of_week, day, hour, minute, second, millisecond;
} kwin_system_time;
_Static_assert(sizeof(kwin_system_time) == 16, "SYSTEMTIME wire size");

bool kwin_ft_to_st(uint64_t filetime, kwin_system_time *out);
bool kwin_st_to_ft(const kwin_system_time *in, uint64_t *out);
bool kwin_epoch_to_ft(uint64_t seconds, unsigned micros, uint64_t *out);
