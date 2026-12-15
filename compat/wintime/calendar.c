/* Pure integer Gregorian calendar. No timezone/DST or platform dependencies. */
#include "calendar.h"

#define FT_DAY UINT64_C(864000000000)
#define FT_SEC UINT64_C(10000000)
#define UNIX_EPOCH_SECS UINT64_C(11644473600)

static unsigned month_length(unsigned y, unsigned m) {
    static const uint8_t lengths[] = {31,28,31,30,31,30,31,31,30,31,30,31};
    return lengths[m - 1] + (m == 2 && !(y % 4) && (y % 100 || !(y % 400)));
}

/* Number of complete days before Jan 1 of a year in [1601, 30829].
 * 1600 ends a 400-year cycle; no epoch-dependent modular correction needed. */
static unsigned days_before(unsigned year) {
    unsigned n = year - 1601;
    return n * 365 + n / 4 - n / 100 + n / 400;
}

bool kwin_epoch_to_ft(uint64_t seconds, unsigned micros, uint64_t *out) {
    if (!out || micros >= 1000000) return false;
    uint64_t part = (uint64_t)micros * 10;
    if (seconds > ((uint64_t)INT64_MAX - part) / FT_SEC - UNIX_EPOCH_SECS)
        return false;
    *out = (seconds + UNIX_EPOCH_SECS) * FT_SEC + part;
    return true;
}

bool kwin_ft_to_st(uint64_t ft, kwin_system_time *out) {
    if (!out || ft > (uint64_t)INT64_MAX) return false;
    unsigned days = (unsigned)(ft / FT_DAY);
    unsigned ms = (unsigned)((ft % FT_DAY) / 10000);
    /* A fixed ~15 iterations, including dates tens of thousands of years
     * from the epoch. INT64_MAX ends partway through 30828. */
    unsigned low = 1601, high = 30829;
    while (high - low > 1) {
        unsigned mid = low + (high - low) / 2;
        if (days_before(mid) <= days) low = mid;
        else high = mid;
    }
    unsigned day = days - days_before(low);
    unsigned month = 1;
    while (month < 12 && day >= month_length(low, month)) {
        day -= month_length(low, month);
        ++month;
    }
    *out = (kwin_system_time) {
        .year = (uint16_t)low, .month = (uint16_t)month,
        .day_of_week = (uint16_t)((days + 1) % 7), /* 1601-01-01 was Monday */
        .day = (uint16_t)(day + 1), .hour = (uint16_t)(ms / 3600000),
        .minute = (uint16_t)(ms / 60000 % 60), .second = (uint16_t)(ms / 1000 % 60),
        .millisecond = (uint16_t)(ms % 1000)
    };
    return true;
}

bool kwin_st_to_ft(const kwin_system_time *st, uint64_t *out) {
    /* Windows accepts an arbitrary wDayOfWeek; all other fields are checked.
     * SYSTEMTIME inputs follow the documented year range (1601..30827). */
    if (!out || !st || st->year < 1601 || st->year > 30827 ||
        st->month < 1 || st->month > 12 || st->day < 1 ||
        st->day > month_length(st->year, st->month) || st->hour > 23 ||
        st->minute > 59 || st->second > 59 || st->millisecond > 999)
        return false;
    unsigned days = days_before(st->year) + st->day - 1;
    for (unsigned m = 1; m < st->month; ++m) days += month_length(st->year, m);
    unsigned ms = ((st->hour * 60u + st->minute) * 60u + st->second) * 1000u
                    + st->millisecond;
    *out = days * FT_DAY + (uint64_t)ms * 10000;
    return true;
}
