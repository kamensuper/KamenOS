/* One synchronous Win64 guest. Guest pointers are never C pointers. */
#include "calendar.h"
#include "kwin_time.h"
enum { KW_BAD_DATE = 87, KW_NOACCESS = 998 };

static u64 performance_count(void) {
    /* KamenOS boots one CPU and calibrates the TSC once in time_init().
     * Serialize samples and don't let a backward adjustment reverse elapsed
     * time. Frequency is read from the same clock, not the wall clock. */
    static u64 last;
    __asm__ volatile ("lfence" ::: "memory");
    u64 now = rdtsc();
    __asm__ volatile ("lfence" ::: "memory");
    if (now > last) last = now;
    return last;
}

static bool sample_filetime(bool local, u64 *out) {
    /* clock_epoch_at counts LOCAL whole seconds. A single time_us sample
     * drives both the whole and fractional parts, so a rollover cannot mix
     * two different samples. The kernel's RTC is interpreted as UTC. */
    u64 us = time_us();
    u64 epoch = clock_epoch_at(us / 1000);
    if (!local) {
        i64 bias = (i64)tz_offset_min * 60;
        if (bias > 0 && epoch < (u64)bias) return false;
        if (bias < 0 && epoch > UINT64_MAX - (u64)(-bias)) return false;
        epoch = bias > 0 ? epoch - (u64)bias : epoch + (u64)(-bias);
    }
    return kwin_epoch_to_ft(epoch, (unsigned)(us % 1000000), out);
}

static bool fail_bool(struct regs *r, u32 *error, u32 code) {
    *error = code;
    r->rax = 0;
    return true;
}

static bool store_bool(kwin_vm *vm, struct regs *r, u32 *error,
                       u64 addr, const void *value, u64 size) {
    if (!kwin_vm_write(vm, addr, value, size))
        return fail_bool(r, error, KW_NOACCESS);
    r->rax = 1;
    return true;
}

bool kwin_time_dispatch(kwin_vm *vm, struct regs *r, u32 *last_error) {
    if (!vm || !r || !last_error) return false;
    u64 v, other;
    kwin_system_time date;
    switch (r->rax) {
    case KWIN_TIME_QueryPerformanceCounter:
    case KWIN_TIME_QueryPerformanceFrequency:
        if (!tsc_hz || tsc_hz > INT64_MAX) return false;
        v = r->rax == KWIN_TIME_QueryPerformanceCounter ? performance_count() : tsc_hz;
        return store_bool(vm, r, last_error, r->rcx, &v, sizeof(v));
    case KWIN_TIME_GetTickCount:
        r->rax = (u32)time_ms();
        return true;
    case KWIN_TIME_GetTickCount64:
        r->rax = time_ms();
        return true;
    case KWIN_TIME_GetSystemTimeAsFileTime:
        if (!sample_filetime(false, &v) || !kwin_vm_write(vm, r->rcx, &v, sizeof(v)))
            return false; /* VOID: no Win32 failure result to report */
        r->rax = 0;
        return true;
    case KWIN_TIME_GetSystemTime:
    case KWIN_TIME_GetLocalTime:
        if (!sample_filetime(r->rax == KWIN_TIME_GetLocalTime, &v) ||
            !kwin_ft_to_st(v, &date) ||
            !kwin_vm_write(vm, r->rcx, &date, sizeof(date))) return false;
        r->rax = 0;
        return true;
    case KWIN_TIME_SystemTimeToFileTime:
        if (!kwin_vm_read(vm, &date, r->rcx, sizeof(date)))
            return fail_bool(r, last_error, KW_NOACCESS);
        if (!kwin_st_to_ft(&date, &v))
            return fail_bool(r, last_error, KW_BAD_DATE);
        return store_bool(vm, r, last_error, r->rdx, &v, sizeof(v));
    case KWIN_TIME_FileTimeToSystemTime:
        if (!kwin_vm_read(vm, &v, r->rcx, sizeof(v)))
            return fail_bool(r, last_error, KW_NOACCESS);
        if (!kwin_ft_to_st(v, &date))
            return fail_bool(r, last_error, KW_BAD_DATE);
        return store_bool(vm, r, last_error, r->rdx, &date, sizeof(date));
    case KWIN_TIME_CompareFileTime:
        if (!kwin_vm_read(vm, &v, r->rcx, sizeof(v)) ||
            !kwin_vm_read(vm, &other, r->rdx, sizeof(other))) return false;
        r->rax = v < other ? UINT32_MAX : (u32)(v > other); /* Win64 LONG */
        return true;
    default:
        return false;
    }
}
