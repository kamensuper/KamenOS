/* Host integration: real checked KamenOS user-VM code plus simulated clock
 * and allocator/CR3 services. No host memory is ever mapped executable. */
#include "calendar.h"
#include "kwin_time.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long long checks;
#define CHECK(x) do { ++checks; if (!(x)) { \
    fprintf(stderr,"%s:%d: %s\n", __FILE__, __LINE__, #x); exit(1); } } while (0)

static _Alignas(4096) u64 root[512];
static unsigned allocs;
u64 kwin_vm_test_cr3, kwin_vm_test_cr4, kwin_vm_test_efer;
bool kwin_vm_test_nx = true;
u64 tsc_hz = 2000000000;
int tz_offset_min;
static u64 uptime, boot;
u64 time_us(void) { return uptime; }
u64 time_ms(void) { return uptime / 1000; }
u64 clock_epoch_at(u64 ms) { return boot + ms / 1000 + (i64)tz_offset_min * 60; }
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p = malloc(n); CHECK(p); ++allocs; return p; }
void kfree(void *p) { CHECK(p && allocs); --allocs; free(p); }
void klog(const char *fmt, ...) { (void)fmt; CHECK(0); }

static void calendar_check(void) {
    kwin_system_time date = {1601,1,13,1,0,0,0,0}, back;
    u64 ft;
    CHECK(kwin_st_to_ft(&date, &ft) && !ft);
    CHECK(kwin_ft_to_st(0, &back) && back.day_of_week == 1 && back.year == 1601);
    CHECK(kwin_ft_to_st(116444736000000000ULL, &back));
    CHECK(back.year == 1970 && back.month == 1 && back.day == 1 && back.day_of_week == 4);
    CHECK(kwin_epoch_to_ft(0, 0, &ft) && ft == 116444736000000000ULL);
    CHECK(kwin_epoch_to_ft(0, 999999, &ft) && ft == 116444736009999990ULL);
    CHECK(!kwin_epoch_to_ft(0, 1000000, &ft));
    CHECK(!kwin_epoch_to_ft(~0ULL, 1, &ft));
    CHECK(!kwin_epoch_to_ft(0, 0, NULL));
    CHECK(!kwin_ft_to_st(0, NULL) && !kwin_st_to_ft(&date, NULL) && !kwin_st_to_ft(NULL, &ft));
    CHECK(kwin_ft_to_st(INT64_MAX, &back) && back.year == 30828 && back.month == 9 &&
          back.day == 14 && back.hour == 2 && back.minute == 48 &&
          back.second == 5 && back.millisecond == 477);
    CHECK(!kwin_ft_to_st((u64)INT64_MAX + 1, &back));
    CHECK(!kwin_ft_to_st(UINT64_MAX, &back));

    const kwin_system_time invalid[] = {
        {1600,12,0,31}, {30828,1,0,1}, {1900,2,0,29}, {2100,2,0,29},
        {2024,2,0,30}, {2000,0,0,1}, {2000,13,0,1}, {2000,1,0,0},
        {2021,4,0,31}, {2021,1,0,1,24}, {2021,1,0,1,0,60},
        {2021,1,0,1,0,0,60}, {2021,1,0,1,0,0,0,1000}
    };
    for (size_t i = 0; i < sizeof invalid / sizeof *invalid; ++i) {
        ft = UINT64_MAX;
        CHECK(!kwin_st_to_ft(&invalid[i], &ft) && ft == UINT64_MAX);
    }

    /* Every Gregorian day in the documented SYSTEMTIME input range,
     * with independently advanced counters and weekday. */
    unsigned days = 0;
    for (unsigned y = 1601; y <= 30827; ++y) {
        for (unsigned m = 1; m <= 12; ++m) {
            unsigned len = (m == 4 || m == 6 || m == 9 || m == 11) ? 30 : 31;
            if (m == 2) len = 28 + (y % 400 == 0 || (y % 100 != 0 && y % 4 == 0));
            for (unsigned d = 1; d <= len; ++d, ++days) {
                date = (kwin_system_time){y,m,0xffff,d,23,59,59,999};
                CHECK(kwin_st_to_ft(&date, &ft));
                CHECK(ft == (u64)(days + 1) * 864000000000ULL - 10000);
                CHECK(kwin_ft_to_st(ft + 9999, &back));
                date.day_of_week = (days + 1) % 7;
                CHECK(!memcmp(&date, &back, sizeof date));
            }
        }
    }
    printf("Calendar: %u Gregorian dates checked, 1601..30827 inclusive.\n",days);
}

static u32 error;
static kwin_vm *vm;
static u64 call(u64 op, u64 first, u64 second) {
    struct regs r = {.rax = op, .rcx = first, .rdx = second};
    CHECK(kwin_time_dispatch(vm, &r, &error));
    CHECK(r.rcx == first && r.rdx == second);
    return r.rax;
}
static u64 read64(u64 address) {
    u64 out;
    CHECK(kwin_vm_read(vm, &out, address, sizeof out));
    return out;
}
static void clock_check(void) {
    kwin_vm_test_cr3 = virt_to_phys(root);
    kwin_vm_test_efer = 0x501;
    const u64 a = 0x210000, b = a + 4096, ro = b + 4096;
    vm = kwin_vm_create();
    CHECK(vm && kwin_vm_map(vm,a,4096,KWIN_VM_R | KWIN_VM_W,NULL,0));
    CHECK(kwin_vm_map(vm,b,4096,KWIN_VM_R | KWIN_VM_W,NULL,0));
    CHECK(kwin_vm_map(vm,ro,4096,KWIN_VM_R,NULL,0) && kwin_vm_seal(vm));
    error = 0x76543210u;
    CHECK(call(KWIN_TIME_QueryPerformanceFrequency,b - 3,0) == 1);
    CHECK(read64(b - 3) == tsc_hz);
    CHECK(call(KWIN_TIME_QueryPerformanceCounter,a,0) == 1);
    CHECK(call(KWIN_TIME_QueryPerformanceCounter,a + 8,0) == 1);
    CHECK(read64(a) <= read64(a + 8) && read64(a) > 0);
    uptime = (0x100000000ULL + 123) * 1000 + 999;
    CHECK(call(KWIN_TIME_GetTickCount64,0,0) == 0x10000007buLL);
    CHECK(call(KWIN_TIME_GetTickCount,0,0) == 123);
    CHECK(error == 0x76543210u);

    boot = 1704067200; /* 2024-01-01 00:00:00 UTC */
    uptime = 1123456;
    for (int zone = -12*60; zone <= 14*60; zone += 15) {
        tz_offset_min = zone;
        CHECK(call(KWIN_TIME_GetSystemTimeAsFileTime,b - 1,0) == 0);
        u64 ft = read64(b - 1);
        CHECK(ft == 133485408011234560ULL);
        CHECK(!call(KWIN_TIME_GetSystemTime,a,0));
        CHECK(!call(KWIN_TIME_GetLocalTime,a + 16,0));
        kwin_system_time utc, local;
        CHECK(kwin_vm_read(vm, &utc, a, sizeof utc) &&
              kwin_vm_read(vm, &local, a + 16, sizeof local));
        CHECK(utc.year == 2024 && utc.month == 1 && utc.day == 1 &&
              utc.hour == 0 && utc.minute == 0 && utc.second == 1 &&
              utc.millisecond == 123 && utc.day_of_week == 1);
        u64 local_ft;
        CHECK(kwin_st_to_ft(&local, &local_ft));
        CHECK((i64)local_ft - (i64)(ft / 10000 * 10000) == (i64)zone * 600000000);
    }
    CHECK(call(KWIN_TIME_SystemTimeToFileTime,a,b) == 1 &&
          read64(b) == 133485408011230000ULL);
    CHECK(call(KWIN_TIME_FileTimeToSystemTime,b,b) == 1); /* overlapping buffers */
    CHECK(read64(a) == read64(b) && read64(a+8) == read64(b+8));
    CHECK(call(KWIN_TIME_SystemTimeToFileTime,b,b) == 1);
    CHECK(call(KWIN_TIME_CompareFileTime,b,b) == 0);
    CHECK(call(KWIN_TIME_CompareFileTime,ro,b) == UINT32_MAX);
    CHECK(call(KWIN_TIME_CompareFileTime,b,ro) == 1);
    CHECK(error == 0x76543210u);

    const u64 bad[] = {0, 0xffff, a - 7, ro - 2, ro, ro + 4096, UINT64_MAX - 2, 1ULL << 47};
    u16 sentinel = 0xa53c, check;
    CHECK(kwin_vm_write(vm,ro - 2,&sentinel,2));
    for (size_t i = 0; i < sizeof bad / sizeof *bad; ++i) {
        error = 0;
        CHECK(!call(KWIN_TIME_QueryPerformanceCounter,bad[i],0) && error == 998);
        error = 0;
        CHECK(!call(KWIN_TIME_FileTimeToSystemTime,b,bad[i]) && error == 998);
        CHECK(kwin_vm_read(vm,&check,ro - 2,2) && check == sentinel);
        struct regs r = {.rax = KWIN_TIME_GetLocalTime, .rcx = bad[i]};
        CHECK(!kwin_time_dispatch(vm,&r,&error)); /* VOID calls fault */
    }
    CHECK(!call(KWIN_TIME_SystemTimeToFileTime,0,b) && error == 998);
    CHECK(!call(KWIN_TIME_FileTimeToSystemTime,UINT64_MAX,b) && error == 998);
    CHECK(!call(KWIN_TIME_SystemTimeToFileTime,ro,b) && error == 87);
    CHECK(read64(b) == 133485408011230000ULL);
    u64 invalid = (u64)INT64_MAX + 1;
    CHECK(kwin_vm_write(vm,a,&invalid,8));
    CHECK(!call(KWIN_TIME_FileTimeToSystemTime,a,b) && error == 87);
    struct regs r = {.rax = KWIN_TIME_GetTickCount | (1ULL << 32)};
    CHECK(!kwin_time_dispatch(vm,&r,&error));
    CHECK(!kwin_time_dispatch(vm,NULL,&error) && !kwin_time_dispatch(NULL,&r,&error) &&
          !kwin_time_dispatch(vm,&r,NULL));
    kwin_vm_destroy(vm);
    CHECK(!allocs);
}

int main(void) {
    calendar_check();
    clock_check();
    printf("Win64 clocks: %llu assertions, ten services, real VM helpers, no guest execution.\n", checks);
    return 0;
}
