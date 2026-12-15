/* KamenOS Win64: bounded Kernel32 clock services, guest operation numbers.
 * Shared with the user import bridge. Use bare names: X(identifier, op). */
#pragma once
#define KWIN_TIME_APIS(X)                 \
    X(QueryPerformanceCounter, 0x300)     \
    X(QueryPerformanceFrequency, 0x301)   \
    X(GetTickCount, 0x302)                \
    X(GetTickCount64, 0x303)              \
    X(GetSystemTimeAsFileTime, 0x304)     \
    X(GetSystemTime, 0x305)               \
    X(GetLocalTime, 0x306)                \
    X(SystemTimeToFileTime, 0x307)        \
    X(FileTimeToSystemTime, 0x308)        \
    X(CompareFileTime, 0x309)

#ifndef __ASSEMBLER__
#include "kwin_vm.h"
#define KWIN_TIME_ENUM(name, id) KWIN_TIME_##name = id,
enum kwin_time_op { KWIN_TIME_APIS(KWIN_TIME_ENUM) };
#undef KWIN_TIME_ENUM

/* Only the supervisor supplies vm, r and last_error. All guest addresses go
 * through the validated VM copy helpers. False: reject/fault this call;
 * true: delivered an API result, including Win32 BOOL failure. */
/* Supervisor-owned UTC creation timestamp in 100 ns units. */
bool kwin_time_filetime_utc(u64 *out);
bool kwin_time_dispatch(kwin_vm *vm, struct regs *r, u32 *last_error);
#endif
