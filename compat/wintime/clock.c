/* A normal MinGW-w64 freestanding Win64 EXE. No KamenOS headers,
 * shared protocol, custom instructions, CRT, or private runtime. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0601
#include <windows.h>
static ULONGLONG to_u64(FILETIME v) {
    return ((ULONGLONG)v.dwHighDateTime << 32) | v.dwLowDateTime;
}

void WINAPI entry(void) {
    LARGE_INTEGER hz, a, b;
    if (!QueryPerformanceFrequency(&hz) || hz.QuadPart <= 0 ||
        !QueryPerformanceCounter(&a)) ExitProcess(10);
    ULONGLONG start = GetTickCount64();
    DWORD short_tick = GetTickCount();
    ULONGLONG end = GetTickCount64();
    if (end < start || short_tick - (DWORD)start > end - start) ExitProcess(11);
    SYSTEMTIME epoch = {1970,1,6,1,0,0,0,0}, back;
    FILETIME unix_time, now, rounded;
    if (!SystemTimeToFileTime(&epoch, &unix_time) ||
        to_u64(unix_time) != 116444736000000000ULL ||
        !FileTimeToSystemTime(&unix_time, &back) ||
        back.wYear != 1970 || back.wDayOfWeek != 4) ExitProcess(12);
    SYSTEMTIME leap = {2000,2,0,29,23,59,59,997};
    if (!SystemTimeToFileTime(&leap,&rounded) ||
        !FileTimeToSystemTime(&rounded,&back) || back.wDayOfWeek != 2 ||
        back.wDay != 29 || back.wMilliseconds != 997) ExitProcess(13);
    leap.wYear = 2100;
    if (SystemTimeToFileTime(&leap,&rounded)) ExitProcess(14);
    GetSystemTimeAsFileTime(&now);
    if (CompareFileTime(&unix_time,&now) >= 0 ||
        CompareFileTime(&now,&now) != 0 ||
        CompareFileTime(&now,&unix_time) <= 0) ExitProcess(15);
    if (!FileTimeToSystemTime(&now, &back) || !SystemTimeToFileTime(&back, &rounded) ||
        to_u64(now) - to_u64(rounded) >= 10000) ExitProcess(16);
    SYSTEMTIME utc, local;
    GetSystemTime(&utc);
    GetLocalTime(&local);
    if (!SystemTimeToFileTime(&utc,&rounded) || !SystemTimeToFileTime(&local,&rounded))
        ExitProcess(17);
    if (!QueryPerformanceCounter(&b) || b.QuadPart <= a.QuadPart) ExitProcess(18);
    static const char message[] = "KWIN-TIME-OK\n";
    DWORD count = 0;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),message,sizeof(message) - 1,&count,NULL) ||
        count != sizeof(message) - 1) ExitProcess(19);
    ExitProcess(42);
}
