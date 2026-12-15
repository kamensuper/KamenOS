/* One shared list for PE name binding, user thunks and checked dispatch.
 * Keep argument order stable: X(unquoted Win32 export, integer service id). */
#pragma once
#define KWIN_PROCESS_APIS(X)                 \
    X(GetCurrentProcessId,       0x200)      \
    X(GetCurrentThreadId,        0x201)      \
    X(GetCurrentProcess,         0x202)      \
    X(GetCurrentThread,          0x203)      \
    X(GetLastError,              0x204)      \
    X(SetLastError,              0x205)      \
    X(GetCommandLineW,           0x206)      \
    X(GetCurrentDirectoryW,      0x207)      \
    X(GetEnvironmentVariableW,   0x208)      \
    X(GetEnvironmentStringsW,    0x209)      \
    X(FreeEnvironmentStringsW,   0x20a)      \
    X(TlsAlloc,                  0x20b)      \
    X(TlsFree,                   0x20c)      \
    X(TlsGetValue,               0x20d)      \
    X(TlsSetValue,               0x20e)      \
    X(GetStartupInfoW,           0x20f)      \
    X(GetProcessId,              0x210)      \
    X(GetThreadId,               0x211)      \
    X(GetProcessIdOfThread,      0x212)      \
    X(GetCurrentThreadStackLimits,0x213)
