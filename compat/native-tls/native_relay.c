/* A genuine two-thread Windows PE, no private system calls or kernel headers. */
#define _WIN32_WINNT 0x0602
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include "native_tls.h"

/* A non-zero COFF SECREL offset: linker .tls$AAA precedes Clang's .tls$.
 * The compiler resolves each thread's address, not a private OS helper. */
extern const IMAGE_DOS_HEADER __ImageBase;
extern const unsigned char ___tls_start__[], ___tls_end__[];
__attribute__((section(".tls$AAA"),aligned(64),used))
static const ULONGLONG prefix[8]={0xa44144};
volatile DWORD _tls_index=TLS_OUT_OF_INDEXES;
const IMAGE_TLS_DIRECTORY64 _tls_used={
    .StartAddressOfRawData=(ULONGLONG)___tls_start__,
    .EndAddressOfRawData=(ULONGLONG)___tls_end__-16,
    .AddressOfIndex=(ULONGLONG)&_tls_index,
    .AddressOfCallBacks=0,
    .SizeOfZeroFill=16,
    .Characteristics=IMAGE_SCN_ALIGN_64BYTES
};

static BOOL local_is(volatile RelayLocal *s, DWORD count, DWORD marker) {
    return s && s==relay_local() && !((uintptr_t)s&63u) &&
           s->module==&__ImageBase && s->seed==RELAY_TLS_SEED && s->count==count &&
           !s->zero[0] && s->zero[1]==marker && !s->zero[2] && !s->zero[3];
}


typedef struct {
    HANDLE go, done;
    DWORD slot, pid, tid;
    ULONG_PTR teb, peb, low, top, main_tls;
    volatile ULONG_PTR worker_tls;
    volatile DWORD turn, value;
    WCHAR mode;
} Shared;

static uintptr_t self(void) {
    uintptr_t x;
    __asm__ volatile ("movq %%gs:0x30,%0" : "=r"(x));
    return x;
}
static uintptr_t process_env(void) {
    uintptr_t x;
    __asm__ volatile ("movq %%gs:0x60,%0" : "=r"(x));
    return x;
}
static DWORD own_tid(void) {
    DWORD x;
    __asm__ volatile ("movl %%gs:0x48,%0" : "=r"(x));
    return x;
}

/* Once both parties start, no system calls, kernel aid or cooperative
 * yields are available inside this loop. Each side must be preempted
 * repeatedly, and XMM4 must still hold its private marker on resumption.
 * The outer lab watchdog also bounds a failed or missing scheduler. */
static BOOL turns(Shared *s, DWORD id, uint64_t marker) {
    uint64_t saved;
    DWORD goal = id + 12;
    __asm__ volatile (
        "movq %3,%%xmm4\n"
        "1: cmpl %1,%2\n"
        "je 2f\n"
        "pause\n"
        "jmp 1b\n"
        "2: lock incl %2\n"
        "addl $2,%1\n"
        "cmpl %4,%1\n"
        "jne 1b\n"
        "movq %%xmm4,%0\n"
        : "=&r"(saved), "+&r"(id), "+m"(s->turn)
        : "r"(marker), "r"(goal)
        : "xmm4", "cc", "memory");
    return saved == marker;
}
static DWORD update(DWORD x) { return x * 1664525u + 1013904223u; }

static DWORD WINAPI worker(LPVOID context) {
    Shared *s = context;
    volatile RelayLocal *local=relay_local();
    if (!local_is(local,0,0) || (uintptr_t)local==s->main_tls) return 58;
    s->worker_tls=(uintptr_t)local;
    local->count=34;
    local->zero[1]=0x2222;

    ULONG_PTR low, top;
    GetCurrentThreadStackLimits(&low,&top);
    if ((ULONG_PTR)&low < low || (ULONG_PTR)&top >= top ||
        !(top <= s->low || low >= s->top) || GetCurrentProcessId() != s->pid ||
        GetCurrentThreadId() == s->tid || own_tid() != GetCurrentThreadId() ||
        self() == s->teb || process_env() != s->peb) return 50;
    if (s->mode == L'G') {
        /* A controlled one-byte store in the private worker stack guard. */
        *(volatile BYTE *)(low - 1) = 7;
        return 51;
    }
    if (s->mode == L'L') {
        /* Negative fixture; only the outer per-process budget may stop it. */
        for (;;) YieldProcessor();
    }
    if (TlsGetValue(s->slot) || GetLastError() != ERROR_SUCCESS ||
        !TlsSetValue(s->slot,(void *)(uintptr_t)0x202)) return 52;
    SetLastError(0xb22);
    if (!turns(s,1,UINT64_C(0x8123456789abcdef)) || GetLastError() != 0xb22) return 53;
    if (TlsGetValue(s->slot) != (void *)(uintptr_t)0x202) return 54;
    for (DWORD i = 0; i < 16; ++i) {
        if (WaitForSingleObject(s->go,1000) != WAIT_OBJECT_0) return 55;
        if (!local_is(local,34+i,0x2222)) return 59;
        ++local->count;
        s->value = update(s->value);
        if (!SetEvent(s->done)) return 56;
    }
    if (WaitForSingleObject(s->go,1000) != WAIT_OBJECT_0 ||
        TlsGetValue(s->slot) || GetLastError() != ERROR_SUCCESS) return 57;
    if (!local_is(local,50,0x2222)) return 60;
    return 73; /* exercise the Windows start-routine return path */
}

void WINAPI entry(void) {
    volatile RelayLocal *local=relay_local();
    if (!local_is(local,0,0)) ExitProcess(30);
    local->count=17;
    local->zero[1]=0x1111;
    WCHAR mode[2];
    if (GetEnvironmentVariableW(L"RELAY_CASE",mode,2) != 1) ExitProcess(10);
    Shared *s = VirtualAlloc(NULL,4096,MEM_COMMIT | MEM_RESERVE,PAGE_READWRITE);
    if (!s || s->value || s->turn) ExitProcess(11);
    s->mode = mode[0];
    s->main_tls=(uintptr_t)local;
    s->teb = self();
    s->peb = process_env();
    s->pid = GetCurrentProcessId();
    s->tid = GetCurrentThreadId();
    GetCurrentThreadStackLimits(&s->low,&s->top);
    if (!s->teb || !s->peb || own_tid() != s->tid ||
        (ULONG_PTR)&s < s->low || (ULONG_PTR)&s >= s->top) ExitProcess(12);
    if (s->mode == L'N') {
        DWORD t = 0xaaff5511;
        if (CreateThread(NULL,0,(LPTHREAD_START_ROUTINE)(uintptr_t)s,NULL,0,&t) ||
            GetLastError() != ERROR_NOACCESS || t != 0xaaff5511) ExitProcess(13);
        HANDLE old = CreateEventW(NULL,TRUE,TRUE,NULL);
        if (!old || WaitForSingleObject(old,0) != WAIT_OBJECT_0 ||
            WaitForSingleObject(old,0) != WAIT_OBJECT_0 || !ResetEvent(old) ||
            WaitForSingleObject(old,0) != WAIT_TIMEOUT || !CloseHandle(old)) ExitProcess(14);
        HANDLE live = CreateEventW(NULL,FALSE,FALSE,NULL);
        if (!live || old == live || SetEvent(old) || GetLastError() != ERROR_INVALID_HANDLE ||
            WaitForSingleObject(old,0) != WAIT_FAILED || GetLastError() != ERROR_INVALID_HANDLE ||
            CloseHandle(old) || GetLastError() != ERROR_INVALID_HANDLE ||
            WaitForSingleObject(live,0) != WAIT_TIMEOUT || !CloseHandle(live) ||
            !VirtualFree(s,0,MEM_RELEASE)) ExitProcess(15);
        ExitProcess(42);
    }
    s->go = CreateEventW(NULL,FALSE,FALSE,NULL);
    s->done = CreateEventW(NULL,FALSE,FALSE,NULL);
    if (!s->go || !s->done) ExitProcess(16);
    ULONGLONG before = GetTickCount64();
    if (WaitForSingleObject(s->go,12) != WAIT_TIMEOUT || GetTickCount64() - before < 12)
        ExitProcess(17);
    s->slot = TlsAlloc();
    if (s->slot == TLS_OUT_OF_INDEXES || !TlsSetValue(s->slot,(void *)(uintptr_t)0x101))
        ExitProcess(18);
    DWORD tid = 0;
    HANDLE child = CreateThread(NULL,0,worker,s,0,&tid);
    if (!child || !tid || tid == s->tid || GetThreadId(child) != tid) ExitProcess(19);
    if (s->mode == L'G' || s->mode == L'L') {
        WaitForSingleObject(child,INFINITE);
        ExitProcess(20);
    }
    SetLastError(0xa11);
    if (!turns(s,0,UINT64_C(0x19fedcba98765432)) || GetLastError() != 0xa11) ExitProcess(21);
    if (own_tid() != s->tid || self() != s->teb || process_env() != s->peb ||
        TlsGetValue(s->slot) != (void *)(uintptr_t)0x101) ExitProcess(22);
    DWORD code;
    if (!GetExitCodeThread(child,&code) || code != STILL_ACTIVE) ExitProcess(23);
    DWORD expected = 0x92317503;
    for (DWORD i=0; i < 16; ++i) {
        if (!s->worker_tls || s->worker_tls==s->main_tls ||
            !local_is(local,17+i,0x1111)) ExitProcess(31);
        ++local->count;
        s->value = expected;
        if (!SetEvent(s->go) || WaitForSingleObject(s->done,1000) != WAIT_OBJECT_0) ExitProcess(24);
        expected = update(expected);
        if (s->value != expected || WaitForSingleObject(s->done,0) != WAIT_TIMEOUT) ExitProcess(25);
    }
    /* A freed and then reallocated slot must be clear on both live threads. */
    if (!TlsFree(s->slot) || TlsAlloc() != s->slot || TlsGetValue(s->slot) ||
        GetLastError() != ERROR_SUCCESS || !SetEvent(s->go)) ExitProcess(26);
    if (WaitForSingleObject(child,1000) != WAIT_OBJECT_0 ||
        !GetExitCodeThread(child,&code)) ExitProcess(27);
    if (code != 73) ExitProcess(code);
    if (!local_is(local,33,0x1111)) ExitProcess(32);
    if (s->turn != 12 || !CloseHandle(child) || !CloseHandle(s->go) ||
        !CloseHandle(s->done) || !TlsFree(s->slot) || !VirtualFree(s,0,MEM_RELEASE))
        ExitProcess(28);
    ExitProcess(42);
}
