/* Trusted, freestanding Windows program for two private guest processes.
 * It requests only the same fixed image and two redirected pipe handles.
 * The negative child test deliberately faults. Run only inside the lab. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <stdint.h>

typedef struct {
    uint64_t foreign, page, location;
    DWORD sender, sequence;
    BYTE bytes[64];
} Packet;
_Static_assert(sizeof(Packet)==96,"packet length");
_Static_assert(sizeof(STARTUPINFOW)==104 && sizeof(PROCESS_INFORMATION)==24,"Win64 ABI");
_Static_assert(sizeof(SECURITY_ATTRIBUTES)==24,"Win64 security ABI");

static volatile DWORD cookie;
static DWORD pid_gs(void) {
    DWORD v;
    __asm__ volatile ("movl %%gs:0x40,%0" : "=r"(v));
    return v;
}
static BOOL receive(HANDLE h, Packet *msg) {
    DWORD used = 0;
    while (used < sizeof *msg) {
        DWORD n = 0;
        if (!ReadFile(h,(BYTE *)msg+used,sizeof *msg-used,&n,NULL) ||
            !n || n > sizeof *msg-used) return FALSE;
        used += n;
    }
    return TRUE;
}
static BOOL send_packet(HANDLE h, const Packet *msg) {
    DWORD n = 0;
    return WriteFile(h,msg,sizeof *msg,&n,NULL) && n == sizeof *msg;
}
static BYTE transform(BYTE b, DWORD seq, DWORD i) {
    return (BYTE)((b^0x9d) + i*47 + seq*13);
}

static DWORD child(const STARTUPINFOW *si, WCHAR kind) {
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE), output = GetStdHandle(STD_OUTPUT_HANDLE);
    if (!input || !output || input != si->hStdInput || output != si->hStdOutput ||
            GetStdHandle(STD_ERROR_HANDLE) != output || input == output) return 60;
    if (cookie || !pid_gs() || pid_gs() != GetCurrentProcessId()) return 61;
    cookie = 0xc300f7ab;
    for (DWORD i=0; i<12; ++i) {
        Packet data;
        if (!receive(input,&data) || data.sequence != i || data.sender == pid_gs() ||
            data.location != (uintptr_t)&cookie) return 62;
        if (!i) {
            /* The read and write handles inherited for stdio are deliberately
             * different from the parent's non-inherited response reader. */
            DWORD fl = 0;
            if (GetHandleInformation((HANDLE)(uintptr_t)data.foreign,&fl) ||
                GetLastError() != ERROR_INVALID_HANDLE) return 63;
            if (!GetHandleInformation(input,&fl) || fl != HANDLE_FLAG_INHERIT ||
                !GetHandleInformation(output,&fl) || fl != HANDLE_FLAG_INHERIT) return 64;
            DWORD wrote = 99;
            if (WriteFile(output,(const void *)(uintptr_t)data.page,16,&wrote,NULL) ||
                GetLastError() != ERROR_NOACCESS || wrote != 0) return 65;
            if (kind == L'F') {
                /* Parent-only VA under the child's own CR3: exact negative control. */
                cookie = *(volatile DWORD *)(uintptr_t)data.page;
                return 66;
            }
        }
        data.sender = GetCurrentProcessId();
        for (DWORD j=0; j<sizeof data.bytes; ++j)
            data.bytes[j] = transform(data.bytes[j],i,j);
        if (!send_packet(output,&data) || cookie != 0xc300f7ab) return 67;
    }
    /* Leave both pipe handles open on purpose: exit must reclaim them. */
    return 81;
}
static BOOL launch(const WCHAR *path, STARTUPINFOW *si, PROCESS_INFORMATION *pi) {
    return CreateProcessW(path,NULL,NULL,NULL,TRUE,0,NULL,NULL,si,pi);
}
static DWORD parent(WCHAR kind) {
    if (cookie || pid_gs() != GetCurrentProcessId()) return 10;
    cookie = 0x6799a1f3;
    static const WCHAR image[] = L"C:\\KamenOS\\Ferry.exe";
    SECURITY_ATTRIBUTES sa = {sizeof(sa),NULL,TRUE};
    HANDLE to_child, from_child, read_end, write_end;
    if (!CreatePipe(&read_end,&to_child,&sa,64) || !CreatePipe(&from_child,&write_end,&sa,64))
        return 11;
    DWORD bad_count = 1;
    BYTE guard = 0x71;
    if (WriteFile(read_end,&guard,1,&bad_count,NULL) || bad_count ||
        GetLastError() != ERROR_ACCESS_DENIED) return 26;
    bad_count = 1;
    if (ReadFile(to_child,&guard,1,&bad_count,NULL) || bad_count ||
        GetLastError() != ERROR_ACCESS_DENIED || guard != 0x71) return 27;
    STARTUPINFOW si = {0};
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = read_end;
    si.hStdOutput = si.hStdError = write_end;
    PROCESS_INFORMATION pi = {0};
    /* Extra inheritable ends are expressly prohibited by this lab policy. */
    if (launch(image,&si,&pi) || GetLastError() != ERROR_ACCESS_DENIED ||
        pi.hProcess || pi.hThread) return 12;
    if (!SetHandleInformation(to_child,HANDLE_FLAG_INHERIT,0) ||
        !SetHandleInformation(from_child,HANDLE_FLAG_INHERIT,0)) return 13;
    if (launch(L"C:\\KamenOS\\Other.exe",&si,&pi) || GetLastError() != ERROR_ACCESS_DENIED ||
        pi.hProcess || pi.hThread) return 14;
    if (!launch(image,&si,&pi) || !pi.hProcess || !pi.hThread ||
        GetProcessId(pi.hProcess) != pi.dwProcessId || pi.dwProcessId == pid_gs() ||
        GetThreadId(pi.hThread) != pi.dwThreadId || pi.dwThreadId == GetCurrentThreadId())
        return 15;
    DWORD code;
    if (!GetExitCodeProcess(pi.hProcess,&code) || code != STILL_ACTIVE ||
        WaitForSingleObject(pi.hProcess,0) != WAIT_TIMEOUT || !CloseHandle(pi.hThread) ||
        !CloseHandle(read_end) || !CloseHandle(write_end)) return 16;
    DWORD fl;
    if (GetHandleInformation(read_end,&fl) || GetLastError() != ERROR_INVALID_HANDLE) return 17;
    volatile DWORD *private_word = (volatile DWORD *)(uintptr_t)0x4b000000;
    *private_word = 0x51be7329;
    DWORD key = (DWORD)GetTickCount64() ^ (GetCurrentProcessId()*73);
    for (DWORD i=0; i<12; ++i) {
        Packet req = {(uintptr_t)from_child,(uintptr_t)private_word,(uintptr_t)&cookie,
                      pid_gs(),i,{0}}, resp;
        for (DWORD j=0; j<sizeof req.bytes; ++j) {
            key = key * 1664525u + 1013904223u;
            req.bytes[j] = (BYTE)(key >> 24);
        }
        if (!send_packet(to_child,&req)) return 18;
        if (kind == L'F') break;
        if (!receive(from_child,&resp) || resp.sender != pi.dwProcessId || resp.sequence != i ||
            resp.location != (uintptr_t)&cookie) return 19;
        for (DWORD j=0; j<sizeof req.bytes; ++j)
            if (resp.bytes[j] != transform(req.bytes[j],i,j)) return 20;
        if (cookie != 0x6799a1f3 || pid_gs() != GetCurrentProcessId()) return 21;
    }
    if (WaitForSingleObject(pi.hProcess,1000) != WAIT_OBJECT_0 ||
        !GetExitCodeProcess(pi.hProcess,&code) ||
        code != (kind == L'F' ? 0xc0000005u : 81u)) return 22;
    DWORD count=1;
    BYTE b=0;
    if (ReadFile(from_child,&b,1,&count,NULL) || count || GetLastError() != ERROR_BROKEN_PIPE)
        return 23;
    if (WriteFile(to_child,&b,1,&count,NULL) || count || GetLastError() != ERROR_BROKEN_PIPE)
        return 24;
    if (*private_word != 0x51be7329 || cookie != 0x6799a1f3 ||
        !CloseHandle(pi.hProcess) || !CloseHandle(to_child) || !CloseHandle(from_child))
        return 25;
    return 42;
}
void WINAPI entry(void) {
    WCHAR mode[2];
    if (GetEnvironmentVariableW(L"FERRY_CASE",mode,2) != 1) ExitProcess(90);
    STARTUPINFOW si;
    GetStartupInfoW(&si);
    if (si.cb != sizeof si) ExitProcess(91);
    ExitProcess(si.dwFlags & STARTF_USESTDHANDLES ? child(&si,mode[0]) : parent(mode[0]));
}
