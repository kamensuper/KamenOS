/* CRT-free Win64 client; 37 imports from nine API-set contracts plus
 * ExitProcess from KERNEL32. All are calls to ordinary Windows functions. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0602
#include <windows.h>
#define MUST(x,n) do { if (!(x)) ExitProcess(n); } while (0)
#define PROC "api-ms-win-core-processthreads-l1-1-0.dll"
#define HEAP L"api-ms-win-core-heap-l1-1-0.dll"

static void ids(void) {
    STARTUPINFOW info;
    GetStartupInfoW(&info);
    MUST(info.cb==sizeof(info) && GetCurrentProcessId()!=0 && GetCurrentProcess(),10);
    MUST(GetCurrentThreadId() && GetCurrentThreadId()==GetThreadId(GetCurrentThread()),11);
    SetLastError(0x5ca1);
    MUST(GetLastError()==0x5ca1,12);
    DWORD slot=TlsAlloc();
    MUST(slot!=TLS_OUT_OF_INDEXES && TlsSetValue(slot,&info),13);
    MUST(TlsGetValue(slot)==&info && !GetLastError() && TlsFree(slot),14);
}

static void memory(void) {
    HANDLE heap=GetProcessHeap();
    BYTE *data=HeapAlloc(heap,HEAP_ZERO_MEMORY,80);
    MUST(heap && data && !data[0] && !data[79],20);
    data[79]=42;
    volatile BYTE *region=VirtualAlloc(NULL,4096,MEM_COMMIT | MEM_RESERVE,PAGE_READWRITE);
    MUST(region && !region[0],21);
    *region=data[79];
    MUST(HeapFree(heap,0,data),22);
    DWORD old;
    MUST(VirtualProtect((void *)region,4096,PAGE_READONLY,&old) && old==PAGE_READWRITE,23);
    MEMORY_BASIC_INFORMATION q;
    MUST(VirtualQuery((void *)region,&q,sizeof q)==sizeof q && q.Protect==PAGE_READONLY &&
         q.State==MEM_COMMIT && *region==42,24);
    MUST(VirtualFree((void *)region,0,MEM_RELEASE),25);
}

static void clock_checks(void) {
    LARGE_INTEGER a,b,f;
    MUST(QueryPerformanceFrequency(&f) && f.QuadPart>0 && QueryPerformanceCounter(&a),30);
    ULONGLONG ms=GetTickCount64();
    DWORD now=GetTickCount();
    MUST(now-(DWORD)ms<60000,31);
    SYSTEMTIME t; FILETIME x,y;
    GetSystemTime(&t);
    MUST(t.wYear>=1970 && SystemTimeToFileTime(&t,&x),32);
    GetSystemTimeAsFileTime(&y);
    ULONGLONG old=((ULONGLONG)x.dwHighDateTime<<32)|x.dwLowDateTime;
    ULONGLONG later=((ULONGLONG)y.dwHighDateTime<<32)|y.dwLowDateTime;
    MUST(later>=old && later-old<600000000ull,33);
    MUST(QueryPerformanceCounter(&b) && b.QuadPart>=a.QuadPart,34);
}

static void library(void) {
    HMODULE borrowed=GetModuleHandleA("KERNEL32.dll");
    HMODULE self=GetModuleHandleW(NULL), copy=NULL;
    MUST(borrowed && self && self!=borrowed,40);
    MUST(GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            "kernel32",&copy) && copy==borrowed,41);
    MUST(GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            NULL,&copy) && copy==self,42);
    char path[260]; WCHAR wide[260];
    DWORD n=GetModuleFileNameA(self,path,260);
    MUST(n && n<260 && n==GetModuleFileNameW(self,wide,260),43);
    for (DWORD i=0;i<=n;i++) MUST(wide[i]==(BYTE)path[i],44);
    HMODULE a=LoadLibraryExA(PROC,NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    HMODULE b=LoadLibraryExW(HEAP,NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    HMODULE c=LoadLibraryW(L"API-MS-WIN-CORE-PROFILE-L1-1-0");
    MUST(a && b && c,45);
    typedef DWORD (WINAPI *Fn)(void);
    Fn f=(Fn)(void *)GetProcAddress(a,"GetCurrentProcessId");
    MUST(f && f()==GetCurrentProcessId(),46);
    MUST(!GetProcAddress(a,"NotInTheContract") && GetLastError()==ERROR_PROC_NOT_FOUND,47);
    MUST(!LoadLibraryW(L"api-ms-win-core-heap-l1-1-99.dll") &&
         GetLastError()==ERROR_MOD_NOT_FOUND,48);
    MUST(FreeLibrary(c) && FreeLibrary(b) && FreeLibrary(a),49);
}

void WINAPI entry(void) {
    ids();
    memory();
    clock_checks();
    library();
    ExitProcess(42);
}
