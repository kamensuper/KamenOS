/* Valid Win64 PE client for the private arith.dll. No CRT, custom services
 * or kernel-specific opcodes. Only documented KERNEL32 and DLL imports. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
__declspec(dllimport) unsigned AddBias(unsigned value);
__declspec(dllimport) unsigned DoubleValue(unsigned value);
typedef unsigned (*math_fn)(unsigned);

void entry(void) {
    unsigned v = AddBias(DoubleValue(20));
    if (v!=42) ExitProcess(10);
#ifdef DYNAMIC_TEST
    HMODULE h = GetModuleHandleW(L"aRiTh.dll");
    if (!h || GetModuleHandleA("arith")!=h) ExitProcess(11);
    if (!GetModuleHandleW(NULL) || GetModuleHandleA(NULL)==h) ExitProcess(12);
    if (GetProcAddress(h,"NotPresent") || GetLastError()!=ERROR_PROC_NOT_FOUND) ExitProcess(13);
    math_fn triple = (math_fn)(void *)GetProcAddress(h,"TripleValue");
    math_fn twice = (math_fn)(void *)GetProcAddress(h,MAKEINTRESOURCEA(7));
    if (!triple || !twice || triple(14)!=42 || twice(21)!=42) ExitProcess(14);
    HMODULE ref = LoadLibraryW(L"ARITH");
    if (ref!=h || !FreeLibrary(ref) || GetModuleHandleA("arith.dll")!=h) ExitProcess(15);
    if (LoadLibraryA("missing.dll") || GetLastError()!=ERROR_MOD_NOT_FOUND) ExitProcess(16);
    if (!GetProcAddress(GetModuleHandleW(L"kernel32.dll"), "ExitProcess")) ExitProcess(17);
    char path[80];
    WCHAR wide[80];
    DWORD n=GetModuleFileNameA(h,path,80);
    if (!n || n>=80 || path[n] || GetModuleHandleA(path)!=h) ExitProcess(19);
    if (GetModuleFileNameW(h,wide,80)!=n || GetModuleHandleW(wide)!=h) ExitProcess(20);
    if (GetModuleFileNameW(h,wide,4)!=4 || wide[3]!=0 || GetLastError()!=ERROR_INSUFFICIENT_BUFFER)
        ExitProcess(21);
    HMODULE borrowed=NULL;
    if (!GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                            GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            (const char *)(void *)triple,&borrowed) || borrowed!=h) ExitProcess(22);
    if (!GetModuleHandleExW(0,L"arith.dll",&ref) || ref!=h || !FreeLibrary(ref)) ExitProcess(23);
    ref=LoadLibraryExA("arith.dll",NULL,LOAD_LIBRARY_SEARCH_APPLICATION_DIR);
    if (ref!=h || !FreeLibrary(ref)) ExitProcess(24);
    ref=LoadLibraryExW(L"kernel32.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!ref || !FreeLibrary(ref)) ExitProcess(25);
    if (LoadLibraryExW(L"arith.dll",NULL,LOAD_LIBRARY_SEARCH_SYSTEM32) ||
        GetLastError()!=ERROR_MOD_NOT_FOUND) ExitProcess(26);
#endif
    static const char message[]="KWIN-DLL-OK\n";
    DWORD count=0;
    if (!WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),message,sizeof(message)-1,&count,NULL)
        || count!=sizeof(message)-1) ExitProcess(18);
    ExitProcess(v);
}
