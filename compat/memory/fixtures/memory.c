/* A fixed Windows x64 console fixture. All calls use standard imports.
 * The lab runs six fresh copies. IDs 3102..3105 deliberately test
 * hardware denial of data access in disposable, isolated guests only. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0602
#include <windows.h>
#include <stdint.h>
_Static_assert(sizeof(MEMORY_BASIC_INFORMATION) == 48, "Win64 ABI");
#define MUST(x,n) do { if (!(x)) ExitProcess(n); } while (0)
#define PG 4096u
static void heap_tests(void) {
    HANDLE process = GetProcessHeap();
    uintptr_t peb;
    __asm__ volatile ("movq %%gs:0x60,%0" : "=r"(peb));
    MUST(process && *(HANDLE *)(peb + 0x30) == process, 100);
    HANDLE second = HeapCreate(0, 0, PG);
    MUST(second && process != second, 101);
    HANDLE heaps[2];
    MUST(GetProcessHeaps(2, heaps) == 2, 102);
    MUST((heaps[0] == process && heaps[1] == second) || (heaps[0] == second && heaps[1] == process), 103);
    BYTE *data = HeapAlloc(process, HEAP_ZERO_MEMORY, 4097);
    MUST(data && !((uintptr_t)data & 15) && HeapSize(process, 0, data) >= 4097, 104);
    for (DWORD i=0; i<4097; ++i) { MUST(!data[i],105); data[i]=(BYTE)(i+3); }
    BYTE *other = HeapAlloc(second, 0, 128);
    MUST(other && HeapValidate(second,0,other), 106);
    BYTE *larger = HeapReAlloc(process, HEAP_ZERO_MEMORY, data, 8195);
    MUST(larger && HeapSize(process,0,larger)>=8195, 107);
    for (DWORD i=0; i<4097; ++i) MUST(larger[i]==(BYTE)(i+3),108);
    for (DWORD i=4097; i<8195; ++i) MUST(!larger[i],109);
    MUST(HeapFree(process, 0, larger) && HeapValidate(process, 0, NULL), 110);
    MUST(HeapDestroy(second),111);
}
static void virtual_tests(DWORD pid) {
    MEMORY_BASIC_INFORMATION info;
    DWORD old;
    BYTE *region = VirtualAlloc(NULL, 3 * PG, MEM_RESERVE, PAGE_READWRITE);
    MUST(region && !((uintptr_t)region & 65535), 120);
    MUST(VirtualQuery(region,&info,sizeof(info))==sizeof(info) && info.State==MEM_RESERVE
         && info.RegionSize==3*PG && info.AllocationBase==region,121);
    volatile BYTE *at = VirtualAlloc(region + PG + 1, 23, MEM_COMMIT, PAGE_READWRITE);
    MUST(at==region+PG && !*at && !at[PG-1],122);
    *at=0xab;
    MUST(VirtualProtect(region+PG,1,PAGE_READONLY,&old) && old==PAGE_READWRITE,123);
    MUST(VirtualQuery(region+PG,&info,sizeof(info))==sizeof(info) && info.RegionSize==PG
         && info.State==MEM_COMMIT && info.Protect==PAGE_READONLY && info.Type==MEM_PRIVATE,124);
    MUST(*at==0xab,125);
    if (pid == 3102) { *at=0xcc; ExitProcess(201); }
    MUST(VirtualProtect(region+PG,PG,PAGE_NOACCESS,&old) && old==PAGE_READONLY,126);
    if (pid == 3103) ExitProcess(*at);
    MUST(VirtualProtect(region+PG,PG,PAGE_READWRITE,&old) && old==PAGE_NOACCESS && *at==0xab,127);
    MUST(VirtualFree(region+PG,PG,MEM_DECOMMIT),128);
    if (pid == 3104) ExitProcess(*at);
    MUST(VirtualAlloc(region+PG,PG,MEM_COMMIT,PAGE_READWRITE)==region+PG && !*at,129);
    *at=0x5a;
    MUST(!VirtualProtect(region,PG,PAGE_READONLY,&old) && GetLastError()!=0,130);
    MUST(VirtualFree(region,0,MEM_RELEASE),131);
    if (pid == 3105) ExitProcess(*at);
    MUST(VirtualQuery(region,&info,sizeof(info))==sizeof(info) && info.State==MEM_FREE,132);
}
void WINAPI mainCRTStartup(void) {
    heap_tests();
    virtual_tests(GetCurrentProcessId());
    ExitProcess(42);
}
