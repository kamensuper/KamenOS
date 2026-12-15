#include "trace.h"
#include <winternl.h>
__declspec(dllimport) LONG WINAPI LifeValue(void);
__declspec(dllimport) LONG WINAPI BasePulseAlias(void);
typedef LONG (WINAPI *PulseFn)(void);

static BOOL in_loader(HMODULE base,HMODULE chain) {
    PPEB peb=NtCurrentTeb()->ProcessEnvironmentBlock;
    if (!peb || !peb->Ldr) return FALSE;
    LIST_ENTRY *head=&peb->Ldr->InMemoryOrderModuleList;
    unsigned seen=0,steps=0;
    for (LIST_ENTRY *item=head->Flink; item!=head; item=item->Flink) {
        if (!item || ++steps>16) return FALSE;
        LDR_DATA_TABLE_ENTRY *rec=CONTAINING_RECORD(item,LDR_DATA_TABLE_ENTRY,InMemoryOrderLinks);
        if (rec->DllBase==base) seen|=1;
        if (rec->DllBase==chain) seen|=2;
        if (rec->DllBase==(void *)&__ImageBase) seen|=4;
    }
    return seen==7;
}

void entry(void) {
    if (LifeValue()!=42 || BasePulseAlias()!=37) ExitProcess(10);
    HMODULE parent=GetModuleHandleA("base.dll"), child=GetModuleHandleW(L"chain");
    if (!parent || !child || parent==child || !in_loader(parent,child)) ExitProcess(11);
    FARPROC forwarded=GetProcAddress(child,"BasePulseAlias");
    FARPROC direct=GetProcAddress(parent,"Pulse");
    if (!direct || direct!=forwarded || ((PulseFn)(void *)forwarded)()!=37) ExitProcess(12);
    if (!emit('X')) ExitProcess(13);
    ExitProcess(42);
}
