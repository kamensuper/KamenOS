#define SEED 1
#include "store.h"
__declspec(dllimport) DWORD WINAPI ReadStore(void);
__declspec(dllimport) DWORD WINAPI AdvanceStore(void);
static void NTAPI on_event(void *owner,DWORD why,void *reserved) {
    Store *s=local();
    if (owner!=&__ImageBase || reserved || !s) return;
    if (why==DLL_PROCESS_ATTACH && pristine(s) && ReadStore()==40 && emit('E')) {
        s->count=1; s->zero[3]=0xabcdef;
    }
    if (why==DLL_PROCESS_DETACH && s->count==2 && s->zero[3]==0xabcdef)
        emit('e');
}
PIMAGE_TLS_CALLBACK const events[]={on_event,NULL};
void entry(void) {
    Store *s=local();
    if (!s || s->count!=1 || s->zero[3]!=0xabcdef || s->zero[0]) ExitProcess(10);
    if (ReadStore()!=40 || AdvanceStore()!=41 || ReadStore()!=41) ExitProcess(11);
    if (s!=local() || s->count!=1 || s->seed+ReadStore()!=42) ExitProcess(12);
    s->count=2;
    if (!emit('X')) ExitProcess(13);
    ExitProcess(42);
}
