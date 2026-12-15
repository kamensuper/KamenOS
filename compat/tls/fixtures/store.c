#define SEED 37
#include "store.h"

static DWORD slot=TLS_OUT_OF_INDEXES;
static void NTAPI first(void *owner,DWORD why,void *reserved) {
    Store *s=local();
    if (owner!=&__ImageBase || reserved || !s) return;
    if (why==DLL_PROCESS_ATTACH && pristine(s) && emit('A')) s->count=1;
    if (why==DLL_PROCESS_DETACH && (s->count==3 || s->count==4) &&
        TlsGetValue(slot)==s && emit('a')) s->count=5;
}
static void NTAPI second(void *owner,DWORD why,void *reserved) {
    Store *s=local();
    if (owner!=&__ImageBase || reserved || !s) return;
    if (why==DLL_PROCESS_ATTACH && s->count==1 && emit('B')) {
        s->count=2; s->zero[0]=0x1234;
    }
    if (why==DLL_PROCESS_DETACH && s->count==5 && s->zero[0]==0x1234 && emit('b'))
        s->count=6;
}
PIMAGE_TLS_CALLBACK const events[]={first,second,NULL};

DWORD WINAPI ReadStore(void) {
    Store *s=local();
    return s && TlsGetValue(slot)==s && s->zero[0]==0x1234 ? s->seed+s->count : 0;
}
DWORD WINAPI AdvanceStore(void) {
    Store *s=local();
    if (!s || ReadStore()!=40) return 0;
    ++s->count;
    return ReadStore();
}

BOOL WINAPI DllMain(HINSTANCE self,DWORD why,LPVOID reserved) {
    Store *s=local();
    if (self!=(HINSTANCE)&__ImageBase || !s) return FALSE;
    if (why==DLL_PROCESS_ATTACH) {
        if (!reserved || s->count!=2 || (slot=TlsAlloc())==TLS_OUT_OF_INDEXES ||
            !TlsSetValue(slot,s)) return FALSE;
        s->count=3;
#ifdef REJECT_ATTACH
        emit('R');
        return FALSE;
#else
        return ReadStore()==40 && emit('D');
#endif
    }
    if (why==DLL_PROCESS_DETACH && ReadStore()==43 && TlsFree(slot)) {
        slot=TLS_OUT_OF_INDEXES;
        emit(reserved?'d':'r');
    }
    return TRUE;
}
