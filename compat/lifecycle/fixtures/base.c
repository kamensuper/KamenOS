#include "trace.h"
static DWORD slot=TLS_OUT_OF_INDEXES;
static LONG cookie=37;
static LONG *volatile token=&cookie;
static BOOL attached;

LONG WINAPI Pulse(void) {
    if (!attached || slot==TLS_OUT_OF_INDEXES || TlsGetValue(slot)!=token)
        return -1;
    return *token;
}

BOOL WINAPI DllMain(HINSTANCE self,DWORD why,LPVOID reserved) {
    if (self!=(HINSTANCE)&__ImageBase) return FALSE;
    if (why==DLL_PROCESS_ATTACH) {
        if (!reserved || attached || *token!=37) return FALSE;
        slot=TlsAlloc();
        if (slot==TLS_OUT_OF_INDEXES || !TlsSetValue(slot,token)) return FALSE;
        attached=TRUE;
        return Pulse()==37 && emit('B');
    }
    if (why==DLL_PROCESS_DETACH) {
        if (Pulse()==37 && TlsFree(slot)) {
            attached=FALSE;
            slot=TLS_OUT_OF_INDEXES;
            emit(reserved?'b':'u');
        }
        /* The caller must ignore a FALSE result on detach. */
        return FALSE;
    }
    return TRUE;
}
