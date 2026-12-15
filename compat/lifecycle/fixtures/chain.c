#include "trace.h"
__declspec(dllimport) LONG WINAPI Pulse(void);
static BOOL visited;

LONG WINAPI LifeValue(void) {
    return visited ? Pulse()+5 : -1;
}

BOOL WINAPI DllMain(HINSTANCE self,DWORD why,LPVOID reserved) {
    if (self!=(HINSTANCE)&__ImageBase || Pulse()!=37) return FALSE;
    if (why==DLL_PROCESS_ATTACH) {
        if (!reserved || visited) return FALSE;
        visited=TRUE;
#ifdef REJECT_ATTACH
        emit('R');
        return FALSE;
#else
        return emit('C');
#endif
    }
    if (why==DLL_PROCESS_DETACH && visited) {
        visited=FALSE;
        emit(reserved?'c':'r');
    }
    return TRUE;
}
