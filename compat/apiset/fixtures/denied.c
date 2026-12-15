/* Both negative-control clients must be rejected before guest entry. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
void WINAPI entry(void) {
#ifdef WRONG_CONTRACT
    SetLastError(9);
#else
    (void)GetTickCount();
#endif
    ExitProcess(9);
}
