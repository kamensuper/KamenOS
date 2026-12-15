/* The fixture emits a single letter per verified event via Win32 WriteFile.
 * No private KamenOS imports, privileged instructions, or compiler runtime. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
extern IMAGE_DOS_HEADER __ImageBase;
static BOOL emit(char stage) {
    DWORD n=0;
    return WriteFile(GetStdHandle(STD_OUTPUT_HANDLE),&stage,1,&n,NULL) && n==1;
}
