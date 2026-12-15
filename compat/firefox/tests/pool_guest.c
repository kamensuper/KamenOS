/* Private CPL3 regression for the default MSVCP140/launcher callback pool.
 * Ordinary Win64 imports only. This is not a Firefox build or entry test. */
#define _WIN32_WINNT 0x0601
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

static volatile DWORD count[4];
static DWORD primary;
static PTP_WORK work;
static PTP_TIMER timer;
static PTP_WAIT wait;
static HANDLE ready;
static HMODULE ref;
static int context;

#define TEST(cond,code) do { if (!(cond)) ExitProcess(100+(code)); } while (0)
static ULONGLONG born,prior_kernel,prior_user;
static ULONGLONG units(FILETIME v) {
    return ((ULONGLONG)v.dwHighDateTime<<32)|v.dwLowDateTime;
}
static void sample(void) {
    FILETIME creation,stop,k,u;
    TEST(GetProcessTimes((HANDLE)(LONG_PTR)-1,&creation,&stop,&k,&u),51);
    TEST(units(creation) && (!born || units(creation)==born) && !units(stop),52);
    TEST(units(k)>=prior_kernel && units(u)>=prior_user,53);
    born=units(creation); prior_kernel=units(k); prior_user=units(u);
}
static void received(void *ptr,unsigned lane) {
    TEST(ptr==&context && GetCurrentThreadId()==primary+1 && !count[lane],21+lane);
    TEST(SetEvent(ready),31+lane);
}
/* An actual RX function in the same image, deliberately not in the four
 * approved callback entries. The API must decline it before queueing. */
void CALLBACK cb_reject(PTP_CALLBACK_INSTANCE i,void *c,PTP_WORK item) {
    (void)i; (void)c; (void)item;
    ExitProcess(199);
}
void CALLBACK cb_work(PTP_CALLBACK_INSTANCE i,void *c,PTP_WORK item) {
    TEST(i && item==work && ref,41);
    sample();
    FreeLibraryWhenCallbackReturns(i,ref);
    count[0]=1;
    TEST(c==&context && GetCurrentThreadId()==primary+1 && SetEvent(ready),42);
}
void CALLBACK cb_timer(PTP_CALLBACK_INSTANCE i,void *c,PTP_TIMER item) {
    TEST(i && item==timer,43);
    received(c,1);
    /* Force a real overlapping wait before callback completion. */
    Sleep(30);
    count[1]=1;
}
void CALLBACK cb_wait(PTP_CALLBACK_INSTANCE i,void *c,PTP_WAIT item,TP_WAIT_RESULT result) {
    TEST(i && item==wait && result==WAIT_OBJECT_0 && !count[2],44);
    count[2]=1;
    TEST(c==&context && GetCurrentThreadId()==primary+1 && SetEvent(ready),45);
}
void CALLBACK cb_legacy(void *c,BOOLEAN timed_out) {
    TEST(timed_out==TRUE,46);
    received(c,3);
    Sleep(30);
    count[3]=1;
}
void WINAPI entry(void) {
    primary=GetCurrentThreadId();
    sample();
    TEST(primary && !CreateThreadpoolWork(cb_reject,&context,NULL) &&
         GetLastError()==ERROR_INVALID_PARAMETER,1);
    HANDLE signal=CreateEventW(NULL,FALSE,FALSE,NULL), registration=NULL;
    ready=CreateEventW(NULL,FALSE,FALSE,NULL);
    TEST(signal && ready && signal!=ready,2);
    TEST(GetModuleHandleExW(0,L"kernel32.dll",&ref) && ref,3);
    work=CreateThreadpoolWork(cb_work,&context,NULL);
    timer=CreateThreadpoolTimer(cb_timer,&context,NULL);
    wait=CreateThreadpoolWait(cb_wait,&context,NULL);
    TEST(work && timer && wait,4);
    SubmitThreadpoolWork(work);
    TEST(WaitForSingleObject(ready,3000)==WAIT_OBJECT_0 && count[0]==1,5);
    FILETIME due={(DWORD)-30000,0xffffffffu};
    SetThreadpoolTimer(timer,&due,0,0);
    TEST(WaitForSingleObject(ready,3000)==WAIT_OBJECT_0,6);
    WaitForThreadpoolTimerCallbacks(timer,FALSE);
    TEST(count[1]==1,7);
    SetThreadpoolWait(wait,signal,NULL);
    TEST(SetEvent(signal) && WaitForSingleObject(ready,3000)==WAIT_OBJECT_0 &&
         count[2]==1 && WaitForSingleObject(signal,0)==WAIT_TIMEOUT,8);
    TEST(RegisterWaitForSingleObject(&registration,signal,cb_legacy,&context,1,WT_EXECUTEONLYONCE) &&
         registration && WaitForSingleObject(ready,3000)==WAIT_OBJECT_0,9);
    TEST(UnregisterWaitEx(registration,INVALID_HANDLE_VALUE) && count[3]==1,10);
    CloseThreadpoolWait(wait);
    CloseThreadpoolTimer(timer);
    CloseThreadpoolWork(work);
    TEST(CloseHandle(ready) && CloseHandle(signal) && primary==GetCurrentThreadId(),11);
    sample();
    TEST(prior_kernel && prior_user,54);
    ExitProcess(42);
}
