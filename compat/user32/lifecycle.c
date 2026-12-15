/*
 * Ordinary x64 MinGW-w64 GUI program, no Kamen imports or private traps.
 * Runs complete, cancelled and nested window lifecycles, checking each
 * notification before its corresponding public API returns. Negative modes
 * are separate, deliberately selected lab builds; never the normal app.
 */
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <objbase.h>
#include <winstring.h>
#include <roapi.h>
#include <stdint.h>

_Static_assert(sizeof(CREATESTRUCTW)==80 && sizeof(WNDCLASSEXW)==80, "Win64");
_Static_assert(sizeof(PAINTSTRUCT)==72 && sizeof(MSG)==48, "Win64");
static const WCHAR name[]=L"LifecycleFixture";
static const WCHAR title[]=L"Lifecycle / Win64";
static HANDLE serial;
static HINSTANCE instance;
#if !defined(WAIT_IN_CREATE) && !defined(EXIT_IN_CREATE)
static const RECT stripe={12,12,76,23};
static DWORD timestamps;
#endif
static int current_depth, peak_depth;
typedef struct {
    HWND h;
    int mode, state, paints;
    unsigned order;
} record;
static record outer, inner, nested, recycle;
#if !defined(WAIT_IN_CREATE) && !defined(EXIT_IN_CREATE)
static record reject_nc, reject_create;
#endif
static void logmsg(const char *text, DWORD n) {
    DWORD written=0;
    if (serial && serial!=INVALID_HANDLE_VALUE)
        WriteFile(serial,text,n,&written,NULL);
}
#define SAY(s) logmsg(s "\n",(DWORD)sizeof(s))
#define CHECK(expr, code) do { if (!(expr)) { SAY("LIFECYCLE-FAIL-" #code); ExitProcess(code); } } while (0)
#define MSG_ECHO (WM_APP + 3)

static HWND create(record *r, int mode) {
    r->mode=mode;
    r->state=r->paints=0;
    r->order=0;
    r->h=NULL;
    return CreateWindowExW(0,name,title,WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,
                           CW_USEDEFAULT,360,200,NULL,NULL,instance,r);
}
static void draw(HWND w, record *r) {
    PAINTSTRUCT p;
    HDC dc=BeginPaint(w,&p);
    CHECK(dc && p.hdc==dc,131);
    RECT client;
    CHECK(GetClientRect(w,&client) && client.right>100 && client.bottom>50,132);
    if (r->paints) {
        CHECK(p.rcPaint.left==12 && p.rcPaint.top==12 &&
              p.rcPaint.right==76 && p.rcPaint.bottom==23,133);
    }
    HBRUSH b=CreateSolidBrush(r->paints?RGB(131,220,192):RGB(15,29,48));
    CHECK(b && FillRect(dc,&client,b) && DeleteObject(b),134);
    CHECK(EndPaint(w,&p),135);
    ++r->paints;
}
static LRESULT CALLBACK observe(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    record *r=(record *)GetWindowLongPtrW(w,GWLP_USERDATA);
    if (msg==WM_NCCREATE) {
        const CREATESTRUCTW *c=(const CREATESTRUCTW *)lp;
        CHECK(c && c->hInstance==instance && c->lpszName && c->lpszName[0]=='L',101);
        r=(record *)c->lpCreateParams;
        CHECK(r && !r->state && !r->h && IsWindow(w),102);
        r->h=w; r->state=1; r->order=1;
        CHECK(!GetPropW(w,L"KamenOS.Record") && SetPropW(w,L"KamenOS.Record",r),149);
        CHECK(!SetWindowLongPtrW(w,GWLP_USERDATA,(LONG_PTR)r),103);
        if (r->mode==1) return FALSE;
        return DefWindowProcW(w,msg,wp,lp);
    }
    if (!r) return DefWindowProcW(w,msg,wp,lp);
    CHECK(w==r->h,104);
    switch (msg) {
    case WM_CREATE: {
        const CREATESTRUCTW *c=(const CREATESTRUCTW *)lp;
        CHECK(c && c->lpCreateParams==r && r->state==1,105);
        r->state=2; r->order=r->order*10+2;
        if (r->mode==2) return -1;
        ++current_depth;
        if (peak_depth<current_depth) peak_depth=current_depth;
        if (r->mode==3) {
            HWND h=create(&inner,4);
            CHECK(h && h==inner.h && inner.state==2,106);
            CHECK(DestroyWindow(h) && !IsWindow(h) && inner.order==1234,107);
            CHECK(IsWindow(w) && outer.state==2,108);
        } else if (r->mode==4) {
            HWND h=create(&nested,0);
            CHECK(h && h==nested.h && nested.state==2,109);
            CHECK(SendMessageW(outer.h,MSG_ECHO,0x1122,0x3344)==0x4466,110);
            CHECK(DestroyWindow(h) && nested.order==1234 && !IsWindow(h),111);
        } else if (r->mode==5) {
            /* Self-destruction must not resurrect the window or let an old
             * continuation access a new occupant of the same native slot. */
            CHECK(DestroyWindow(w) && !IsWindow(w),112);
            CHECK(create(&recycle,0) && recycle.h!=w,113);
        } else if (r->mode==6) {
            ShowWindow(w,SW_SHOW);
            CHECK(GetDC(w)!=NULL,114); /* intentionally left live at teardown */
#ifdef WAIT_IN_CREATE
            SAY("LIFECYCLE-WAIT-IN-CREATE");
            MSG m;
            (void)GetMessageW(&m,NULL,MSG_ECHO,MSG_ECHO);
            CHECK(FALSE,115);
#elif defined(EXIT_IN_CREATE)
            SAY("LIFECYCLE-EXIT-IN-CREATE");
            ExitProcess(67);
#endif
        }
        --current_depth;
        return 0;
    }
    case WM_PAINT: draw(w,r); return 0;
    case WM_DESTROY:
        CHECK(r->state==2 && IsWindow(w),116);
        r->state=3; r->order=r->order*10+3;
        return 0;
    case WM_NCDESTROY:
        CHECK((r->state==1 || r->state==3) && IsWindow(w),117);
        r->state=4; r->order=r->order*10+4;
        CHECK(GetPropW(w,L"KamenOS.Record")==r && RemovePropW(w,L"KamenOS.Record")==r,150);
        CHECK((record *)SetWindowLongPtrW(w,GWLP_USERDATA,0)==r,118);
        return DefWindowProcW(w,msg,wp,lp);
    case MSG_ECHO: return (LRESULT)wp+lp;
    }
    return DefWindowProcW(w,msg,wp,lp);
}
#if !defined(WAIT_IN_CREATE) && !defined(EXIT_IN_CREATE)
/* Ordinary ABI test for the desktop queries imported on the Firefox
 * launcher's delayed USER32 path. No host memory or host IDs are supplied. */
static BOOL same(const WCHAR *a,const WCHAR *b) {
    while (*a==*b) { if (!*a) return TRUE; ++a; ++b; }
    return FALSE;
}
static void check_userobjects(void) {
    const DWORD tid=GetCurrentThreadId();
    HWINSTA station=GetProcessWindowStation();
    HDESK desk=GetThreadDesktop(tid);
    CHECK(station && desk && (HANDLE)station!=(HANDLE)desk,190);
    CHECK(station==GetProcessWindowStation() && desk==GetThreadDesktop(tid),191);
    CHECK(!GetThreadDesktop(0) && GetLastError()==ERROR_INVALID_THREAD_ID,192);
    DWORD required=0;
    CHECK(!GetUserObjectInformationW(station,UOI_NAME,NULL,0,&required) &&
          GetLastError()==ERROR_INSUFFICIENT_BUFFER && required==sizeof(L"WinSta0"),193);
    WCHAR namebuf[20];
    namebuf[0]=0x1234;
    CHECK(!GetUserObjectInformationW(station,UOI_NAME,namebuf,required-1,&required) &&
          GetLastError()==ERROR_INSUFFICIENT_BUFFER && namebuf[0]==0x1234,194);
    SetLastError(0xabcd);
    CHECK(GetUserObjectInformationW(station,UOI_NAME,namebuf,required,&required) &&
          same(namebuf,L"WinSta0") && GetLastError()==0xabcd,195);
    CHECK(GetUserObjectInformationW(station,UOI_TYPE,namebuf,sizeof namebuf,&required) &&
          same(namebuf,L"WindowStation") && required==sizeof(L"WindowStation"),196);
    CHECK(GetUserObjectInformationW(desk,UOI_NAME,namebuf,sizeof namebuf,NULL) &&
          same(namebuf,L"Default"),197);
    CHECK(GetUserObjectInformationW(desk,UOI_TYPE,namebuf,sizeof namebuf,&required) &&
          same(namebuf,L"Desktop") && required==sizeof(L"Desktop"),198);
    CHECK(!GetUserObjectInformationW(NULL,UOI_NAME,namebuf,sizeof namebuf,&required) &&
          GetLastError()==ERROR_INVALID_HANDLE,199);
    SAY("LIFECYCLE-USEROBJECTS-OK");
}

static void check_topology(void) {
    union {
        ULONGLONG aligned;
        BYTE bytes[1536];
    } storage;
    const HANDLE current=GetCurrentThread();
    CHECK(SetThreadAffinityMask(current,1)==1,280);
    CHECK(!SetThreadAffinityMask(current,0) && GetLastError()==ERROR_INVALID_PARAMETER,281);
    CHECK(!SetThreadAffinityMask(current,3) && GetLastError()==ERROR_INVALID_PARAMETER,282);
    CHECK(!SetThreadAffinityMask(NULL,1) && GetLastError()==ERROR_INVALID_HANDLE,283);
    DWORD capacity=0;
    CHECK(!GetLogicalProcessorInformationEx(RelationAll,NULL,&capacity) &&
          GetLastError()==ERROR_INSUFFICIENT_BUFFER && capacity>=224 && capacity<=sizeof storage,284);
    PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX rows=(PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)&storage;
    DWORD bytes=capacity-1;
    storage.bytes[0]=0xaa;
    CHECK(!GetLogicalProcessorInformationEx(RelationAll,rows,&bytes) &&
          GetLastError()==ERROR_INSUFFICIENT_BUFFER && bytes==capacity && storage.bytes[0]==0xaa,285);
    CHECK(GetLogicalProcessorInformationEx(RelationAll,rows,&bytes) && bytes==capacity,286);
    DWORD cursor=0,cores=0,packages=0,nodes=0,groups=0,caches=0;
    while (cursor<bytes) {
        PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX row=
            (PSYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX)(storage.bytes+cursor);
        CHECK(row->Size>=8 && row->Size<=bytes-cursor,287);
        switch (row->Relationship) {
        case RelationProcessorCore:
        case RelationProcessorPackage:
            CHECK(row->Size==48 && row->Processor.GroupCount==1 &&
                  row->Processor.GroupMask[0].Mask==1 && !row->Processor.GroupMask[0].Group,288);
            if (row->Relationship==RelationProcessorCore) ++cores;
            else ++packages;
            break;
        case RelationNumaNode:
            CHECK(row->Size==48 && !row->NumaNode.NodeNumber && row->NumaNode.GroupMask.Mask==1,289);
            ++nodes;
            break;
        case RelationCache:
            CHECK(row->Size==56 && row->Cache.LineSize && row->Cache.CacheSize &&
                  row->Cache.Associativity && row->Cache.GroupMask.Mask==1,290);
            ++caches;
            break;
        case RelationGroup:
            CHECK(row->Size==80 && row->Group.ActiveGroupCount==1 &&
                  row->Group.GroupInfo[0].ActiveProcessorCount==1 &&
                  row->Group.GroupInfo[0].ActiveProcessorMask==1,291);
            ++groups;
            break;
        default: CHECK(FALSE,292);
        }
        cursor+=row->Size;
    }
    CHECK(cores==1 && packages==1 && nodes==1 && groups==1 && caches>0 && cursor==bytes,293);
    CHECK(GetLogicalProcessorInformationEx(RelationCache,rows,&bytes) && bytes==caches*56,294);
    SAY("LIFECYCLE-TOPOLOGY-OK");
}
static uint64_t ticks(FILETIME t) {
    return ((uint64_t)t.dwHighDateTime<<32)|t.dwLowDateTime;
}
static void check_usage(BOOL initial) {
    static FILETIME start,kernel,user;
    FILETIME creation={17,0},exit_time={19,0},k={23,0},u={29,0},now;
    HANDLE self=GetCurrentProcess();
    CHECK(!GetProcessTimes(NULL,&creation,&exit_time,&k,&u) &&
          GetLastError()==ERROR_INVALID_HANDLE && ticks(creation)==17,300);
    CHECK(!GetProcessTimes(self,&creation,&exit_time,&k,&exit_time) &&
          GetLastError()==ERROR_INVALID_PARAMETER && ticks(k)==23,301);
    CHECK(!GetProcessTimes(self,&creation,&exit_time,&k,NULL) &&
          GetLastError()==ERROR_NOACCESS && ticks(creation)==17 && ticks(exit_time)==19 &&
          ticks(k)==23 && ticks(u)==29,302);
    SetLastError(0x7755);
    CHECK(GetProcessTimes(self,&creation,&exit_time,&k,&u) && GetLastError()==0x7755,303);
    GetSystemTimeAsFileTime(&now);
    CHECK(ticks(creation)>0 && ticks(now)>=ticks(creation) && !ticks(exit_time) &&
          ticks(k)>0 && ticks(u)>0 && (ticks(k)%10)==0 && (ticks(u)%10)==0,304);
    if (initial) { start=creation; kernel=k; user=u; return; }
    CHECK(ticks(creation)==ticks(start) && ticks(k)>ticks(kernel) && ticks(u)>ticks(user),305);
    SAY("LIFECYCLE-PROCESS-TIMES-OK");
}
static BOOL equal_ansi(const char *a,const char *b) {
    while (*a && *a==*b) { a++; b++; }
    return *a==*b;
}
static void check_diagnostics(void) {
    char text[64]={0};
    const DWORD base=FORMAT_MESSAGE_FROM_SYSTEM|FORMAT_MESSAGE_IGNORE_INSERTS;
    SetLastError(0xcadb);
    CHECK(FormatMessageA(base,NULL,ERROR_ACCESS_DENIED,0,text,sizeof text,NULL)==19 &&
          equal_ansi(text,"Access is denied.\r\n") && GetLastError()==0xcadb,270);
    CHECK(!FormatMessageA(base,NULL,ERROR_ACCESS_DENIED,0,text,19,NULL) &&
          GetLastError()==ERROR_INSUFFICIENT_BUFFER,271);
    CHECK(!FormatMessageA(base,NULL,ERROR_ACCESS_DENIED,0x405,text,sizeof text,NULL) &&
          GetLastError()==ERROR_RESOURCE_LANG_NOT_FOUND,272);
    CHECK(!FormatMessageA(base,NULL,0x3fffffff,0,text,sizeof text,NULL) &&
          GetLastError()==ERROR_MR_MID_NOT_FOUND,273);
    DWORD_PTR args[]={(DWORD_PTR)"Code",0xfab};
    CHECK(FormatMessageA(FORMAT_MESSAGE_FROM_STRING|FORMAT_MESSAGE_ARGUMENT_ARRAY,
                         "%1: %2!08X!%n%0end",0,0,text,sizeof text,(va_list *)args)==16 &&
          equal_ansi(text,"Code: 00000FAB\r\n"),274);
    char *allocated=NULL;
    CHECK(FormatMessageA(base|FORMAT_MESSAGE_ALLOCATE_BUFFER,NULL,ERROR_ACCESS_DENIED,0,
                          (LPSTR)&allocated,128,NULL)==19 &&
          allocated && equal_ansi(allocated,"Access is denied.\r\n"),275);
    CHECK(HeapFree(GetProcessHeap(),0,allocated),276);
    SAY("LIFECYCLE-FORMAT-OK");
}
static void check_winrt(void) {
    _Static_assert(sizeof(HSTRING_HEADER)==24 && sizeof(HSTRING)==8,"Win64 HSTRING");
    const WCHAR class_name[]=L"KamenOS.Unregistered";
    const UINT32 n=(UINT32)(sizeof(class_name)/sizeof(WCHAR))-1u;
    const IID id={0x00000035,0,0,{0xc0,0,0,0,0,0,0,0x46}};
    HSTRING_HEADER header;
    HSTRING str=(HSTRING)1;
    void *factory=(void *)1;
    SetLastError(0xbabe);
    CHECK(WindowsCreateStringReference(NULL,0,&header,&str)==S_OK && !str,250);
    CHECK(WindowsCreateStringReference(NULL,5,&header,&str)==E_POINTER && !str,251);
    CHECK(WindowsCreateStringReference(class_name,n-1,&header,&str)==E_INVALIDARG && !str,252);
    CHECK(WindowsCreateStringReference(class_name,n,&header,&str)==S_OK && str &&
          GetLastError()==0xbabe,253);
    CHECK(RoGetActivationFactory(str,&id,&factory)==CO_E_NOTINITIALIZED && !factory,254);
    CHECK(CoInitializeEx(NULL,COINIT_MULTITHREADED|COINIT_DISABLE_OLE1DDE)==S_OK,255);
    CHECK(CoInitializeEx(NULL,COINIT_MULTITHREADED)==S_FALSE &&
          CoInitialize(NULL)==RPC_E_CHANGED_MODE,256);
    factory=(void *)1;
    CHECK(RoGetActivationFactory(str,&id,&factory)==REGDB_E_CLASSNOTREG && !factory,257);
    CoUninitialize();
    CHECK(RoGetActivationFactory(str,&id,&factory)==REGDB_E_CLASSNOTREG && !factory,258);
    CoUninitialize();
    CHECK(RoGetActivationFactory(str,&id,&factory)==CO_E_NOTINITIALIZED && !factory,259);
    CHECK(CoInitialize(NULL)==S_OK &&
          CoInitializeEx(NULL,COINIT_APARTMENTTHREADED)==S_FALSE,260);
    CoUninitialize();
    CoUninitialize();
    CHECK(GetLastError()==0xbabe,261);
    SAY("LIFECYCLE-WINRT-OK");
}

static unsigned locale_calls;
static BOOL CALLBACK check_locale_entry(LPWSTR name,DWORD flags,LPARAM context) {
    CHECK(name && same(name,L"en-US") && flags==(LOCALE_WINDOWS|LOCALE_SPECIFICDATA),230);
    ++locale_calls;
    if (context==0x1234567887654321LL) {
        CHECK(locale_calls==1 &&
              EnumSystemLocalesEx(check_locale_entry,LOCALE_SPECIFICDATA,7,NULL),231);
        CHECK(locale_calls==2 && same(name,L"en-US"),232);
        return TRUE;
    }
    CHECK(context==7 && locale_calls==2,233);
    name[0]='X'; /* mutable CPL3 copy, never the outer or authoritative name */
    return FALSE;
}
/* These nine KERNEL32 names are ordinary imports in the signed launcher
 * and its C++ runtime. A test PE calls the same checked implementation. */
static void check_locale(void) {
    WCHAR namebuf[LOCALE_NAME_MAX_LENGTH]={0},entry[16]={0};
    DWORD cp=0;
    CPINFO info;
    CHECK(GetUserDefaultLCID()==0x0409 && GetUserDefaultLangID()==0x0409,220);
    namebuf[0]=0x1234;
    CHECK(!GetUserDefaultLocaleName(namebuf,5) && GetLastError()==ERROR_INSUFFICIENT_BUFFER &&
          namebuf[0]==0x1234,221);
    SetLastError(0xcafe);
    CHECK(GetUserDefaultLocaleName(namebuf,LOCALE_NAME_MAX_LENGTH)==6 &&
          same(namebuf,L"en-US") && GetLastError()==0xcafe,222);
    CHECK(GetLocaleInfoEx(namebuf,LOCALE_SNAME,NULL,0)==6,223);
    CHECK(GetLocaleInfoEx(LOCALE_NAME_USER_DEFAULT,LOCALE_SNAME,entry,16)==6 &&
          same(entry,namebuf),224);
    CHECK(GetLocaleInfoEx(L"EN-us",LOCALE_ILANGUAGE,entry,16)==5 && same(entry,L"0409"),225);
    CHECK(GetLocaleInfoEx(namebuf,LOCALE_IDEFAULTANSICODEPAGE|LOCALE_RETURN_NUMBER,
                          (LPWSTR)&cp,2)==2 && cp==1252,226);
    CHECK(GetCPInfo(cp,&info) && info.MaxCharSize==1 && info.DefaultChar[0]=='?' &&
          !info.DefaultChar[1] && !info.LeadByte[0],227);
    CHECK(GetCPInfo(CP_UTF8,&info) && info.MaxCharSize==4 && !info.LeadByte[0],228);
    CHECK(!GetCPInfo(0xffffffff,&info) && GetLastError()==ERROR_INVALID_PARAMETER,229);
    CHECK(!EnumSystemLocalesEx(check_locale_entry,LOCALE_REPLACEMENT,0,NULL) &&
          GetLastError()==ERROR_INVALID_FLAGS,234);
    CHECK(!EnumSystemLocalesEx(check_locale_entry,0,0,(LPVOID)1) &&
          GetLastError()==ERROR_INVALID_PARAMETER,235);
    CHECK(EnumSystemLocalesEx(check_locale_entry,LOCALE_NEUTRALDATA,0,NULL) && !locale_calls,236);
    CHECK(EnumSystemLocalesEx(check_locale_entry,LOCALE_ALL,0x1234567887654321LL,NULL) &&
          locale_calls==2,237);
    SAY("LIFECYCLE-NLS-OK");
    WORD mask[5]={0};
    CHECK(GetStringTypeW(CT_CTYPE1,L"Zf7\t",-1,mask) &&
          mask[0]==(C1_DEFINED|C1_ALPHA|C1_UPPER) &&
          mask[1]==(C1_DEFINED|C1_ALPHA|C1_LOWER|C1_XDIGIT) &&
          mask[2]==(C1_DEFINED|C1_DIGIT|C1_XDIGIT) &&
          mask[3]==(C1_DEFINED|C1_SPACE|C1_CNTRL|C1_BLANK) &&
          mask[4]==(C1_DEFINED|C1_CNTRL),240);
    CHECK(LCMapStringEx(namebuf,LCMAP_UPPERCASE,L"caf\x00e9",-1,NULL,0,NULL,NULL,0)==5,241);
    entry[0]=0x1234;
    CHECK(!LCMapStringEx(namebuf,LCMAP_UPPERCASE,L"caf\x00e9",-1,entry,4,NULL,NULL,0) &&
          GetLastError()==ERROR_INSUFFICIENT_BUFFER && entry[0]==0x1234,242);
    CHECK(LCMapStringEx(namebuf,LCMAP_UPPERCASE,L"caf\x00e9",-1,entry,16,NULL,NULL,0)==5 &&
          same(entry,L"CAF\x00c9"),243);
    CHECK(LCMapStringEx(NULL,LCMAP_LOWERCASE,entry,4,entry,4,NULL,NULL,0)==4 &&
          same(entry,L"caf\x00e9"),244);
    CHECK(CompareStringEx(namebuf,NORM_IGNORECASE|NORM_IGNORENONSPACE,
                          entry,-1,L"CAFE",4,NULL,NULL,0)==CSTR_EQUAL,245);
    CHECK(CompareStringEx(NULL,SORT_STRINGSORT,L"bA",-1,L"Bz",-1,NULL,NULL,0)==CSTR_LESS_THAN &&
          CompareStringEx(NULL,0,L"Card",4,L"car",3,NULL,NULL,0)==CSTR_GREATER_THAN,246);
    CHECK(!CompareStringEx(NULL,0,L"a",1,L"a",1,NULL,NULL,1) &&
          GetLastError()==ERROR_INVALID_PARAMETER,247);
    const int size=LCMapStringEx(NULL,LCMAP_SORTKEY|SORT_STRINGSORT,L"Map",-1,NULL,0,NULL,NULL,0);
    WCHAR left[16],right[16];
    CHECK(size>0 && size<=(int)sizeof(left) &&
          LCMapStringEx(NULL,LCMAP_SORTKEY|SORT_STRINGSORT,L"Map",-1,left,size,NULL,NULL,0)==size &&
          LCMapStringEx(NULL,LCMAP_SORTKEY|SORT_STRINGSORT,L"May",3,right,size,NULL,NULL,0)==size,248);
    int order=0;
    for (int j=0;j<size && !order;j++) order=((BYTE *)left)[j]-((BYTE *)right)[j];
    CHECK(order<0 && ((BYTE *)left)[size-1]==0 && ((BYTE *)right)[size-1]==0,249);
    SAY("LIFECYCLE-COLLATION-OK");
    check_winrt();
    check_diagnostics();
    check_topology();
}
/* Same Win32 shape as the native event-window bootstrap in Mozilla's
 * widget/windows/nsAppShell.cpp. Independent code; never browser evidence. */
static UINT wake_event;
static unsigned event_order;
static LRESULT CALLBACK event_proc(HWND w,UINT msg,WPARAM wp,LPARAM lp) {
    if (msg==WM_NCCREATE) {
        const CREATESTRUCTW *create=(const CREATESTRUCTW *)lp;
        CHECK(create && create->hwndParent==HWND_MESSAGE && !create->lpCreateParams &&
              create->cx==10 && create->cy==10 && !event_order && IsWindow(w),200);
        event_order=1;
    } else if (msg==WM_CREATE) {
        CHECK(event_order==1,201); event_order=12;
    } else if (msg==wake_event) {
        CHECK(wp==0x1234567887654321ULL && lp==0x2468 && event_order==12,202);
        event_order=123;
        return 0x24681357;
    } else if (msg==WM_DESTROY) {
        CHECK(event_order==123,203); event_order=1234;
    } else if (msg==WM_NCDESTROY) {
        CHECK(event_order==1234 && IsWindow(w),204); event_order=12345;
    } else if (msg==WM_PAINT || msg==WM_SHOWWINDOW) CHECK(FALSE,205);
    return DefWindowProcW(w,msg,wp,lp);
}
static void check_hidden(void) {
    static const WCHAR event_name[]=L"KamenOS.PrivateEventClass";
    static const WCHAR event_title[]=L"KamenOS.EventOnly";
    WNDCLASSW cls={0};
    CHECK(!GetClassInfoW(instance,event_name,&cls) && GetLastError()==ERROR_CLASS_DOES_NOT_EXIST,206);
    wake_event=RegisterWindowMessageW(L"KamenOS.PrivateDispatch");
    CHECK(wake_event>=0xc000 && wake_event<=0xffff,207);
    cls.lpfnWndProc=event_proc;
    cls.hInstance=instance;
    cls.lpszClassName=event_name;
    ATOM atom=RegisterClassW(&cls);
    CHECK(atom,208);
    WNDCLASSW got={0};
    CHECK(GetClassInfoW(instance,event_name,&got) && got.lpfnWndProc==event_proc &&
          got.hInstance==instance && same(got.lpszClassName,event_name),209);
    HWND msg=CreateWindowExW(0,event_name,event_title,0,0,0,10,10,HWND_MESSAGE,NULL,instance,NULL);
    CHECK(msg && IsWindow(msg) && !IsWindowVisible(msg) && event_order==12,210);
    CHECK(GetClassWord(msg,GCW_ATOM)==atom &&
          GetClassLongPtrW(msg,GCLP_WNDPROC)==(ULONG_PTR)event_proc,211);
    CHECK(!FindWindowW(event_name,event_title) &&
          FindWindowExW(HWND_MESSAGE,NULL,event_name,event_title)==msg,212);
    CHECK(!ShowWindow(msg,SW_SHOW) && !IsWindowVisible(msg),213);
    MSG m;
    CHECK(!PeekMessageW(&m,NULL,0,0,PM_REMOVE),214);
    CHECK(PostMessageW(msg,wake_event,0x1234567887654321ULL,0x2468) &&
          MsgWaitForMultipleObjectsEx(0,NULL,100,QS_POSTMESSAGE,MWMO_INPUTAVAILABLE)==WAIT_OBJECT_0,215);
    CHECK(PeekMessageW(&m,msg,wake_event,wake_event,PM_NOREMOVE) && m.message==wake_event,216);
    CHECK(GetMessageW(&m,msg,wake_event,wake_event)>0 && m.hwnd==msg &&
          DispatchMessageW(&m)==0x24681357 && event_order==123,217);
    CHECK(PostMessageW(msg,wake_event,0,0) && DestroyWindow(msg) &&
          !IsWindow(msg) && event_order==12345,218);
    CHECK(!PeekMessageW(&m,NULL,0,0,PM_REMOVE) && UnregisterClassW(event_name,instance),219);
    SAY("LIFECYCLE-MESSAGE-ONLY-OK");
}
_Static_assert(sizeof(MONITORINFOEXW)==104 && sizeof(MONITORINFOEXA)==72 &&
               sizeof(DISPLAY_DEVICEW)==840 && sizeof(DEVMODEW)==220, "Win64 display ABI");
static HMONITOR display;
static RECT desktop;
static unsigned enum_calls;
static BOOL CALLBACK inspect_monitor(HMONITOR monitor,HDC dc,LPRECT bounds,LPARAM value) {
    CHECK(monitor==display && !dc && bounds && EqualRect(bounds,&desktop),151);
    ++enum_calls;
    if (value==0x1122334455667788LL) {
        /* Re-enter through the public Win64 ABI, return FALSE from the
         * nested callback, and verify that the outer rectangle survives. */
        CHECK(!EnumDisplayMonitors(NULL,NULL,inspect_monitor,1),152);
        CHECK(EqualRect(bounds,&desktop) && enum_calls==2,153);
        return TRUE;
    }
    CHECK(value==1 && SetRectEmpty(bounds) && IsRectEmpty(bounds),154);
    return FALSE;
}
static void check_display(HWND window) {
    int width=GetSystemMetrics(SM_CXSCREEN), height=GetSystemMetrics(SM_CYSCREEN);
    CHECK(width>0 && height>0 && GetSystemMetrics(SM_CMONITORS)==1,155);
    CHECK(width==GetSystemMetrics(SM_CXVIRTUALSCREEN) &&
          height==GetSystemMetrics(SM_CYVIRTUALSCREEN) && GetDoubleClickTime()>0,156);
    CHECK(SetRect(&desktop,0,0,width,height),157);
    POINT inside={width-1,height-1}, outside={-1,2};
    CHECK(PtInRect(&desktop,inside) && !PtInRect(&desktop,outside),158);
    display=MonitorFromWindow(window,MONITOR_DEFAULTTONULL);
    CHECK(display && MonitorFromPoint(inside,MONITOR_DEFAULTTONULL)==display &&
          !MonitorFromPoint(outside,MONITOR_DEFAULTTONULL) &&
          MonitorFromPoint(outside,MONITOR_DEFAULTTONEAREST)==display,159);
    MONITORINFOEXW wide; wide.cbSize=sizeof wide;
    MONITORINFOEXA narrow; narrow.cbSize=sizeof narrow;
    CHECK(GetMonitorInfoW(display,(MONITORINFO *)&wide) &&
          GetMonitorInfoA(display,(MONITORINFO *)&narrow) &&
          wide.dwFlags==MONITORINFOF_PRIMARY &&
          EqualRect(&wide.rcMonitor,&desktop) && EqualRect(&narrow.rcWork,&wide.rcWork),160);
    CHECK(wide.szDevice[0]=='\\' && wide.szDevice[4]=='D' && narrow.szDevice[4]=='D',161);
    RECT work,other;
    CHECK(SystemParametersInfoW(SPI_GETWORKAREA,0,&work,0) &&
          SystemParametersInfoA(SPI_GETWORKAREA,0,&other,0) &&
          EqualRect(&work,&other) && EqualRect(&work,&wide.rcWork),162);
    CHECK(IntersectRect(&other,&desktop,&work) && EqualRect(&other,&work),163);
    CHECK(CopyRect(&other,&desktop) && InflateRect(&other,-8,-8) &&
          OffsetRect(&other,3,-3) && UnionRect(&other,&other,&desktop) &&
          EqualRect(&other,&desktop),164);
    CHECK(SetRect(&other,-5,-5,50,45) && MonitorFromRect(&other,0)==display,165);
    CHECK(EnumDisplayMonitors(NULL,&other,inspect_monitor,0x1122334455667788LL) &&
          enum_calls==2,166);
    CHECK(OffsetRect(&other,-100,0) && !MonitorFromRect(&other,0) &&
          EnumDisplayMonitors(NULL,&other,inspect_monitor,0) && enum_calls==2,167);
    DISPLAY_DEVICEW adapter, monitor;
    adapter.cb=sizeof adapter; monitor.cb=sizeof monitor;
    CHECK(EnumDisplayDevicesW(NULL,0,&adapter,0) &&
          (adapter.StateFlags & DISPLAY_DEVICE_PRIMARY_DEVICE) &&
          !EnumDisplayDevicesW(NULL,1,&monitor,0),168);
    CHECK(EnumDisplayDevicesW(adapter.DeviceName,0,&monitor,0) &&
          (monitor.StateFlags & DISPLAY_DEVICE_ACTIVE),169);
    DEVMODEW mode;
    mode.dmSize=sizeof mode; mode.dmDriverExtra=0;
    CHECK(EnumDisplaySettingsW(NULL,0,&mode) && mode.dmPelsWidth==(DWORD)width &&
          mode.dmPelsHeight==(DWORD)height && mode.dmBitsPerPel==32,170);
    CHECK(EnumDisplaySettingsExW(wide.szDevice,ENUM_CURRENT_SETTINGS,&mode,0) &&
          mode.dmFields==(DM_POSITION|DM_BITSPERPEL|DM_PELSWIDTH|DM_PELSHEIGHT) &&
          !EnumDisplaySettingsW(NULL,1,&mode),171);
    UINT message=RegisterWindowMessageW(L"KamenOS.Lifecycle");
    CHECK(message>=0xc000 && message<=0xffff &&
          message==RegisterWindowMessageW(L"KamenOS.Lifecycle"),172);
    CHECK(GetPropW(window,L"KamenOS.Record")==&outer &&
          SetPropW(window,L"KamenOS.Dynamic",(HANDLE)(uintptr_t)0x1122334455667788ull) &&
          (uintptr_t)RemovePropW(window,L"KamenOS.Dynamic")==0x1122334455667788ull &&
          GetPropW(window,L"KamenOS.Dynamic")==NULL,173);
    SAY("LIFECYCLE-DISPLAY-OK");
}

static void CALLBACK timerproc(HWND w, UINT msg, UINT_PTR id, DWORD tick) {
    CHECK(msg==WM_TIMER && id==7 && w==outer.h && tick>0,140);
    CHECK(!timestamps++,141);
    CHECK(KillTimer(w,id),142);
    CHECK(InvalidateRect(w,&stripe,FALSE) && UpdateWindow(w) && outer.paints==2,143);
    HDC dc=GetDC(w);
    CHECK(dc && GetPixel(dc,20,20)==RGB(131,220,192),144);
    CHECK(GetPixel(dc,100,70)==RGB(15,29,48) && ReleaseDC(w,dc),145);
    SAY("LIFECYCLE-TIMER-CLIP-OK");
    CHECK(!SendMessageW(w,WM_CLOSE,0,0),146);
    CHECK(!IsWindow(w) && outer.order==1234,147);
    PostQuitMessage(42);
}
/* The no-handle queue pump used by ordinary single-threaded Windows UIs.
 * Check both "new since last observation" and non-removing wake behavior. */
static void expect_native(HWND w, UINT target, DWORD group) {
    for (unsigned n=0;n<16;n++) {
        MSG m;
        CHECK(MsgWaitForMultipleObjectsEx(0,NULL,3000,0x1dff,MWMO_INPUTAVAILABLE)==WAIT_OBJECT_0,187);
        CHECK(!(HIWORD(GetQueueStatus(QS_SENDMESSAGE))&QS_SENDMESSAGE),188);
        CHECK(PeekMessageW(&m,NULL,0,0,PM_NOREMOVE),189);
        CHECK(m.message!=WM_QUIT && m.message!=WM_PAINT,190);
        if (m.message==target) {
            CHECK(m.hwnd==w && (HIWORD(GetQueueStatus(group))&group),191);
            CHECK(MsgWaitForMultipleObjectsEx(0,NULL,0,group,MWMO_INPUTAVAILABLE)==WAIT_OBJECT_0,192);
            if (target==WM_KEYDOWN || target==WM_LBUTTONDOWN) CHECK(GetInputState(),193);
            if (group==QS_KEY) CHECK(m.wParam==VK_SPACE,194);
        }
        CHECK(PeekMessageW(&m,NULL,0,0,PM_REMOVE),195);
        DispatchMessageW(&m);
        if (m.message==target) return;
    }
    CHECK(FALSE,196);
}

static void check_queue(HWND w) {
    const DWORD all_events=0x1dff;
    MSG m;
    while (PeekMessageW(&m,NULL,0,0,PM_REMOVE)) {
        CHECK(m.message!=WM_QUIT && m.message!=WM_PAINT,174);
        DispatchMessageW(&m);
    }
    CHECK(!GetInputState() && !GetQueueStatus(QS_SENDMESSAGE),175);
    ULONGLONG before=GetTickCount64();
    CHECK(MsgWaitForMultipleObjectsEx(0,NULL,12,QS_TIMER,MWMO_INPUTAVAILABLE)==WAIT_TIMEOUT &&
          GetTickCount64()-before>=12,176);
    CHECK(PostMessageW(w,MSG_ECHO,0x5544,0x3322),177);
    CHECK(WaitMessage() &&
          MsgWaitForMultipleObjects(0,NULL,FALSE,0,QS_POSTMESSAGE)==WAIT_OBJECT_0,178);
    DWORD status=GetQueueStatus(QS_POSTMESSAGE|QS_ALLPOSTMESSAGE);
    CHECK((HIWORD(status)&QS_POSTMESSAGE) && (LOWORD(status)&QS_POSTMESSAGE),179);
    CHECK(MsgWaitForMultipleObjectsEx(0,NULL,0,QS_POSTMESSAGE,0)==WAIT_TIMEOUT,180);
    CHECK(MsgWaitForMultipleObjectsEx(0,NULL,0,all_events,MWMO_INPUTAVAILABLE)==WAIT_OBJECT_0 &&
          !(HIWORD(GetQueueStatus(QS_SENDMESSAGE))&QS_SENDMESSAGE) &&
          PeekMessageW(&m,NULL,0,0,PM_NOREMOVE) && m.message==MSG_ECHO && m.hwnd==w,181);
    CHECK(PeekMessageW(&m,NULL,0,0,PM_REMOVE) && m.message==MSG_ECHO &&
          DispatchMessageW(&m)==0x8866 && !GetQueueStatus(QS_POSTMESSAGE),182);
    SAY("LIFECYCLE-WAIT-MOUSE");
    expect_native(w,WM_LBUTTONDOWN,QS_MOUSEBUTTON);
    expect_native(w,WM_LBUTTONUP,QS_MOUSEBUTTON);
    SAY("LIFECYCLE-WAIT-KEY");
    expect_native(w,WM_KEYDOWN,QS_KEY);
    expect_native(w,WM_KEYUP,QS_KEY);
    SAY("LIFECYCLE-INPUT-OK");
    CHECK(SetTimer(w,7,30,timerproc)==7,183);
    CHECK(MsgWaitForMultipleObjectsEx(0,NULL,500,QS_TIMER,MWMO_INPUTAVAILABLE)==WAIT_OBJECT_0,184);
    CHECK(PeekMessageW(&m,NULL,0,0,PM_NOREMOVE) && m.message==WM_TIMER && m.wParam==7,185);
    CHECK(MsgWaitForMultipleObjectsEx(0,NULL,0,all_events,MWMO_INPUTAVAILABLE)==WAIT_OBJECT_0,186);
    SAY("LIFECYCLE-QUEUE-OK");
}
#endif
void WINAPI WinMainCRTStartup(void) {
    serial=GetStdHandle(STD_OUTPUT_HANDLE);
    /* The test is linked at this fixed, ordinary PE image base. The
     * MinGW linker symbol remains correct after normal PE relocation. */
    extern IMAGE_DOS_HEADER __ImageBase;
    instance=(HINSTANCE)&__ImageBase;
    WNDCLASSEXW c={0};
    c.cbSize=sizeof c; c.lpfnWndProc=observe;
    c.hInstance=instance; c.lpszClassName=name;
    CHECK(RegisterClassExW(&c),120);
#if defined(WAIT_IN_CREATE) || defined(EXIT_IN_CREATE)
    (void)create(&outer,6);
    CHECK(FALSE,121);
#else
    check_userobjects();
    check_locale();
    check_usage(TRUE);
    SetLastError(0x5ca1);
    CHECK(!IsDebuggerPresent() && GetLastError()==0x5ca1,306);
    OutputDebugStringA("PRIVATE-LIFECYCLE-NOT-SERIAL");
    OutputDebugStringA("");
    CHECK(GetLastError()==0x5ca1 && !IsDebuggerPresent(),307);
    SAY("LIFECYCLE-DIAGNOSTICS-OK");
    check_hidden();
    CHECK(!create(&reject_nc,1) && reject_nc.order==14 && !IsWindow(reject_nc.h),122);
    CHECK(!create(&reject_create,2) && reject_create.order==1234 && !IsWindow(reject_create.h),123);
    SAY("LIFECYCLE-CANCEL-OK");
    CHECK(!create(&outer,5) && outer.order==1234 && IsWindow(recycle.h),124);
    CHECK(DestroyWindow(recycle.h) && recycle.order==1234,125);
    SAY("LIFECYCLE-SELF-TEARDOWN-OK");
    HWND h=create(&outer,3);
    CHECK(h && h==outer.h && outer.order==12 && peak_depth==3 && !current_depth,126);
    SAY("LIFECYCLE-NEST-3-OK");
    ShowWindow(h,SW_SHOW);
    check_display(h);
    CHECK(UpdateWindow(h) && outer.paints==1,127);
    CHECK(UpdateWindow(h) && outer.paints==1,128);
    SAY("LIFECYCLE-SYNC-PAINT-OK");
    check_queue(h);
    MSG m;
    BOOL ok;
    while ((ok=GetMessageW(&m,NULL,0,0))>0) DispatchMessageW(&m);
    CHECK(ok==0 && m.message==WM_QUIT && m.wParam==42 && timestamps==1,130);
    check_usage(FALSE);
    CHECK(UnregisterClassW(name,instance),148);
    SAY("LIFECYCLE-UNREGISTER-OK");
    ExitProcess(42);
#endif
}
