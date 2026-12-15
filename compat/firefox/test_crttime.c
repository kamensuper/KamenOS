/* Host-only differential vectors and exact signed import verification.
 * No host clock, locale or formatter is used by production code. */
#include "kwin_crttime.h"
#include "test_crt_shared.h"
#include <time.h>
#include <uchar.h>
int tz_offset_min;
static struct kwin_crttime state;
static u64 errslot;
static u64 resolve(const char *dll,const char *sym,u16 ord) {
    return kwin_crttime_import(&state,dll,sym,ord);
}
static u64 call(u32 op,u64 out,u64 cap,u64 format,u64 t,u64 names,bool expected) {
    struct regs r=frame(op,out,cap,format,t);
    r.rsp=TOP-56;
    put(r.rsp+40,&names,8);
    CHECK(kwin_crttime_call(&state,&proc,memory,&crt,&r)==expected);
    CHECK(r.rcx==out && r.rdx==cap && r.r8==format && r.r9==t && r.rsp==TOP-56);
    return r.rax;
}
#define GET(symbol) call(KCT_##symbol,0,0,0,0,0,true)
static void release(u64 addr) {
    struct regs r=frame(KCRT_free,addr,0,0,0);
    CHECK(kwin_crtstrings_call(&crt,&proc,memory,&r));
}
static void guards(void) {
    const char *dll="api-ms-win-crt-time-l1-1-0.dll";
    CHECK(resolve(dll,"_Gettnames",0)==kwin_invoke_address(KCT__Gettnames));
    CHECK(!resolve(dll,"_Gettnames",1) && !resolve(dll,"_gettnames",0));
    CHECK(!resolve("kernel32.dll","_Gettnames",0) && !resolve(dll,"_time64",0));
    CHECK(!kwin_crttime_op(0x265) && !kwin_crttime_op(0x26e));
    struct regs r=frame(KCT__Getdays,0,0,0,0);
    r.cs=0; CHECK(!kwin_crttime_call(&state,&proc,memory,&crt,&r));
    r.cs=0x23; ++r.rip; CHECK(!kwin_crttime_call(&state,&proc,memory,&crt,&r));
    --r.rip; r.rax|=UINT64_C(1)<<32; CHECK(!kwin_crttime_call(&state,&proc,memory,&crt,&r));
    r=frame(KCT__Strftime,OTHER,256,A,DATA);
    CHECK(!kwin_crttime_call(&state,&proc,memory,&crt,&r)); /* fifth argument unmapped */
    r=frame(KCT__Getmonths,0,0,0,0);
    CHECK(!kwin_crttime_call(&state,&proc,NULL,&crt,&r));
    crt.initial_locale=false; CHECK(!kwin_crttime_call(&state,&proc,memory,&crt,&r)); crt.initial_locale=true;
    r=frame(KCRT__errno,0,0,0,0);
    CHECK(kwin_crtstrings_call(&crt,&proc,memory,&r));
    errslot=r.rax; CHECK(error_at(errslot)==73);
}
static void labels(void) {
    const char *days=":Sun:Sunday:Mon:Monday:Tue:Tuesday:Wed:Wednesday:Thu:Thursday:Fri:Friday:Sat:Saturday";
    const char *months=":Jan:January:Feb:February:Mar:March:Apr:April:May:May:Jun:June:Jul:July:Aug:August:Sep:September:Oct:October:Nov:November:Dec:December";
    u64 d=GET(_Getdays),wd=GET(_W_Getdays),m=GET(_Getmonths),wm=GET(_W_Getmonths);
    CHECK(d && wd && m && wm && d!=wd && m!=wm);
    CHECK(kwin_vm_check(vm,d,80,RW) && !kwin_vm_check(vm,d,80,KWIN_VM_X));
    matches(d,days,(u32)strlen(days)+1); matches(m,months,(u32)strlen(months)+1);
    want_wide(wd,days); want_wide(wm,months);
    ascii(d,"changed"); want_wide(wd,days);
    u64 d2=GET(_Getdays); CHECK(d2 && d2!=d);
    matches(d2,days,(u32)strlen(days)+1);
    release(d); release(wd); release(m); release(wm); release(d2);
}
static void pair(const char *fmt,const char *want,u64 n,u64 w) {
    u32 count=(u32)strlen(want);
    ascii(A,fmt); wide(WIDE,fmt);
    CHECK(call(KCT__Strftime,OTHER,count+1,A,DATA,n,true)==count);
    matches(OTHER,want,count+1);
    CHECK(call(KCT__Wcsftime,OTHER,count+1,WIDE,DATA,w,true)==count);
    want_wide(OTHER,want);
}
static void vectors(void) {
    i32 t[9]={9,5,16,15,11,126,2,348,0}; put(DATA,t,sizeof t);
    u64 n=GET(_Gettnames),w=GET(_W_Gettnames);
    CHECK(n && w && n!=w);
    pair("%Y-%m-%d %H:%M:%S","2026-12-15 16:05:09",n,w);
    pair("%a|%A|%b|%B|%h|%d|%e|%j|%p","Tue|Tuesday|Dec|December|Dec|15|15|349|PM",n,w);
    pair("%C %y %D %F %r %R %T","20 26 12/15/26 2026-12-15 04:05:09 PM 16:05 16:05:09",n,w);
    pair("%c|%x|%X","Tue Dec 15 16:05:09 2026|12/15/26|16:05:09",n,w);
    pair("%#x|%#c","Tuesday, December 15, 2026|Tuesday, December 15, 2026, 16:05:09",n,w);
    pair("%G-W%V-%u %g %U %W %w","2026-W51-2 26 50 50 2",n,w);
    pair("%% %n%t%#H:%#M:%#S %#I %EY %Od","% \n\t16:5:9 4 2026 15",0,0);
    pair("%z %Z","+0000 UTC",0,0);
    tz_offset_min=330; pair("%z %Z","+0530 UTC+05:30",n,w);
    tz_offset_min=-210; pair("%z %Z","-0330 UTC-03:30",n,w); tz_offset_min=0;
    pair("","",n,w);
    i32 b[9]={0,0,0,1,0,121,5,0,0}; put(DATA,b,sizeof b);
    pair("%F %G-W%V-%u %r %e %U %W","2021-01-01 2020-W53-5 12:00:00 AM  1 00 00",n,w);
    pair("%#F %#r %#e %#R %#j","2021-1-1 12:0:0 AM 1 0:0 1",n,w);
    const char16_t fmt[]=u"例 %Y🍂",want[]=u"例 2021🍂";
    put(A,fmt,sizeof fmt);
    CHECK(call(KCT__Wcsftime,OTHER,80,A,DATA,w,true)==sizeof want/2-1);
    matches(OTHER,want,sizeof want);
    CHECK(error_at(errslot)==73);
    ascii(A,"%Y"); ascii(OTHER,"test!");
    CHECK(!call(KCT__Strftime,OTHER,4,A,DATA,n,true) && error_at(errslot)==34);
    matches(OTHER,"\0est!",6);
    ascii(A,"%Y"); CHECK(call(KCT__Strftime,OTHER,UINT64_MAX,A,DATA,n,true)==4);
    matches(OTHER,"2021",5);
    (void)call(KCT__Strftime,OTHER,32,UINT64_MAX,DATA,n,false);
    (void)call(KCT__Strftime,APP,8,A,DATA,n,false);
    (void)call(KCT__Strftime,OTHER,8,A,HOLE,n,false);
    (void)call(KCT__Strftime,OTHER,8,A,DATA,n+1,false);
    (void)call(KCT__Strftime,OTHER,0,A,DATA,n,false);
    fail_after=0;
    CHECK(!call(KCT__Strftime,OTHER,8,A,DATA,n,true) && error_at(errslot)==12);
    fail_after=-1;
    ascii(A,"%"); CHECK(!call(KCT__Strftime,OTHER,8,A,DATA,n,true) && error_at(errslot)==22);
    ascii(A,"%J"); CHECK(!call(KCT__Strftime,OTHER,8,A,DATA,n,true) && error_at(errslot)==22);
    b[5]=INT32_MAX; b[4]=INT32_MIN; put(DATA,b,sizeof b);
    ascii(A,"%Y"); CHECK(!call(KCT__Strftime,OTHER,8,A,DATA,n,true) && error_at(errslot)==22);
    ascii(A,"%m"); CHECK(!call(KCT__Strftime,OTHER,8,A,DATA,n,true) && error_at(errslot)==22);
    ascii(A,"%p"); CHECK(call(KCT__Strftime,OTHER,8,A,DATA,n,true)==2);
    ascii(n,"bad"); (void)call(KCT__Strftime,OTHER,8,A,DATA,n,false);
    release(n); release(w);
    (void)call(KCT__Strftime,OTHER,8,A,DATA,w,false);
}
static void gregorian(void) {
    /* Independent host C library as oracle only for ISO and week fields.
     * Each Gregorian year contributes its first and last seven dates. */
    unsigned dow=6;
    for (unsigned year=2000;year<2400;year++) {
        unsigned days=365u+(year%4==0 && (year%100!=0 || year%400==0)?1u:0u);
        for (unsigned i=0;i<14;i++) {
            unsigned day=i<7?i:days-14+i;
            struct tm civil={.tm_year=(int)year-1900,.tm_yday=(int)day,
                             .tm_wday=(int)((day+dow)%7)};
            i32 data[9]={0,0,0,1,0,civil.tm_year,civil.tm_wday,civil.tm_yday,0};
            put(DATA,data,sizeof data);
            const char *fmt="%G %g %V %u %U %W %j %w";
            char want[64]; size_t len=strftime(want,sizeof want,fmt,&civil);
            CHECK(len && len<sizeof want);
            ascii(A,fmt);
            CHECK(call(KCT__Strftime,OTHER,64,A,DATA,0,true)==len);
            matches(OTHER,want,(u32)len+1);
        }
        dow=(dow+days)%7;
    }
}
int main(int argc,char **argv) {
    begin(NULL,0);
    CHECK(kwin_crttime_enable(&state,vm) && !kwin_crttime_enable(&state,vm));
    seal(); guards(); labels(); vectors(); gregorian();
#ifdef KWIN_CRT_GRAPH
    CHECK(argc==2); graph(argv[1],resolve,kwin_crttime_op,(u32[]){0,0,8,0,0});
    KWIN_CRTTIME_APIS(CRT_SEEN)
#else
    (void)argv; CHECK(argc==1);
#endif
    finish();
    printf("CRT time: %u checks, 8 exact imports, 5600 Gregorian boundaries, no leaked VM resources\n",assertions);
}
