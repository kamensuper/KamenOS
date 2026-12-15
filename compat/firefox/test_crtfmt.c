#include "kwin_crtfmt.h"
#include "test_crt_shared.h"
#define FMT (HUGE+PG)
#define ARGV (HUGE+PG*2)
#define DST (HUGE+8*PG)
#define DPORT (TOP-104)
#define VS KFMT___stdio_common_vsprintf
#define VS_S KFMT___stdio_common_vsprintf_s
#define VW KFMT___stdio_common_vswprintf
#define VSN_S KFMT___stdio_common_vsnprintf_s
#define VWN_S KFMT___stdio_common_vsnwprintf_s
static struct kwin_crtfmt state;
static u64 resolve(const char *dll,const char *sym,u16 ord) {
    return kwin_crtfmt_import(&state,dll,sym,ord);
}
static u64 go(u32 op,u64 flags,u64 dst,u64 cap,u64 max,u64 fmt,u64 locale,u64 va,bool ok) {
    const bool bounded=op==VSN_S || op==VWN_S;
    struct regs r=frame(op,flags,dst,cap,bounded?max:fmt);
    r.rsp=DPORT;
    u64 extra[]={fmt,locale,va};
    put(DPORT+40,extra+(bounded?0:1),bounded?24:16);
    CHECK(kwin_crtfmt_call(&state,&proc,&crt,&r)==ok);
    CHECK(r.rcx==flags && r.rdx==dst && r.r8==cap && r.rsp==DPORT);
    return r.rax;
}
#define CALL(op,flags,cap,max) go(op,flags,DST,cap,max,FMT,0,ARGV,true)
#define DENY(op,flags,cap,max) go(op,flags,DST,cap,max,FMT,0,ARGV,false)
static void bounds(void) {
    struct regs r=frame(VS,2,DST,5,FMT);
    CHECK(!kwin_crtfmt_call(&state,&proc,&crt,&r));
    r.rsp=DPORT; r.cs=8; CHECK(!kwin_crtfmt_call(&state,&proc,&crt,&r));
    r.cs=0x23; ++r.rip; CHECK(!kwin_crtfmt_call(&state,&proc,&crt,&r));
    --r.rip; r.rax|=UINT64_C(1)<<32; CHECK(!kwin_crtfmt_call(&state,&proc,&crt,&r));
    const char *dll="api-ms-win-crt-stdio-l1-1-0.dll";
    CHECK(resolve(dll,"__stdio_common_vsprintf",0)==kwin_invoke_address(VS));
    CHECK(!resolve(dll,"__stdio_common_vsprintf",1) && !resolve(dll,"__stdio_common_Vsprintf",0));
    CHECK(!resolve("kernel32.dll","__stdio_common_vsprintf",0));
    CHECK(!kwin_crtfmt_op(0x255) && !kwin_crtfmt_op(0x25b));
    ascii(FMT,"ABCDEF"); ascii(DST,"xxxxxxxx");
    CHECK(CALL(VS,2,4,0)==6); matches(DST,"ABC\0xxx",7);
    CHECK(CALL(VS,1,4,0)==UINT32_MAX); matches(DST,"ABCDxx",6);
    CHECK(CALL(VS,1,6,0)==6); matches(DST,"ABCDEFx",7);
    CHECK(CALL(VS,0,4,0)==UINT32_MAX-1u); matches(DST,"ABC",4);
    CHECK(go(VS,2,0,0,0,FMT,0,0,true)==6);
    CHECK(CALL(VS,2,0,0)==6); CHECK(CALL(VS,2,7,0)==6); matches(DST,"ABCDEF",7);
    CHECK(CALL(VS_S,0,7,0)==6);
    ascii(DST,"same"); DENY(VS_S,0,6,0); matches(DST,"same",5);
    CHECK(CALL(VSN_S,0,4,UINT64_MAX)==UINT32_MAX); matches(DST,"ABC",4);
    CHECK(CALL(VSN_S,0,7,3)==UINT32_MAX); matches(DST,"ABC",4);
    CHECK(CALL(VSN_S,0,1,UINT64_MAX)==UINT32_MAX); matches(DST,"",1);
    CHECK(CALL(VSN_S,0,7,6)==6); matches(DST,"ABCDEF",7);
    DENY(VSN_S,0,6,7);
    CHECK(go(VSN_S,0,0,0,0,FMT,0,0,true)==0);
    go(VS,2,0,7,0,FMT,0,0,false); go(VS,2,APP,7,0,FMT,0,0,false);
    go(VS,2,DPORT,7,0,FMT,0,ARGV,false); go(VS,2,DST,7,0,FMT,1,0,false);
    go(VS,2,FMT+1,7,0,FMT,0,0,false);
    go(VS,2,DST,7,0,HOLE,0,0,false);
    ascii(FMT,"%d"); put(ARGV,&(u64){12},8);
    go(VS,2,ARGV,7,0,FMT,0,ARGV,false);
    go(VS,2,DST,7,0,FMT,0,ARGV+1,false);
    go(VS,2,DST,7,0,FMT,0,HOLE,false);
    DENY(VS,0x100,7,0); DENY(VS,3,7,0);
    crt.initial_locale=false; DENY(VS,2,7,0); crt.initial_locale=true;
    const char *bad[]={"%n","%100000d","%.*q","%","%.","%w","%#s%","%lls","%Ia","%I6","%2$d","%f"};
    ascii(DST,"same");
    for (u32 j=0;j<ARRAY_LEN(bad);j++) {
        ascii(FMT,bad[j]); DENY(VS,2,8,0); matches(DST,"same",5);
    }
    ascii(FMT,"%s"); put(ARGV,&(u64){DST},8); DENY(VS,2,8,0); matches(DST,"same",5);
    ascii(FMT,"%.2s"); put(TOP-2,"ab",2); put(ARGV,&(u64){TOP-2},8);
    CHECK(CALL(VS,2,5,0)==2); matches(DST,"ab",3);
    ascii(FMT,"%s"); DENY(VS,2,5,0);
}
static void direct(void) {
    const u64 v[]={0x1234,UINT64_C(0x8000000000000000),UINT64_MAX,0x1234,UINT64_MAX,0xff,0x8000};
    put(ARGV,v,sizeof v);
    const char *expected="0000000000001234:-9223372036854775808:18446744073709551615:0X001234:-1:-1:-32768";
    ascii(FMT,"%p:%I64d:%zu:%#08X:%ld:%hhd:%hd");
    CHECK(CALL(VS,2,256,0)==strlen(expected)); matches(DST,expected,(u32)strlen(expected)+1);
    const u64 z[]={UINT32_C(0xfffffff8),3,DATA,'!',WIDE,0};
    put(ARGV,z,sizeof z); ascii(DATA,"Firefox"); wide(WIDE,"Mozilla");
    ascii(FMT,"[%*.*s][%c]%% %ls %s");
    expected="[Fir     ][!]% Mozilla (null)";
    CHECK(CALL(VS_S,0,256,0)==strlen(expected)); matches(DST,expected,(u32)strlen(expected)+1);
    wide(FMT,"[%*.*S][%c]%% %s %S");
    CHECK(CALL(VW,4,256,0)==strlen(expected)); want_wide(DST,expected);
    wide(FMT,"[%*.*s][%c]%% %ls %s");
    CHECK(CALL(VW,0,256,0)==strlen(expected)); want_wide(DST,expected);
    CHECK(CALL(VWN_S,0,5,UINT64_MAX)==UINT32_MAX); want_wide(DST,"[Fir");
    const u64 q[]={WIDE,DATA};
    put(ARGV,q,sizeof q); put(WIDE,(u16[]){0x20ac,0xe9,0},6); ascii(DATA,"\x80");
    ascii(FMT,"%ls/%s"); CHECK(CALL(VS,2,256,0)==4); matches(DST,"\x80\xe9/\x80",5);
    wide(FMT,"%s/%S"); CHECK(CALL(VW,4,256,0)==4); matches(DST,(u16[]){0x20ac,0xe9,'/',0x20ac,0},10);
    put(WIDE,(u16[]){0xd83c,0xdf0d,0},6);
    ascii(FMT,"%ls"); DENY(VS,2,256,0);
    wide(FMT,"%ls"); CHECK(CALL(VW,0,256,0)==2); matches(DST,(u16[]){0xd83c,0xdf0d,0},6);
    ascii(FMT,"literal"); const void *out=NULL; u32 n=0;
    CHECK(kwin_crtfmt_text(&state,&proc,&crt,false,0,FMT,0,0,&out,&n));
    CHECK(n==7 && !memcmp(out,"literal",8));
}
static void differential(void) {
    /* Only these static, trusted C formats run through host snprintf.
     * Windows-specific length and va_list semantics are covered above. */
    u32 seed=1;
    for (u32 i=0;i<320;i++) {
        seed=1664525u*seed+1013904223u;
        const u32 value=i?seed:0;
        const u64 a[]={value,value,value,value,value,value,value};
        put(ARGV,a,sizeof a);
        char buffer[256];
        int n=snprintf(buffer,sizeof buffer,"%+013d|%#12.8x|%.0u|%#o|%-18X|% d|%#.0o",
                       (i32)value,value,value,value,value,(i32)value,value);
        CHECK(n>0 && n<256);
        ascii(FMT,"%+013d|%#12.8x|%.0u|%#o|%-18X|% d|%#.0o");
        CHECK(CALL(VS,2,256,0)==(u32)n); matches(DST,buffer,(u32)n+1);
        CHECK(CALL(VS,2,12,0)==(u32)n); matches(DST,buffer,11); matches(DST+11,"",1);
    }
    ascii(FMT,"%32768u"); CHECK(CALL(VS,2,16,0)==32768); matches(DST,"               ",16);
    ascii(FMT,"%32768u!"); DENY(VS,2,16,0);
}
int main(int argc,char **argv) {
    begin(NULL,0);
    fail_after=0; CHECK(!kwin_crtfmt_enable(&state,vm)); fail_after=-1;
    CHECK(kwin_crtfmt_enable(&state,vm) && !kwin_crtfmt_enable(&state,vm));
    seal(); bounds(); direct(); differential();
#ifdef KWIN_CRT_GRAPH
    CHECK(argc==2); graph(argv[1],resolve,kwin_crtfmt_op,(u32[]){4,3,1,2,0});
    KWIN_CRTFMT_APIS(CRT_SEEN)
#else
    (void)argv; CHECK(argc==1);
#endif
    kwin_crtfmt_release(&state); kwin_crtfmt_release(&state); finish();
    printf("CRT format: %u checks, 5 exact imports, no leaked VM resources\n",assertions);
}
