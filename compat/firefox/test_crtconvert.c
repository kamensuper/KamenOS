/* Only the CPU gate is modeled. The parser, page validation, ABI bridge
 * and per-thread error channel are the production supervisor code. */
#include "kwin_crtconvert.h"
#include "kwin_enter.h"
#include "test_crt_shared.h"
#include <errno.h>
#include <inttypes.h>
static struct kwin_crtconvert state;
static const struct regs *active;
static u8 bank[512],image[512];
static bool restored;
static u32 control=0x1f80;
static u32 comparisons;
bool kwin_enter_snapshot_fx(const struct regs *r,u8 out[512]) {
    if (!active || active!=r) return false;
    memcpy(out,bank,512);
    return true;
}
bool kwin_enter_restore_xmm(const struct regs *r,const u8 xmm[256]) {
    if (!active || active!=r) return false;
    CHECK(!restored); restored=true;
    memcpy(bank+160,xmm,256);
    return true;
}
static u64 resolve(const char *dll,const char *sym,u16 ord) {
    return kwin_crtconvert_import(&state,dll,sym,ord);
}
static u64 go(u32 op,u64 str,u64 endptr,bool expected) {
    struct regs r=frame(op,str,endptr,0,0);
    memset(bank,0xa5,sizeof bank); memcpy(bank+24,&control,4);
    memcpy(image,bank,sizeof bank);
    restored=false; active=&r;
    CHECK(kwin_crtconvert_call(&state,&proc,&crt,&r)==expected);
    active=NULL;
    CHECK(r.rcx==str && r.rdx==endptr && r.rsp==TOP-40);
    CHECK(restored==expected);
    u32 width=expected?(op==KCV_strtof || op==KCV_wcstof?4u:8u):0;
    CHECK(!memcmp(bank,image,160) && !memcmp(bank+160+width,image+160+width,352-width));
    u64 result=0;
    memcpy(&result,bank+160,width);
    return result;
}
static u64 bits(double v) { u64 x; memcpy(&x,&v,8); return x; }
static u32 bits32(float v) { u32 x; memcpy(&x,&v,4); return x; }
static void compare_one(u32 op,u64 at,u32 unit,const char *src,u64 want,u64 length,bool range) {
    CHECK(kwin_crtstrings_error(&crt,&proc,73));
    u64 got=go(op,at,DATA,true);
    u64 end=ptr_at(DATA);
    i32 err=error_at(KWIN_CRT_ERRNO_BASE);
    if (got!=want || end!=at+length*unit || err!=(range?34:73)) {
        fprintf(stderr,"op %x input %.150s; bits %016" PRIx64 " vs %016" PRIx64
                       ", end %" PRIu64 " vs %" PRIu64 ", err %d vs %d\n",
                op,src,got,want,(end-at)/unit,length,err,range?34:73);
        exit(1);
    }
    ++comparisons;
}
static void vector(const char *src) {
    char *end;
    errno=0;
    u64 db=bits(strtod(src,&end));
    bool rd=errno==ERANGE;
    u64 nd=(u64)(end-src);
    errno=0;
    u32 fb=bits32(strtof(src,&end));
    bool rf=errno==ERANGE;
    u64 nf=(u64)(end-src);
    ascii(A,src); wide(OTHER,src);
    compare_one(KCV_strtod,A,1,src,db,nd,rd);
    compare_one(KCV_strtof,A,1,src,fb,nf,rf);
    compare_one(KCV_wcstod,OTHER,2,src,db,nd,rd);
    compare_one(KCV_wcstof,OTHER,2,src,fb,nf,rf);
}
static void guards(void) {
    const char *dll="api-ms-win-crt-convert-l1-1-0.dll";
    CHECK(resolve(dll,"strtod",0)==kwin_invoke_address(KCV_strtod));
    CHECK(!resolve(dll,"strtod",1) && !resolve(dll,"Strtod",0));
    CHECK(!resolve("kernel32.dll","strtod",0) && !resolve(dll,"strtold",0));
    CHECK(!kwin_crtconvert_op(0x1ef) && !kwin_crtconvert_op(0x1f4));
    struct regs r=frame(KCV_strtod,A,DATA,0,0);
    CHECK(!kwin_crtconvert_call(&state,&proc,&crt,&r)); /* gate is inactive */
    active=&r; r.cs=0; CHECK(!kwin_crtconvert_call(&state,&proc,&crt,&r));
    r.cs=0x23; ++r.rip; CHECK(!kwin_crtconvert_call(&state,&proc,&crt,&r));
    --r.rip; r.rax|=UINT64_C(1)<<32; CHECK(!kwin_crtconvert_call(&state,&proc,&crt,&r));
    active=NULL;
    go(KCV_strtof,UINT64_MAX,DATA,false);
    go(KCV_strtod,0,DATA,false);
    go(KCV_wcstod,TOP-1,DATA,false);
    go(KCV_strtod,A,APP,false);
    go(KCV_strtod,A,UINT64_MAX,false);
    go(KCV_strtod,A,TOP-4,false);
    ascii(A,"42"); control=0x3f80;
    go(KCV_strtod,A,DATA,false);
    control=0x1f81; CHECK(go(KCV_strtod,A,0,true)==bits(42.0)); control=0x1f80;
    crt.initial_locale=false; go(KCV_strtod,A,0,false); crt.initial_locale=true;
    ascii(TOP-2,"9"); CHECK(go(KCV_strtof,TOP-2,0,true)==bits32(9.f));
    wide(TOP-4,"9"); CHECK(go(KCV_wcstod,TOP-4,0,true)==bits(9.));
    wide(A,"42"); CHECK(go(KCV_wcstof,A,DATA,true)==bits32(42.f) && ptr_at(DATA)==A+4);
    u16 stop[]={ '2','0','2','6',0x401,0 };
    put(A,stop,sizeof stop);
    CHECK(go(KCV_wcstod,A,DATA,true)==bits(2026.) && ptr_at(DATA)==A+8);
    u8 pad[128]; memset(pad,'0',sizeof pad);
    for (u32 j=0;j<65536;j+=sizeof pad) put(HUGE+j,pad,sizeof pad);
    go(KCV_strtod,HUGE,DATA,false);
}
static void vectors(void) {
    const char *values[]={
        "","\t  +","-.","--1","\r\n\v\f  +523.125e-8junk","1e-","1e+",
        "0x","0x.","-0x.p","0xff","0xEep1z","-0X.8P+5","0xp+3","123D+2","++","-0","000.",
        "inF","INFiniTY","INFINIT","-Infinity!","\nNaN","-NaN(text)","nan(bad!","nan()^",
        "1e+999999999999999","-1e-9999999999999999","-0e-90000","1.7976931348623157e308",
        "1.7976931348623159e308","2.2250738585072014E-308","4.9406564584124654e-324",
        "2.4703282292062327e-324","2.4703282292062328e-324",
        "0x1p1024","0x1.fffffffffffffp1023","0x1.fffffffffffff8p1023","0x1p-1022",
        "0x1.fffffffffffffp-1023","0x1p-1074","-0x1p-1075","0x3p-1075",
        "0x1p-126","0x1p-149","0x1p-150","0x3p-150","0x1.fffffep127",
        "0x1.ffffffp127","1.000000059604644775390625","1.0000000596046447753906250001",
        "1.00000000000000011102230246251565404236316680908203125",
        "1.000000000000000111022302462515654042363166809082031250000001",
        "9007199254740993","9007199254740995","1.0e00308","-00.0100","1.2.3","1,5"
    };
    for (u32 i=0;i<ARRAY_LEN(values);i++) vector(values[i]);
    char midpoint[960]="1.00000000000000011102230246251565404236316680908203125";
    memset(midpoint+strlen(midpoint),'0',950-strlen(midpoint));
    vector(midpoint);
    midpoint[949]='1'; vector(midpoint);
    memset(midpoint,'9',900); strcpy(midpoint+900,"e-1223"); vector(midpoint);
    memset(midpoint,'0',900); strcpy(midpoint+900,"42e001"); vector(midpoint);
    ascii(A,"nan(ind)"); CHECK(go(KCV_strtod,A,0,true)==UINT64_C(0xfff8000000000000));
    wide(OTHER,"NaN(sNaN)"); CHECK(go(KCV_wcstof,OTHER,0,true)==0x7f800001);
}
static void differential(void) {
    u64 seed=UINT64_C(0xbea758fd3a91);
    for (u32 i=0;i<3000;i++) {
        char buf[128];
        seed=UINT64_C(6364136223846793005)*seed+1;
        u64 raw=seed;
        if (((raw>>52)&2047u)==2047u || (i%37)==0) raw&=~(UINT64_C(2047)<<52);
        double x; memcpy(&x,&raw,8);
        int n=snprintf(buf,sizeof buf,i%3?"%.17g":"%a",x);
        CHECK(n>0 && n<(int)sizeof buf);
        vector(buf);
        u32 small=(u32)seed;
        if (((small>>23)&255u)==255u) small&=~(255u<<23);
        float y; memcpy(&y,&small,4);
        n=snprintf(buf,sizeof buf,i%3?"%.9g":"%a",(double)y);
        CHECK(n>0 && n<(int)sizeof buf);
        vector(buf);
        n=snprintf(buf,sizeof buf,"%" PRIu64 ".%016" PRIu64 "e%d tail",seed,seed>>4,(int)(seed%690u)-360);
        CHECK(n>0 && n<(int)sizeof buf);
        vector(buf);
    }
}
int main(int argc,char **argv) {
    begin(NULL,0);
    fail_after=0; CHECK(!kwin_crtconvert_enable(&state,vm)); fail_after=-1;
    CHECK(kwin_crtconvert_enable(&state,vm) && !kwin_crtconvert_enable(&state,vm));
    seal(); guards(); vectors(); differential();
#ifdef KWIN_CRT_GRAPH
    CHECK(argc==2); graph(argv[1],resolve,kwin_crtconvert_op,(u32[]){0,0,4,0,0});
    KWIN_CRTCONVERT_APIS(CRT_SEEN)
#else
    (void)argv; CHECK(argc==1);
#endif
    kwin_crtconvert_release(&state); kwin_crtconvert_release(&state); finish();
    printf("CRT convert: %u checks, %u differential calls, 4 exact imports, no leaked VM resources\n",
           assertions,comparisons);
}
