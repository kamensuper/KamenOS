#include <math.h>
#include "kwin_crtmath.h"
#include "kwin_enter.h"
#include "test_crt_shared.h"
static struct kwin_crtmath state;
static const struct regs *active;
static u8 bank[512],image[512];
static bool restored;
static u32 control=0x1f80;
bool kwin_enter_snapshot_fx(const struct regs *r,u8 out[512]) {
    if (!active || active!=r) return false;
    memcpy(out,bank,512); return true;
}
bool kwin_enter_restore_xmm(const struct regs *r,const u8 xmm[256]) {
    if (!active || active!=r) return false;
    CHECK(!restored); restored=true;
    memcpy(bank+160,xmm,256); return true;
}
static u64 resolve(const char *dll,const char *sym,u16 ord) {
    return kwin_crtmath_import(&state,dll,sym,ord);
}
static u64 bits(double v) { u64 x; memcpy(&x,&v,8); return x; }
static u32 bits32(float v) { u32 x; memcpy(&x,&v,4); return x; }
static u64 go(u32 op,u64 x,u64 y,u64 rdx,u32 width,bool expected) {
    struct regs r=frame(op,UINT64_MAX,rdx,0,0);
    memset(bank,0xc3,sizeof bank); memcpy(bank+24,&control,4);
    memcpy(bank+160,&x,8); memcpy(bank+176,&y,8);
    memcpy(image,bank,sizeof bank);
    restored=false; active=&r;
    CHECK(kwin_crtmath_call(&state,&proc,&crt,&r)==expected);
    active=NULL;
    CHECK(r.rcx==UINT64_MAX && r.rdx==rdx && r.rsp==TOP-40);
    CHECK(restored==(expected && !!width));
    if (!expected) width=0;
    CHECK(!memcmp(bank,image,160) && !memcmp(bank+160+width,image+160+width,352-width));
    if (!width) return r.rax;
    u64 result=0;
    memcpy(&result,bank+160,width); return result;
}
#define I(sym,x) go(KMATH_##sym,x,0,0,0,true)
#define D(sym,x,z) go(KMATH_##sym,x,0,z,8,true)
#define F(sym,x) go(KMATH_##sym,x,0,0,4,true)
static void bounds(void) {
    const char *dll="api-ms-win-crt-math-l1-1-0.dll";
    CHECK(resolve(dll,"ldexp",0)==kwin_invoke_address(KMATH_ldexp));
    CHECK(!resolve(dll,"ldexp",1) && !resolve(dll,"Ldexp",0));
    CHECK(!resolve("kernel32.dll","ldexp",0));
    struct regs r=frame(KMATH_ldexp,0,0,0,0);
    CHECK(!kwin_crtmath_call(&state,&proc,&crt,&r));
    active=&r;
    r.cs=0x8; CHECK(!kwin_crtmath_call(&state,&proc,&crt,&r));
    r.cs=0x23; ++r.rip; CHECK(!kwin_crtmath_call(&state,&proc,&crt,&r));
    --r.rip; r.rax|=UINT64_C(1)<<32; CHECK(!kwin_crtmath_call(&state,&proc,&crt,&r));
    active=NULL;
    go(KMATH_frexp,bits(1.),0,TOP-40,8,false);
    go(KMATH_frexp,bits(1.),0,HOLE,8,false);
    control=0x9f80; go(KMATH_ceil,bits(1.),0,0,8,false);
    control=0x1f80;
}
static void edges(void) {
    CHECK(I(_dclass,bits(0.))==0 && I(_dclass,bits(-0.))==0);
    CHECK(I(_dclass,bits(42.))==UINT16_MAX && I(_dclass,1)==UINT16_MAX-1u);
    CHECK(I(_fdclass,bits32(42.f))==UINT16_MAX && I(_fdclass,1)==UINT16_MAX-1u);
    CHECK(I(_fdclass,bits32(INFINITY))==1 && I(_dclass,bits(-INFINITY))==1);
    CHECK(I(_dclass,bits(NAN))==2 && I(_fdclass,bits32(NAN))==2);
    CHECK(I(_dsign,bits(-0.))==0x8000 && !I(_dsign,bits(0.)));
    CHECK(I(_fdsign,bits32(-0.f))==0x8000 && !I(_fdsign,bits32(0.f)));
    CHECK(D(nan,0,0)==UINT64_C(0x7ff8000000000000));
    CHECK(F(nanf,0)==0x7fc00000);
    CHECK(D(ldexp,bits(-1.),INT32_MAX)==bits(-INFINITY));
    CHECK(error_at(KWIN_CRT_ERRNO_BASE)==34);
    CHECK(kwin_crtstrings_error(&crt,&proc,0));
    CHECK(D(ldexp,bits(-1.),(u32)INT32_MIN)==bits(-0.));
    CHECK(error_at(KWIN_CRT_ERRNO_BASE)==34);
    CHECK(D(ldexp,1,UINT32_MAX)==0 && D(ldexp,3,UINT32_MAX)==2);
    CHECK(D(ldexp,5,UINT32_MAX)==2 && D(ldexp,7,UINT32_MAX)==4);
    CHECK(D(frexp,1,A)==bits(.5) && error_at(A)==-1073);
    CHECK(D(frexp,bits(-0.),A)==bits(-0.) && !error_at(A));
    CHECK(D(ceil,bits(-0.2),0)==bits(-0.) && D(floor,bits(-0.2),0)==bits(-1.));
}
static void differential(void) {
    u64 seed=UINT64_C(0x3500e8401);
    for (u32 j=0;j<6000;j++) {
        seed=UINT64_C(6364136223846793005)*seed+1;
        u64 raw=seed;
        if (((raw>>52)&2047u)==2047u || (j%16)==0) raw&=~(UINT64_C(2047)<<52);
        double x; memcpy(&x,&raw,8);
        const i32 power=(i32)((raw>>15)%3000u)-1500;
        CHECK(D(ceil,raw,0)==bits(ceil(x)));
        CHECK(D(floor,raw,0)==bits(floor(x)));
        CHECK(D(ldexp,raw,(u32)power)==bits(ldexp(x,power)));
        i32 exp;
        const double mantissa=frexp(x,&exp);
        CHECK(D(frexp,raw,A)==bits(mantissa) && error_at(A)==exp);
        CHECK(go(KMATH_copysign,raw,~raw,0,8,true)==bits(copysign(x,-x)));
        u32 v=(u32)raw;
        if (((v>>23)&255u)==255u) v&=~(255u<<23);
        float y; memcpy(&y,&v,4);
        CHECK(F(ceilf,(raw&~(u64)UINT32_MAX)|v)==bits32(ceilf(y)));
    }
}
int main(int argc,char **argv) {
    begin(NULL,0);
    CHECK(kwin_crtmath_enable(&state,vm) && !kwin_crtmath_enable(&state,vm));
    seal(); bounds(); edges(); differential();
#ifdef KWIN_CRT_GRAPH
    CHECK(argc==2); graph(argv[1],resolve,kwin_crtmath_op,(u32[]){6,4,6,0,0});
    KWIN_CRTMATH_APIS(CRT_SEEN)
#else
    (void)argv; CHECK(argc==1);
#endif
    kwin_crtmath_release(&state); kwin_crtmath_release(&state); finish();
    printf("CRT math: %u checks, 12 exact imports, 6000 differential cases, no leaked VM resources\n",assertions);
}
