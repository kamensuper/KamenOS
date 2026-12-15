#include <math.h>
#include "kwin_crttrans.h"
#include "kwin_enter.h"
#include "test_crt_shared.h"
#include <float.h>
#include "kwin_crtcompute.h"
static struct kwin_crttrans state;
static struct kwin_crtinit init;
static struct kwin_crtmath math;
#define F1 (APP+PG+16)
#define RA (APP+PG+112)
#define CELL KWIN_CRT_ERRNO_BASE
static u64 deny;
static bool approved(void *ctx,const kwin_vm *owner,u64 dest) {
    CHECK(ctx==&state && owner==vm);
    return dest!=deny && dest==F1;
}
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
    return kwin_crttrans_import(&state,dll,sym,ord);
}
static u64 bits(double v) { u64 x; memcpy(&x,&v,8); return x; }
static u32 bits32(float v) { u32 x; memcpy(&x,&v,4); return x; }
static u64 go(u32 op,u64 x,u64 y,u64 rdx,u32 width,bool expected) {
    struct regs r=frame(op,UINT64_MAX,rdx,0,0);
    memset(bank,0xc3,sizeof bank); memcpy(bank+24,&control,4);
    memcpy(bank+160,&x,8); memcpy(bank+176,&y,8);
    memcpy(image,bank,sizeof bank);
    restored=false; active=&r;
    CHECK(kwin_crttrans_call(&state,&proc,&r)==expected);
    active=NULL;
    CHECK(r.rcx==UINT64_MAX && r.rdx==rdx && r.rsp==TOP-40);
    CHECK(restored==(expected && !!width));
    if (!expected) width=0;
    CHECK(!memcmp(bank,image,160) && !memcmp(bank+160+width,image+160+width,352-width));
    if (!width) return r.rax;
    u64 result=0;
    memcpy(&result,bank+160,width); return result;
}
static double value(u64 raw) { double x; memcpy(&x,&raw,8); return x; }
static float value32(u64 raw) { float x; memcpy(&x,&raw,4); return x; }
#define D(op,x,y) value(go(KTRANS_##op,bits(x),bits(y),0,8,true))
#define F(op,x,y) value32(go(KTRANS_##op,UINT64_C(0xbadffeec00000000)|bits32(x),bits32(y),0,4,true))
#define MERR KTRANS___setusermatherr
static void edges(void) {
    CHECK(D(pow,0,0)==1 && D(pow,NAN,0)==1 && D(pow,1,NAN)==1);
    CHECK(D(pow,-3,3)==-27 && D(pow,-2,-4)==.0625 && D(pow,-1,INFINITY)==1);
    CHECK(D(pow,-0.0,-3)==-INFINITY && error_at(CELL)==34);
    CHECK(bits(D(pow,-0.0,3))==bits(-0.0) && bits(D(pow,-0.0,4))==0);
    CHECK(D(pow,0.5,-INFINITY)==INFINITY && D(pow,2,-INFINITY)==0);
    CHECK(isnan(D(pow,-2,.5)) && error_at(CELL)==33);
    CHECK(D(pow,2,1024)==INFINITY && error_at(CELL)==34);
    CHECK(D(pow,2,-1074)==DBL_TRUE_MIN && D(pow,2,-1075)==0);
    CHECK(D(pow,-DBL_MAX,5)==-INFINITY && bits(D(pow,-DBL_MAX,-5))==bits(-0.));
    CHECK(F(powf,2.f,-149.f)==FLT_TRUE_MIN && F(powf,2.f,-150.f)==0);
    CHECK(F(powf,1.e20f,3.f)==INFINITY && error_at(CELL)==34);
    CHECK(isnan(D(log10,-1,0)) && error_at(CELL)==33);
    CHECK(D(log10,0,0)==-INFINITY && error_at(CELL)==34);
    CHECK(D(log10,INFINITY,0)==INFINITY && D(log10,1000,0)==3);
    CHECK(isnan(D(log10,NAN,0)) && error_at(CELL)==33);
    CHECK(D(lgamma,0,0)==INFINITY && D(lgammal,-0.0,0)==INFINITY);
    CHECK(D(lgamma,-123,0)==INFINITY && error_at(CELL)==34);
    CHECK(F(lgammaf,-INFINITY,0)==INFINITY && isnan(D(lgammal,NAN,0)));
    CHECK(D(lgamma,1,0)==0 && D(lgamma,2,0)==0 && F(lgammaf,2,0)==0);
    CHECK(D(lgamma,DBL_MAX,0)==INFINITY && error_at(CELL)==34);
    CHECK(fabs(D(lgamma,-DBL_TRUE_MIN,0)-lgamma(-DBL_TRUE_MIN))<1e-12);
}
static u64 seed=213;
static double unit(void) { seed=UINT64_C(6364136223846793005)*seed+1; return (double)(seed>>11)*0x1p-53; }
static void close64(double got,double want,double extra) {
    if (got==want) return;
    CHECK(isfinite(got) && isfinite(want));
    CHECK(fabs(got-want)<=8*(nextafter(fabs(want),INFINITY)-fabs(want))+extra);
}
static void close32(float got,float want) {
    if (got==want) return;
    CHECK(isfinite(got) && isfinite(want));
    CHECK(fabsf(got-want)<=8*(nextafterf(fabsf(want),INFINITY)-fabsf(want))+1.e-7f);
}
static void differential(void) {
    for (u32 j=0;j<8000;j++) {
        const double x=ldexp(0.5+unit()/2,(i32)(unit()*2098)-1073);
        const double a=unit()*10,b=unit()*2000-1000,c=unit()*50-25;
        const double z=1.0+ldexp(unit(),-(i32)(unit()*53));
        close64(D(log10,x,0),log10(x),0);
        close64(D(pow,a,b),pow(a,b),0);
        close64(D(lgamma,c,0),lgamma(c),1e-16);
        close64(D(lgammal,x,0),lgamma(x),0);
        close64(D(lgamma,z,0),lgamma(z),0);
        close32(F(powf,(float)a,(float)b),powf((float)a,(float)b));
        close32(F(lgammaf,(float)c,0),lgammaf((float)c));
    }
}
static void registration(u64 fn,bool expected) {
    struct regs r=frame(MERR,fn,0,0,0);
    CHECK(kwin_crttrans_call(&state,&proc,&r)==expected);
    if (expected) CHECK(!r.rax);
}
static void bounds(void) {
    const char *dll="api-ms-win-crt-math-l1-1-0.dll";
    CHECK(resolve(dll,"pow",0)==kwin_invoke_address(KTRANS_pow));
    CHECK(!resolve(dll,"pow",1) && !resolve(dll,"Pow",0));
    CHECK(!resolve("kernel32.dll","pow",0));
    struct regs r=frame(KTRANS_pow,0,0,0,0);
    CHECK(!kwin_crttrans_call(&state,&proc,&r));
    active=&r;
    r.cs=0x8; CHECK(!kwin_crttrans_call(&state,&proc,&r));
    r.cs=0x23; ++r.rip; CHECK(!kwin_crttrans_call(&state,&proc,&r));
    --r.rip; r.rax|=UINT64_C(1)<<32; CHECK(!kwin_crttrans_call(&state,&proc,&r));
    active=NULL;
    control=0x9f80; go(KTRANS_log10,bits(1.),0,0,8,false);
    control=0x1f80;
    CHECK(kwin_vm_check(vm,KWIN_CRT_EXCEPTIONS,PG,RW));
    CHECK(!kwin_vm_check(vm,KWIN_CRT_EXCEPTIONS,PG,KWIN_VM_X));
}
static struct regs event(u64 sp,u32 op,u64 x,u64 y,u32 power,u32 type,const char *label) {
    struct regs r=frame(op,0,power,0,0);
    r.rsp=sp; put(sp,&(u64){RA},8);
    memcpy(bank+160,&x,8); memcpy(bank+176,&y,8);
    restored=false; active=&r;
    if (op==KMATH_ldexp) CHECK(kwin_crtmath_call(&math,&proc,&crt,&r));
    else CHECK(kwin_crttrans_call(&state,&proc,&r));
    active=NULL;
    CHECK(r.rip==F1 && r.rsp==sp-48 && !restored && kwin_crtinit_pending(&init));
    CHECK(r.rcx==KWIN_CRT_EXCEPTIONS+64u*(state.depth-1));
    CHECK((u32)error_at(r.rcx)==type && ptr_at(r.rcx+8)==r.rcx+40);
    matches(r.rcx+40,label,(u32)strlen(label)+1);
    return r;
}
static void resume(struct regs r,u64 wide,u32 status,bool expected) {
    const u64 guest=r.rcx;
    put(guest+8,&(u64){HOLE},8); put(guest+32,&wide,8); /* name cannot be followed */
    r.rip=KWIN_CRTINIT_RETURN+10; r.rsp+=8;
    r.r10=status; r.rax=KINIT_RETURN;
    active=&r; restored=false;
    CHECK(kwin_crtinit_call(&init,&proc,&r)==expected);
    active=NULL;
    CHECK(restored==expected);
    if (expected) matches(guest,(u8[64]){0},64);
}
static void handlers(void) {
    registration(F1,false); CHECK(kwin_crtinit_guard(&init,&state,approved));
    registration(DATA,false); registration(RA,false); registration(F1,true);
    CHECK(kwin_crtstrings_error(&crt,&proc,73));
    memset(bank,0xc3,sizeof bank); memcpy(bank+24,&control,4);
    struct regs r=event(TOP-40,KTRANS_log10,bits(-5.),0,0,1,"log10");
    CHECK(ptr_at(r.rcx+16)==bits(-5.) && !ptr_at(r.rcx+24));
    CHECK(isnan(value(ptr_at(r.rcx+32))));
    struct regs c=event(TOP-152,KTRANS_powf,bits32(-2.f),bits32(.5f),0,1,"powf");
    CHECK(ptr_at(c.rcx+16)==bits(-2.) && ptr_at(c.rcx+24)==bits(.5));
    resume(c,bits(3.25),1,true);
    u32 f;
    memcpy(&f,bank+160,4);
    CHECK(f==bits32(3.25f) && error_at(CELL)==73 && state.depth==1);
    const u64 change=bits(log10(5.));
    resume(r,change,1,true);
    CHECK(!memcmp(bank+160,&change,8) && error_at(CELL)==73 && !state.depth);
    r=event(TOP-40,KMATH_ldexp,bits(1.),0,2048,3,"ldexp");
    CHECK(ptr_at(r.rcx+24)==bits(2048.) && ptr_at(r.rcx+32)==bits(INFINITY));
    resume(r,bits(11.),0,true);
    CHECK(!memcmp(bank+160,&(u64){bits(11.)},8) && error_at(CELL)==34);
    registration(0,true);
    CHECK(isnan(D(log10,-3,0)) && error_at(CELL)==33);
    registration(F1,true);
    deny=F1; go(KTRANS_log10,bits(-1.),0,0,8,false); deny=0;
    r=event(TOP-40,KTRANS_lgamma,bits(-2.),0,0,2,"lgamma");
    bank[160+6*16]^=1; /* nonvolatile XMM6 changed */
    resume(r,bits(1.),1,false);
}
int main(int argc,char **argv) {
    begin(NULL,0);
    CHECK(kwin_crtinit_enable(&init,vm) && kwin_crtmath_enable(&math,vm));
    CHECK(kwin_crttrans_enable(&state,vm,&init,&crt,&math));
    CHECK(!kwin_crttrans_enable(&state,vm,&init,&crt,&math));
    seal(); bounds(); edges(); differential(); handlers();
#ifdef KWIN_CRT_GRAPH
    CHECK(argc==2); graph(argv[1],resolve,kwin_crttrans_op,(u32[]){1,2,5,0,0});
    KWIN_CRTTRANS_APIS(CRT_SEEN)
#else
    (void)argv; CHECK(argc==1);
#endif
    kwin_crttrans_release(&state); CHECK(!math.range && !math.context);
    kwin_crtmath_release(&math); kwin_crtinit_release(&init); finish();
    printf("CRT trans: %u checks, 7 exact imports, 56000 comparisons and nested guarded handlers, no VM leaks\n",assertions);
}
