/* Win64 math ABI for the authenticated launcher. Initial IEEE round-to-
 * nearest/even profile, no dependency on host floating-point state. Caller
 * arguments are bit patterns, not kernel pointers or an FXRSTOR operand.
 * Microsoft Learn: /cpp/c-runtime-library/reference/floating-point-primitives,
 * /reference/frexp, /reference/ldexp, /reference/nan-nanf-nanl. */
#include "kwin_crtmath.h"
#include "kwin_crtbytes.h"
#include "kwin_guest_overlap.h"
#include "kwin_enter.h"
#define MATH "api-ms-win-crt-math-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTMATH_APIS(DEF) };
#undef DEF
#define SIGN (UINT64_C(1)<<63)
#define ONE (UINT64_C(1)<<52)
#define EXPMASK UINT64_C(0x7ff0000000000000)
#define QNAN UINT64_C(0x7ff8000000000000)
#define FRAC (ONE-1u)
bool kwin_crtmath_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_crtmath_import(const struct kwin_crtmath *s,const char *dll,const char *name,u16 ordinal) {
    return s?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}
bool kwin_crtmath_enable(struct kwin_crtmath *s,kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    s->owner=vm;
    return true;
}
void kwin_crtmath_release(struct kwin_crtmath *s) {
    if (s) memset(s,0,sizeof *s);
}
static u64 classify(u64 x,u32 n,u32 max) {
    const u32 exp=(u32)(x>>n)&max;
    const u64 frac=x&((UINT64_C(1)<<n)-1u);
    /* MSVC FP_NORMAL=-1, FP_SUBNORMAL=-2. Return is a 16-bit short. */
    if (!exp) return frac?UINT16_MAX-1u:0;
    if (exp==max) return frac?2u:1u;
    return UINT16_MAX;
}
static u64 integral(u64 x,u32 n,u32 max,bool up) {
    const u64 unit=UINT64_C(1)<<n;
    const u64 sign=(u64)(max+1u)<<n;
    const u32 exp=(u32)(x>>n)&max;
    const u32 bias=max/2;
    if (exp==max) return (x&(unit-1u))?x|(unit>>1):x;
    if (!(x&~sign) || exp>=bias+n) return x;
    const bool away=up!=!!(x&sign);
    if (exp<bias) return (x&sign)|(away?(u64)bias<<n:0);
    const u64 step=unit>>(exp-bias);
    if (!(x&(step-1u))) return x;
    return (x&~(step-1u))+(away?step:0);
}
/* Nonzero finite v -> [2^52,2^53) * 2^(biased - 1075), including
 * subnormals. Only the integer exponent may become negative. */
static u64 normalized(u64 v,i32 *biased) {
    u64 sig=v&FRAC;
    *biased=(i32)((v&EXPMASK)>>52);
    if (*biased) return sig|ONE;
    *biased=1;
    while (sig<ONE) { sig<<=1; --*biased; }
    return sig;
}
static u64 fraction(u64 v,i32 *power) {
    *power=0;
    if (!(v&~SIGN) || (v&EXPMASK)==EXPMASK) return v;
    i32 exp;
    const u64 sig=normalized(v,&exp);
    *power=exp-1022;
    return (v&SIGN)|(UINT64_C(1022)<<52)|(sig&FRAC);
}
static u64 scale(u64 v,i32 power,bool *range) {
    if (!(v&~SIGN) || (v&EXPMASK)==EXPMASK) return v;
    i32 exp;
    const u64 sig=normalized(v,&exp);
    const i64 next=(i64)exp+power;
    if (next>=2047) { *range=true; return (v&SIGN)|EXPMASK; }
    if (next>0) return (v&SIGN)|((u64)next<<52)|(sig&FRAC);
    if (next< -52) { *range=true; return v&SIGN; }
    const u32 shift=(u32)(1-next);
    const u64 half=UINT64_C(1)<<(shift-1), discarded=sig&((half<<1)-1u);
    u64 q=sig>>shift;
    if (discarded>half || (discarded==half && (q&1))) ++q;
    if (!q) *range=true;
    return (v&SIGN)|q;
}
bool kwin_crtmath_call(struct kwin_crtmath *s,struct kwin_process *p,
                       struct kwin_crtstrings *crt,struct regs *r) {
    if (!s || !p || !s->owner || s->owner!=p->vm || !crt ||
        crt->owner!=p->vm || !crt->initial_locale || !kwin_process_ready(p) ||
        !r || r->cs!=0x23 || r->ss!=0x1b || r->vec!=0x80 || r->err) return false;
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a) ||
        !kwin_enter_snapshot_fx(r,s->fx)) return false;
    u32 mxcsr;
    memcpy(&mxcsr,s->fx+24,4);
    if ((mxcsr&~63u)!=0x1f80) return false; /* explicit nondefault control unsupported */
    u64 x,y,result=0;
    memcpy(&x,s->fx+160,8); memcpy(&y,s->fx+176,8);
    u32 width=8;
    bool range=false;
    switch (e->op) {
    case KMATH__dclass: r->rax=classify(x,52,2047); return true;
    case KMATH__fdclass: r->rax=classify((u32)x,23,255); return true;
    case KMATH__dsign: r->rax=(x>>48)&0x8000; return true;
    case KMATH__fdsign: r->rax=(x>>16)&0x8000; return true;
    case KMATH_nan: result=QNAN; break; /* MSVC ignores the input tag */
    case KMATH_nanf: result=UINT32_C(0x7fc00000); width=4; break;
    case KMATH_ceil: case KMATH_floor: result=integral(x,52,2047,e->op==KMATH_ceil); break;
    case KMATH_ceilf: result=integral((u32)x,23,255,true); width=4; break;
    case KMATH_copysign: result=(x&~SIGN)|(y&SIGN); break;
    case KMATH_frexp: {
        i32 power;
        result=fraction(x,&power);
        if (!kwin_vm_check(p->vm,a[1],4,KWIN_VM_W) ||
            kwin_guest_intersects(p->vm,a[1],4,r->rsp,40) ||
            !kwin_vm_write(p->vm,a[1],&power,4)) return false;
        break;
    }
    case KMATH_ldexp: result=scale(x,(i32)(u32)a[1],&range); break;
    default: return false;
    }
    if (range && s->range && (result&EXPMASK)==EXPMASK)
        return s->range(s->context,p,crt,r,x,(i32)(u32)a[1],result);
    if (range && !kwin_crtstrings_error(crt,p,34)) return false;
    memcpy(s->fx+160,&result,width);
    return kwin_enter_restore_xmm(r,s->fx+160);
}
