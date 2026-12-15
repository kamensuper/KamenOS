/* UCRT transcendental functions and the guest _matherr continuation. */
#pragma once
#include "kwin_crtinit.h"
#include "kwin_crtmath.h"
#define KWIN_CRTTRANS_APIS(X) \
    X(pow,             0x27a,2,MATH) \
    X(powf,            0x27b,2,MATH) \
    X(lgamma,          0x27c,1,MATH) \
    X(lgammal,         0x27d,1,MATH) \
    X(lgammaf,         0x27e,1,MATH) \
    X(log10,           0x27f,1,MATH) \
    X(__setusermatherr,0x1ea,1,MATH)
#define KTRANS_ID(name,id,argc,provider) KTRANS_##name=id,
enum kwin_crttrans_op { KWIN_CRTTRANS_APIS(KTRANS_ID) };
#undef KTRANS_ID
#define KWIN_CRT_EXCEPTIONS UINT64_C(0x4e120000)
struct kwin_crttrans {
    kwin_vm *owner;
    struct kwin_crtinit *init;
    struct kwin_crtmath *math;
    struct kwin_crtstrings *crt;
    u64 handler;
    u32 depth;
    struct {
        u32 op,width,error;
        u8 xmm[256];
    } stack[KWIN_CRTINIT_DEPTH];
    u8 fx[512];
};
bool kwin_crttrans_enable(struct kwin_crttrans *s,kwin_vm *vm,
                           struct kwin_crtinit *init,struct kwin_crtstrings *crt,
                           struct kwin_crtmath *math);
void kwin_crttrans_release(struct kwin_crttrans *s);
u64 kwin_crttrans_import(const struct kwin_crttrans *s,const char *dll,const char *name,u16 ordinal);
bool kwin_crttrans_op(u64 op);
bool kwin_crttrans_call(struct kwin_crttrans *s,struct kwin_process *p,struct regs *r);
