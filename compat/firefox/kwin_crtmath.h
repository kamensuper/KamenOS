/* Win64 UCRT math: scalar XMM lanes through an exact, active guest FX
 * snapshot. All private storage belongs to a single serialized process. */
#pragma once
#include "kwin_crtstrings.h"
#define KWIN_CRTMATH_APIS(X) \
    X(_dclass ,0x26e,1,MATH) \
    X(_fdclass,0x26f,1,MATH) \
    X(_dsign  ,0x270,1,MATH) \
    X(_fdsign ,0x271,1,MATH) \
    X(ceil    ,0x272,1,MATH) \
    X(ceilf   ,0x273,1,MATH) \
    X(copysign,0x274,2,MATH) \
    X(floor   ,0x275,1,MATH) \
    X(frexp   ,0x276,2,MATH) \
    X(ldexp   ,0x277,2,MATH) \
    X(nan     ,0x278,1,MATH) \
    X(nanf    ,0x279,1,MATH)
#define KMATH_ID(name,id,argc,provider) KMATH_##name=id,
enum kwin_crtmath_op { KWIN_CRTMATH_APIS(KMATH_ID) };
#undef KMATH_ID
typedef bool (*kwin_crtmath_range)(void *ctx,struct kwin_process *p,struct kwin_crtstrings *crt,
                                    struct regs *r,u64 x,i32 power,u64 result);
struct kwin_crtmath {
    kwin_vm *owner;
    u8 fx[512];
    kwin_crtmath_range range;
    void *context;
};
bool kwin_crtmath_enable(struct kwin_crtmath *s,kwin_vm *vm);
void kwin_crtmath_release(struct kwin_crtmath *s);
u64 kwin_crtmath_import(const struct kwin_crtmath *s,const char *dll,const char *name,u16 ordinal);
bool kwin_crtmath_op(u64 op);
bool kwin_crtmath_call(struct kwin_crtmath *s,struct kwin_process *p,
                       struct kwin_crtstrings *crt,struct regs *r);
