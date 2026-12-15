/* Internal numeric ABI. Call only while inside an authenticated guest FX
 * service; all scalar arguments and results cross as integer bit strings. */
#pragma once
#include "kwin_crttrans.h"
enum { KTRANS_DOMAIN=1,KTRANS_SING=2,KTRANS_OVERFLOW=3 };
struct kwin_crtvalue {
    u64 x,y,wide,raw;
    u32 type,error,width;
};
bool kwin_crtcompute_value(u32 op,u64 x,u64 y,struct kwin_crtvalue *v);
u64 kwin_crtcompute_narrow(u64 wide);
u64 kwin_crtcompute_power(i32 power);
