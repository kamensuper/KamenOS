/* No libc, host math library, hardware transcendental approximation or
 * guest rounding mode dependency. Only this object uses the kernel's FP
 * flags, and only while a validated trap owns the saved guest FX state.
 * Intermediate arithmetic is x87 extended; MS x64 long double is 64 bit.
 * Microsoft Learn /cpp/c-runtime-library/reference/pow-powf-powl,
 * /reference/log-logf-log10-log10f, /reference/lgamma-lgammaf-lgammal. */
#include "kwin_crtcompute.h"
_Static_assert(__LDBL_MANT_DIG__>=64 && __DBL_MANT_DIG__==53 && __FLT_MANT_DIG__==24 &&
               sizeof(double)==8 && sizeof(float)==4,"x86 extended and IEEE scalar ABI");
#define NEG (UINT64_C(1)<<63)
#define EXP UINT64_C(0x7ff0000000000000)
#define QNAN UINT64_C(0x7ff8000000000000)
#define ONE UINT64_C(0x3ff0000000000000)
#define INF  UINT64_C(0x7ff0000000000000)
#define ABS(v) ((v)&~NEG)
#define L2 0.693147180559945309417232121458176568L
#define PI 3.141592653589793238462643383279502884L
#define LPI 1.144729885849400174143427351353058712L
#define INV10 0.434294481903251827651128918916605082L
#define L2PIHALF 0.918938533204672741780329736405617640L
static u64 bits(double v) { u64 x; memcpy(&x,&v,8); return x; }
static u32 bits32(float v) { u32 x; memcpy(&x,&v,4); return x; }
static double f64(u64 v) { double x; memcpy(&x,&v,8); return x; }
static float f32(u32 v) { float x; memcpy(&x,&v,4); return x; }
u64 kwin_crtcompute_narrow(u64 wide) { return bits32((float)f64(wide)); }
u64 kwin_crtcompute_power(i32 power) { return bits((double)power); }

/* log(1+t) = 2 atanh(t/(2+t)). Range reduction keeps |z| <= 1/5;
 * after z^35, the omitted tail is below 9e-26 in absolute value. */
static long double small_log(long double t) {
    const long double z=t/(2+t),z2=z*z;
    long double sum=1.L/35;
    for (i32 k=33;k>=1;k-=2) sum=1.L/k+z2*sum;
    return 2*z*sum;
}
/* t is positive, finite, representable as a nonzero binary64. Account
 * separately for the low bits lost to the temporary binary64 reduction. */
static long double ln(long double t) {
    const double d=(double)t;
    long double tail=(t-d)/d;
    u64 raw=bits(d);
    i32 n=0;
    if (!(raw&EXP)) {
        n=-54;
        /* For reflection of very tiny subnormals, dividing the rounded
         * residual by d can be too coarse. Renormalize t directly. */
        const long double norm=t*0x1p54L;
        const double rounded=(double)norm;
        raw=bits(rounded);
        tail=(norm-rounded)/rounded;
    }
    n+=(i32)(raw>>52)-1023;
    long double m=f64((raw&~EXP)|ONE);
    if (m>1.414213562373095048801688724209698079L) { m*=.5L; ++n; }
    return n*L2+(small_log(m-1)+tail);
}
static long double exp2_reduced(long double t) {
    /* Bound before integer conversion. Terms outside of this interval
     * cannot round to a finite nonzero binary64. */
    if (t>=1025) return f64(INF);
    if (t< -1076) return 0;
    const i32 n=(i32)(t+(t<0?-.5L:.5L));
    const i32 a=n/2,b=n-a;
    const long double z=(t-n)*L2;
    long double sum=1;
    for (i32 j=18;j>0;j--) sum=1+z*sum/j;
    return sum*f64((u64)(a+1023)<<52)*f64((u64)(b+1023)<<52);
}
/* 0: fractional; 1: even; 2: odd. No out-of-range conversion to int. */
static u32 parity(u64 magnitude) {
    if (!magnitude) return 1;
    if (magnitude<ONE) return 0;
    const u32 n=(u32)(magnitude>>52)-1023;
    if (n>52) return 1;
    const u64 unit=UINT64_C(1)<<(52u-n);
    if (magnitude&(unit-1u)) return 0;
    return ((magnitude|UINT64_C(1)<<52)&unit)?2u:1u;
}
static void fault(struct kwin_crtvalue *v,u32 type) {
    v->type=type;
    v->error=type==KTRANS_DOMAIN?33u:34u;
}
static long double power(struct kwin_crtvalue *v) {
    const u64 ax=ABS(v->x),ay=ABS(v->y);
    const bool neg=(v->x&NEG)!=0,inv=(v->y&NEG)!=0;
    const u32 exact=parity(ay);
    const u64 sign=neg && exact==2?NEG:0;
    if (!ay || v->x==ONE) return 1;
    if (ax>INF) return f64(v->x|QNAN);
    if (ay>INF) return f64(v->y|QNAN);
    if (ay==INF) {
        if (ax==ONE) return 1;
        return f64(((ax>ONE)!=inv)?INF:0);
    }
    if (!ax) {
        if (inv) fault(v,KTRANS_SING);
        return f64(sign|(inv?INF:0));
    }
    if (ax==INF) return f64(sign|(inv?0:INF));
    if (neg && (!exact || f64(ay)>0x1p64)) {
        fault(v,KTRANS_DOMAIN); return f64(NEG|QNAN);
    }
    const long double x=f64(ax),y=f64(v->y);
    long double value;
    if (exact && f64(ay)<=64) {
        /* Preserve powers of small integers exactly whenever possible. */
        u32 n=(u32)f64(ay);
        long double p=x;
        value=1;
        while (n) {
            if (n&1) value*=p;
            n>>=1;
            if (n) p*=p;
        }
        if (inv) value=1/value;
    } else value=exp2_reduced(y*(ln(x)/L2));
    return sign?-value:value;
}
/* B_2k / (2k(2k-1)). On x >= 16 the first neglected term
     * is less than 10^-23. */
static const long double coefficients[]={
        1.L/12,-1.L/360,1.L/1260,-1.L/1680,1.L/1188,
        -691.L/360360,1.L/156,-3617.L/122400,43867.L/244188,-174611.L/125400
    };
static long double stirling_correction(long double x) {
    const long double z=1/(x*x);
    long double sum=0;
    for (u32 j=ARRAY_LEN(coefficients);j>0;j--) sum=coefficients[j-1]+z*sum;
    return sum/x;
}
/* For x near either exact root, subtract at the same Stirling origin
 * rather than cancelling two large accumulated logarithms. */
static long double near_gamma(long double x,long double root) {
    const long double d=x-root,t=16+root;
    if (!d) return 0;
    long double v=d*(ln(t)-1)+(t+d-.5L)*small_log(d/t);
    /* Evaluate S(t+d)-S(t) through a divided difference. Even for a
     * binary64 input one ULP from 1, subtracting two rounded corrections
     * directly loses much of the precision of the final result. */
    const long double u=1/(t+d),w=1/t,du=-d*u*w;
    long double diff=1,po=w;
    for (u32 j=0;j<ARRAY_LEN(coefficients);j++) {
        v+=du*coefficients[j]*diff;
        diff=(u*diff+po)*u+po*w;
        po*=w*w;
    }
    for (u32 j=16;j>0;j--) v-=small_log(d/(root+(j-1)));
    return v;
}
static long double positive_gamma(long double x) {
    if (x>=16) return ((x-.5L)*ln(x)-x)+(L2PIHALF+stirling_correction(x));
    long double offset=0;
    if (x<.75L) { offset=-ln(x); x+=1; }
    while (x>2.5L) { x-=1; offset+=ln(x); }
    return offset+near_gamma(x,x<=1.5L?1:2);
}
/* Reflection needs abs(sin(pi*x)). Reduce the argument before multiplying
 * by pi, particularly next to a negative integer or a large half-integer. */
static long double sin_fraction(long double t) {
    if (t>.5L) t=1-t;
    const long double angle=t*PI,square=angle*angle;
    long double sum=1;
    for (i32 j=28;j>=2;j-=2) sum=1-square*sum/(j*(j+1));
    return angle*sum;
}
static long double log_gamma(struct kwin_crtvalue *v) {
    const u64 mag=ABS(v->x);
    if (mag>INF) return f64(v->x|QNAN);
    if (mag==INF) return f64(INF);
    const bool negative=(v->x&NEG)!=0;
    if (!mag || (negative && parity(mag))) {
        fault(v,KTRANS_SING); return f64(INF);
    }
    const long double x=f64(mag);
    if (!negative) return positive_gamma(x);
    /* Here x has a nonzero fractional part, ensuring x < 2^52. */
    const long double rem=x-(u64)x;
    return LPI-ln(sin_fraction(rem))-positive_gamma(1+x);
}
static long double common_log(struct kwin_crtvalue *v) {
    const u64 mag=ABS(v->x);
    if (mag>INF) { fault(v,KTRANS_DOMAIN); return f64(v->x|QNAN); }
    if (!mag) { fault(v,KTRANS_SING); return f64(NEG|INF); }
    if (v->x&NEG) { fault(v,KTRANS_DOMAIN); return f64(NEG|QNAN); }
    if (mag==INF) return f64(INF);
    return ln(f64(v->x))*INV10;
}
bool kwin_crtcompute_value(u32 op,u64 x,u64 y,struct kwin_crtvalue *v) {
    const bool single=op==KTRANS_powf || op==KTRANS_lgammaf;
    const bool two=op==KTRANS_powf || op==KTRANS_pow;
    *v=(struct kwin_crtvalue){.x=single?bits(f32((u32)x)):x,
        .y=!two?0:single?bits(f32((u32)y)):y,.width=single?4u:8u};
    long double result;
    switch (op) {
    case KTRANS_pow: case KTRANS_powf: result=power(v); break;
    case KTRANS_log10: result=common_log(v); break;
    case KTRANS_lgamma: case KTRANS_lgammal: case KTRANS_lgammaf: result=log_gamma(v); break;
    default: return false;
    }
    v->raw=single?bits32((float)result):bits((double)result);
    v->wide=single?bits(f32((u32)v->raw)):v->raw;
    if (!v->error && ABS(v->x)<INF && ABS(v->y)<INF) {
        if (ABS(v->wide)==INF) fault(v,KTRANS_OVERFLOW);
        else if (two && ABS(v->x) && !ABS(v->wide))
            v->error=34; /* UCRT _matherr does not support _UNDERFLOW. */
    }
    return true;
}
