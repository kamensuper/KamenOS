/* C-locale Win64 strtod/strtof and their UTF-16 variants. No host parser,
 * no kernel SSE/x87 arithmetic and no double rounding of binary32 results.
 * A fraction is divided as integers directly to the target mantissa. */
#include "kwin_crtconvert.h"
#include "kwin_crtbytes.h"
#include "kwin_enter.h"
#define CONVERT "api-ms-win-crt-convert-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTCONVERT_APIS(DEF) };
#undef DEF
#undef CONVERT

/* Every rounding boundary of binary64 is a terminating decimal with at
 * most 768 significant digits: (2^54-1)*5^1075 is an upper bound for
 * negative powers, and the positive range needs at most 309 digits.
 * Saving 800 digits plus a sticky bit therefore distinguishes exact ties.
 * The largest denominator needed is 10^1123 (<2^3731). */
enum { KEEP_DEC=800, KEEP_HEX=32, WORDS=128, SCAN=65536, RANGE_ERROR=34 };
struct bigint { u32 word[WORDS],count; };
struct kwin_crtconvert_work {
    struct bigint n,d;
    u8 fx[512];
};
struct reader {
    const kwin_vm *vm;
    u64 address;
    u32 width,begin,end;
    bool fault;
    u8 cache[128];
};
struct result { u64 bits; u32 end; bool range; };
struct target {
    u32 fraction;
    i32 minimum,maximum,min_dec,max_dec;
    u64 sign,inf,qnan;
};
static const struct target binary32={23,-126,127,-46,38,
    UINT64_C(0x80000000),UINT64_C(0x7f800000),UINT64_C(0x7fc00000)};
static const struct target binary64={52,-1022,1023,-324,308,
    UINT64_C(0x8000000000000000),UINT64_C(0x7ff0000000000000),UINT64_C(0x7ff8000000000000)};

bool kwin_crtconvert_enable(struct kwin_crtconvert *s,kwin_vm *vm) {
    if (!s || s->owner || s->work || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    s->work=kmalloc_try(sizeof *s->work);
    if (!s->work) return false;
    memset(s->work,0,sizeof *s->work);
    s->owner=vm;
    return true;
}
void kwin_crtconvert_release(struct kwin_crtconvert *s) {
    if (!s) return;
    if (s->work) { memset(s->work,0,sizeof *s->work); kfree(s->work); }
    memset(s,0,sizeof *s);
}
bool kwin_crtconvert_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_crtconvert_import(const struct kwin_crtconvert *s,const char *dll,const char *name,u16 ordinal) {
    return s && s->work?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}

/* Cache within one guest page, except for an individual unaligned WCHAR
 * that straddles the boundary. Never demand a page after a terminating NUL. */
static u16 at(struct reader *q,u32 index) {
    if (index>=SCAN || q->fault) { q->fault=true; return 0; }
    if (index<q->begin || index>=q->end) {
        u64 address=q->address+(u64)index*q->width;
        u32 remain=4096u-(u32)(address&4095u);
        u32 bytes=MIN((u32)sizeof q->cache,remain);
        u32 count=MAX(bytes/q->width,1u);
        if (!kwin_vm_read(q->vm,q->cache,address,count*q->width)) {
            q->fault=true;
            return 0;
        }
        q->begin=index;
        q->end=index+count;
    }
    u16 c=0;
    memcpy(&c,q->cache+(index-q->begin)*q->width,q->width);
    return c;
}
static u16 lower(u16 c) { return c>='A' && c<='Z'?(u16)(c+32):c; }
static bool prefix(struct reader *q,u32 i,const char *word) {
    while (*word) if (lower(at(q,i++))!=(u8)*word++) return false;
    return true;
}
static bool blank(u16 c) { return c==' ' || (c>=9 && c<=13); }
static u32 digit(u16 c) {
    c=lower(c);
    if (c>='0' && c<='9') return (u32)(c-'0');
    if (c>='a' && c<='f') return (u32)(c-'a'+10);
    return 16;
}
static bool payload(u16 c) {
    return (c>='0' && c<='9') || (lower(c)>='a' && lower(c)<='z') || c=='_';
}

/* Fixed limbs, low word first. All callers bound decimal exponents before
 * shifting. No limb carries or borrow arithmetic use signed overflow. */
static bool muladd(struct bigint *a,u32 mul,u32 add) {
    u64 carry=add;
    for (u32 j=0;j<a->count;j++) {
        u64 x=(u64)a->word[j]*mul+carry;
        a->word[j]=(u32)x;
        carry=x>>32;
    }
    if (carry) {
        if (a->count==WORDS) return false;
        a->word[a->count++]=(u32)carry;
    }
    return true;
}
static bool shift(struct bigint *a,u32 bits) {
    while (bits>=30) {
        if (!muladd(a,1u<<30,0)) return false;
        bits-=30;
    }
    return !bits || muladd(a,1u<<bits,0);
}
static bool decimal_power(struct bigint *a,u32 exponent) {
    while (exponent>=9) {
        if (!muladd(a,1000000000u,0)) return false;
        exponent-=9;
    }
    u32 factor=1;
    while (exponent) { factor*=10; --exponent; }
    return factor==1 || muladd(a,factor,0);
}
static i32 bits(const struct bigint *a) {
    u32 top=a->word[a->count-1];
    return (i32)(a->count*32)-(i32)__builtin_clz(top);
}
static i32 compare(const struct bigint *a,const struct bigint *b) {
    if (a->count!=b->count) return a->count>b->count?1:-1;
    for (u32 i=a->count;i>0;i--) {
        u32 x=a->word[i-1],y=b->word[i-1];
        if (x!=y) return x>y?1:-1;
    }
    return 0;
}
static void subtract(struct bigint *a,const struct bigint *b) {
    u64 borrow=0;
    for (u32 j=0;j<a->count;j++) {
        u64 rhs=(j<b->count?(u64)b->word[j]:0)+borrow;
        u64 lhs=a->word[j];
        a->word[j]=(u32)(lhs-rhs);
        borrow=lhs<rhs;
    }
    while (a->count && !a->word[a->count-1]) --a->count;
}
/* Extract exactly the requested precision (or fewer bits for subnormals).
 * The final remainder, not a rounded intermediate, breaks nearest-even ties. */
static bool quotient(struct bigint *n,struct bigint *d,const struct target *t,
                     i32 scale,bool sticky,struct result *out) {
    i32 e=bits(n)-bits(d);
    if (e<0 ? !shift(n,(u32)-e) : !shift(d,(u32)e)) return false;
    if (compare(n,d)<0) { if (!shift(n,1)) return false; --e; }
    e+=scale;
    if (e>t->maximum) { out->range=true; out->bits|=t->inf; return true; }
    if (e<t->minimum-(i32)t->fraction-1) { out->range=true; return true; }
    i32 count=(i32)t->fraction+1+MIN(e-t->minimum,0);
    u64 significand=0;
    for (i32 i=0;i<count;i++) {
        significand<<=1;
        if (compare(n,d)>=0) { ++significand; subtract(n,d); }
        if (!shift(n,1)) return false;
    }
    i32 half=compare(n,d);
    if (half>0 || (!half && ((significand&1u) || sticky))) ++significand;
    u64 value=significand+((u64)MAX(e-t->minimum,0)<<t->fraction);
    out->range=value>=t->inf || (e<t->minimum && (n->count || sticky));
    out->bits|=value;
    return true;
}
static bool parse(struct kwin_crtconvert_work *work,struct reader *q,
                  const struct target *t,struct result *out) {
    *out=(struct result){0};
    u32 i=0;
    while (blank(at(q,i))) ++i;
    bool negative=at(q,i)=='-';
    if (negative || at(q,i)=='+') ++i;
    u64 sign=negative?t->sign:0;
    if (prefix(q,i,"inf")) {
        i+=3;
        out->end=prefix(q,i,"inity")?i+5:i;
        out->bits=sign|t->inf;
        return !q->fault;
    }
    if (prefix(q,i,"nan")) {
        i+=3;
        out->bits=sign|t->qnan;
        if (at(q,i)=='(') {
            u32 end=i+1;
            while (payload(at(q,end))) ++end;
            if (at(q,end)==')') {
                if (end-i==4 && prefix(q,i+1,"ind")) out->bits=t->sign|t->qnan;
                if (end-i==5 && prefix(q,i+1,"snan")) out->bits=sign|t->inf|1u;
                i=end+1;
            }
        }
        out->end=i;
        return !q->fault;
    }
    bool hex=prefix(q,i,"0x");
    if (hex) {
        u32 first=i+2;
        if (at(q,first)=='.') ++first;
        hex=digit(at(q,first))<16;
        if (hex) i+=2;
    }
    const u32 base=hex?16u:10u,limit=hex?KEEP_HEX:KEEP_DEC;
    struct bigint *n=&work->n,*d=&work->d;
    n->count=0;
    d->count=1; d->word[0]=1;
    bool point=false,any=false,sticky=false;
    u32 kept=0;
    i32 scale=0;
    for (;;) {
        u16 c=at(q,i);
        if (!point && c=='.') { point=true; ++i; continue; }
        u32 v=digit(c);
        if (v>=base) break;
        ++i;
        any=true;
        if (point) --scale;
        if (!v && !kept) continue;
        if (kept<limit) {
            if (!muladd(n,base,v)) return false;
            ++kept;
        } else {
            ++scale;
            sticky|=v!=0;
        }
    }
    if (!any) return !q->fault;
    if (hex) scale*=4;
    if (lower(at(q,i))==(hex?'p':'e')) {
        u32 start=i++,magnitude=0;
        bool minus=at(q,i)=='-';
        if (minus || at(q,i)=='+') ++i;
        u32 pos=i;
        while (digit(at(q,i))<10) {
            if (magnitude<1000000) magnitude=magnitude*10+digit(at(q,i));
            ++i;
        }
        if (i==pos) i=start;
        else scale+=minus?-(i32)magnitude:(i32)magnitude;
    }
    if (q->fault) return false;
    out->end=i;
    out->bits=sign;
    if (!kept) return true;
    if (!hex) {
        i32 magnitude=scale+(i32)kept-1;
        if (magnitude>t->max_dec) { out->range=true; out->bits|=t->inf; return true; }
        if (magnitude<t->min_dec) { out->range=true; return true; }
        if (scale<0 ? !decimal_power(d,(u32)-scale) : !decimal_power(n,(u32)scale)) return false;
        scale=0;
    }
    return quotient(n,d,t,scale,sticky,out);
}

bool kwin_crtconvert_call(struct kwin_crtconvert *s,struct kwin_process *p,
                          struct kwin_crtstrings *crt,struct regs *r) {
    if (!s || !s->owner || !s->work || !p || s->owner!=p->vm || !crt ||
        crt->owner!=p->vm || !crt->initial_locale || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *op=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12];
    if (!op || !kcrt_exact(p->vm,op->op) || !kwin_invoke_args(p->vm,r,op->argc,a) ||
        !a[0] || a[0]>=KWIN_VM_END || (a[1] && !kwin_vm_check(p->vm,a[1],8,KWIN_VM_W))) return false;
    u8 *fx=s->work->fx;
    if (!kwin_enter_snapshot_fx(r,fx)) return false;
    u32 mxcsr;
    memcpy(&mxcsr,fx+24,4);
    if ((mxcsr&~63u)!=0x1f80) return false;
    bool wide=op->op==KCV_wcstod || op->op==KCV_wcstof;
    bool single=op->op==KCV_strtof || op->op==KCV_wcstof;
    struct reader reader={.vm=p->vm,.address=a[0],.width=wide?2u:1u};
    struct result out;
    if (!parse(s->work,&reader,single?&binary32:&binary64,&out)) return false;
    u64 end=a[0]+(u64)out.end*reader.width;
    if ((a[1] && !kwin_vm_write(p->vm,a[1],&end,8)) ||
        (out.range && !kwin_crtstrings_error(crt,p,RANGE_ERROR))) return false;
    memcpy(fx+160,&out.bits,single?4u:8u);
    return kwin_enter_restore_xmm(r,fx+160);
}
