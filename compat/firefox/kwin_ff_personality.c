/* Pinned Firefox startup: version queries and the ANSI view of the same
 * mutable process environment used by Get/SetEnvironmentVariableW.
 * Records use the public Win64 OSVERSIONINFO(W/EXW) layouts. */
#include "kwin_ff_personality.h"
#include "kwin_crtbytes.h"

enum {
    ERR_MEMORY=8, ERR_BAD_ARG=87, ERR_ABSENT=203, ERR_ACCESS=998, ERR_OLD=1150,
    MINOR=1, MAJOR=2, BUILD=4, PLATFORM=8, SP_MINOR=16, SP_MAJOR=32, SUITE=64, PRODUCT=128,
    EQ=1, GT=2, GE=3, LT=4, LE=5, AND=6, OR=7
};
struct version_info {
    u32 size,major,minor,build,platform;
    u16 csd[128];
    u16 sp_major,sp_minor,suite;
    u8 product,reserved;
};
enum { SHORT_INFO=__builtin_offsetof(struct version_info,sp_major), LONG_INFO=sizeof(struct version_info) };
_Static_assert(SHORT_INFO==276 && LONG_INFO==284,"OSVERSIONINFOW / OSVERSIONINFOEXW");
_Static_assert(KWIN_FF_TARGET_BUILD<=65535u,"PEB build is 16 bits");
static const struct version_info actual={
    .size=LONG_INFO,.major=KWIN_FF_TARGET_MAJOR,.minor=KWIN_FF_TARGET_MINOR,
    .build=KWIN_FF_TARGET_BUILD,.platform=KWIN_FF_TARGET_PLATFORM,
    .suite=KWIN_FF_TARGET_SUITE,.product=KWIN_FF_TARGET_PRODUCT
};
#define KFP_ROW(name,op,argc,dll) {#name,dll,op,argc},
static const struct kcrt_contract exports[]={
    KWIN_FF_PERSONALITY_APIS(KFP_ROW)
};
#undef KFP_ROW

bool kwin_ff_personality_enable(struct kwin_ff_personality *s,const kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(exports);++j)
        if (!kcrt_exact(vm,exports[j].op)) return false;
    s->owner=vm;
    return true;
}
bool kwin_ff_personality_op(u64 op) {
    return kcrt_lookup(exports,ARRAY_LEN(exports),op)!=NULL;
}
u64 kwin_ff_personality_import(const struct kwin_ff_personality *s,const char *dll,
                               const char *name,u16 ordinal) {
    if (!s || !s->owner || !dll || !name || ordinal) return 0;
    for (u32 i=0;i<ARRAY_LEN(exports);i++) {
        const struct kcrt_contract *e=exports+i;
        if (!strcmp(e->name,name) && !strcmp(e->dll,dll) && kcrt_exact(s->owner,e->op))
            return kwin_invoke_address(e->op);
    }
    return 0;
}
static bool error(struct kwin_process *p,struct regs *r,u32 value) {
    r->rax=0;
    return kwin_process_write_error(p,value);
}
static bool done(struct regs *r,u64 value) { r->rax=value; return true; }

/* Condition masks are one three-bit field per version type bit. Unknown
 * selectors, mixed type bits and invalid conditions add no new test. */
static unsigned shift(u32 type) {
    unsigned n=0;
    while (type>1) { n+=3; type>>=1; }
    return n;
}
static bool valid(u32 type,u32 cond) {
    return type==SUITE ? cond==AND || cond==OR : cond>=EQ && cond<=LE;
}
static u64 set_mask(u64 mask,u32 type,u8 cond) {
    if (!type || type>PRODUCT || (type&(type-1)) || !valid(type,cond)) return mask;
    unsigned n=shift(type);
    return (mask&~(UINT64_C(7)<<n))|((u64)cond<<n);
}
static u32 operator_for(u64 mask,u32 type) {
    return (u32)(mask>>shift(type))&7u;
}
static bool compare(u32 a,u32 b,u32 cond) {
    switch (cond) {
    case EQ: return a==b;
    case GT: return a>b;
    case GE: return a>=b;
    case LT: return a<b;
    case LE: return a<=b;
    default: return false;
    }
}
static bool matches(const struct version_info *v,u32 types,u64 mask) {
    /* Build, platform, suite and product are independent of the version
     * ordering. An earlier unequal component decides only the version
     * tuple, never one of these separate requirements. */
    if ((types&BUILD) && !compare(actual.build,v->build,operator_for(mask,BUILD))) return false;
    if ((types&PLATFORM) && !compare(actual.platform,v->platform,operator_for(mask,PLATFORM))) return false;
    if ((types&PRODUCT) && !compare(actual.product,v->product,operator_for(mask,PRODUCT))) return false;
    if (types&SUITE) {
        u16 both=(u16)(actual.suite&v->suite);
        if (operator_for(mask,SUITE)==AND ? both!=v->suite : !both) return false;
    }
    const struct { u32 bit,have,need; } ordered[]={
        {MAJOR,actual.major,v->major},{MINOR,actual.minor,v->minor},
        {SP_MAJOR,actual.sp_major,v->sp_major},{SP_MINOR,actual.sp_minor,v->sp_minor}
    };
    u32 relation=EQ;
    for (u32 i=0;i<ARRAY_LEN(ordered);i++) {
        if (!(types&ordered[i].bit)) continue;
        /* Leading equality tests constrain their own level. Once a range
         * comparison begins, it extends across subsequent equal fields. */
        if (relation==EQ) relation=operator_for(mask,ordered[i].bit);
        if (ordered[i].have!=ordered[i].need)
            return compare(ordered[i].have,ordered[i].need,relation);
    }
    return relation==EQ || relation==GE || relation==LE;
}

/* Return bytes, excluding the terminator on success or including it
 * when the destination is too small. Never use native environment data.
 * Non-ACP Unicode scalars have a single '?' default replacement. */
static bool getenv_a(struct kwin_process *p,const struct kwin_profile *profile,
                     struct regs *r,const u64 a[12]) {
    u16 key[KWIN_PROFILE_KEY+1];
    if (!profile) return false;
    if (a[0]>=KWIN_VM_END) return error(p,r,ERR_ACCESS);
    u32 n=0;
    for (;n<=KWIN_PROFILE_KEY;n++) {
        u8 c;
        if (!kwin_vm_read(p->vm,&c,a[0]+n,1)) return error(p,r,ERR_ACCESS);
        if (!c) break;
        /* Match the W environment bank's current printable ASCII key set. */
        if (c<32 || c>126 || c=='=') return error(p,r,ERR_ABSENT);
        key[n]=c;
    }
    if (!n) return error(p,r,ERR_ABSENT);
    if (n>KWIN_PROFILE_KEY) return error(p,r,ERR_BAD_ARG);
    const u16 *value;
    u32 units;
    if (!kwin_profile_lookup_private(profile,p,key,n,&value,&units)) return false;
    if (!value) return error(p,r,ERR_ABSENT);
    if (units>=KWIN_PROFILE_UNITS) return false;
    u32 len=0;
    for (u32 j=0;j<units;j++) {
        if (value[j]>=0xd800 && value[j]<0xdc00 && j+1<units &&
            value[j+1]>=0xdc00 && value[j+1]<0xe000) ++j;
        ++len;
    }
    if ((u32)a[2]<=len) return done(r,len+1u);
    if (!kwin_vm_check(p->vm,a[1],len+1u,KWIN_VM_W)) return error(p,r,ERR_ACCESS);
    u8 *bytes=kmalloc_try(len+1u);
    if (!bytes) return error(p,r,ERR_MEMORY);
    u32 used=0;
    for (u32 j=0;j<units;j++) {
        u16 cp=value[j];
        if (cp>=0xd800 && cp<0xdc00 && j+1<units && value[j+1]>=0xdc00 && value[j+1]<0xe000) ++j;
        if (!kcrt_encode1252(cp,bytes+used)) bytes[used]='?';
        ++used;
    }
    bytes[used]=0;
    bool ok=used==len && kwin_vm_write(p->vm,a[1],bytes,len+1u);
    kfree(bytes);
    if (!ok) return error(p,r,ERR_ACCESS);
    return len ? done(r,len) : error(p,r,0);
}

bool kwin_ff_personality_call(const struct kwin_ff_personality *s,struct kwin_process *p,
                              const struct kwin_profile *profile,struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(exports,ARRAY_LEN(exports),r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    switch (e->op) {
    case KFPE_GetVersionExW: {
        struct version_info v=actual;
        if (!kwin_vm_read(p->vm,&v.size,a[0],4)) return error(p,r,ERR_ACCESS);
        if (v.size!=SHORT_INFO && v.size!=LONG_INFO) return error(p,r,ERR_BAD_ARG);
        return kwin_vm_write(p->vm,a[0],&v,v.size) ? done(r,1) : error(p,r,ERR_ACCESS);
    }
    case KFPE_GetProductInfo: {
        /* KamenOS does not have a Microsoft product SKU to map to older
         * targets. PRODUCT_UNDEFINED is the documented unknown product. */
        const u32 sku=KWIN_FF_TARGET_SKU;
        if ((u32)a[0]<6 || !a[4]) return error(p,r,ERR_BAD_ARG);
        return kwin_vm_write(p->vm,a[4],&sku,4) ? done(r,1) : error(p,r,ERR_ACCESS);
    }
    case KFPE_VerSetConditionMask:
        return done(r,set_mask(a[0],(u32)a[1],(u8)a[2]));
    case KFPE_VerifyVersionInfoW: {
        struct version_info v;
        u32 types=(u32)a[1];
        if (!types || (types&~255u)) return error(p,r,ERR_BAD_ARG);
        for (u32 bit=1;bit<=PRODUCT;bit<<=1)
            if ((types&bit) && !valid(bit,operator_for(a[2],bit))) return error(p,r,ERR_BAD_ARG);
        if (!kwin_vm_read(p->vm,&v,a[0],sizeof v)) return error(p,r,ERR_ACCESS);
        if (v.size!=LONG_INFO) return error(p,r,ERR_BAD_ARG);
        return matches(&v,types,a[2]) ? done(r,1) : error(p,r,ERR_OLD);
    }
    case KFPE_GetEnvironmentVariableA: return getenv_a(p,profile,r,a);
    default: return false;
    }
}
