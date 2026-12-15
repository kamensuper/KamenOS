/* UCRT environment from a kernel-authored startup snapshot, not the
 * mutable guest PEB. Environment, _commode, _fmode and app type are
 * process-local. Win32 profile mutations do not rewrite these CRT copies.
 * https://learn.microsoft.com/cpp/c-runtime-library/environ-wenviron
 * https://learn.microsoft.com/cpp/c-runtime-library/reference/putenv-wputenv */
#include "kwin_crtenv.h"
#include "kwin_crtbytes.h"
#include "../dll/kwin_bytes.h"

#define RW (KWIN_VM_R|KWIN_VM_W)
#define RUNTIME     "api-ms-win-crt-runtime-l1-1-0.dll"
#define ENVIRONMENT "api-ms-win-crt-environment-l1-1-0.dll"
#define STDIO       "api-ms-win-crt-stdio-l1-1-0.dll"
#define TIME        "api-ms-win-crt-time-l1-1-0.dll"
#define UTILITY     "api-ms-win-crt-utility-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTENV_APIS(DEF) };
#undef DEF
#define BASE KWIN_CRTENV_BASE
#define PG KWIN_VM_PAGE_SIZE
#define INITIAL (BASE+PG)
#define WIDE (BASE+18*PG)
#define ANSI (BASE+35*PG)
#define FIELD_MAX 127u
#define BLOCK 32768u
#define VAR_MAX KWIN_STARTUP_MAX_ENV
#define TEXT 0x4000u
#define BIN 0x8000u
#define WTEXT 0x10000u
_Static_assert((VAR_MAX+1u)*8u<=PG,"vector bound");
_Static_assert(ANSI+PG+BLOCK==BASE+KWIN_CRTENV_BYTES,"block bound");
_Static_assert(INITIAL+PG+2*BLOCK==WIDE && WIDE+PG+2*BLOCK==ANSI,"wide bounds");
_Static_assert(KWIN_CRTENV_BASE+KWIN_CRTENV_BYTES<=0x4e0e0000,"CRT callback gap");

struct block { u16 words[BLOCK]; u32 used,count; };
struct kwin_crtenv_bank {
    struct block current;
    /* Input and output never alias. The process owns the scratch; do not
     * put a large, variable-length name/value on the trap stack. */
    u16 input[BLOCK];
    u8 ansi[BLOCK];
    u64 vectors[VAR_MAX+1u];
    bool loaded, narrow, wide, changed;
};
bool kwin_crtenv_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_crtenv_import(const struct kwin_crtenv *s,const char *dll,const char *name,u16 ordinal) {
    return s && s->bank?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}
bool kwin_crtenv_enable(struct kwin_crtenv *s,kwin_vm *vm) {
    if (!s || s->owner || s->bank || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    struct kwin_crtenv_bank *bank=kmalloc_try(sizeof *bank);
    if (!bank) return false;
    if (!kwin_vm_map(vm,BASE,KWIN_CRTENV_BYTES,RW,NULL,0)) {
        kfree(bank);
        return false;
    }
    memset(bank,0,sizeof *bank);
    *s=(struct kwin_crtenv){.owner=vm,.bank=bank,.fmode=TEXT};
    return true;
}
void kwin_crtenv_release(struct kwin_crtenv *s) {
    if (!s) return;
    if (s->bank) {
        volatile u8 *ptr=(volatile u8 *)s->bank;
        for (u32 i=0;i<sizeof *s->bank;i++) ptr[i]=0;
        kfree(s->bank);
    }
    *s=(struct kwin_crtenv){0};
}

static u16 fold(u16 c) { return c>='a' && c<='z'?(u16)(c-32):c; }
static bool match(const u16 *field,const u16 *key,u32 n) {
    for (u32 i=0;i<n;i++) if (fold(field[i])!=fold(key[i])) return false;
    return field[n]=='=';
}
static bool encode(struct kwin_crtenv_bank *b) {
    const struct block *c=&b->current;
    for (u32 i=0;i<c->used;i++) if (!kcrt_encode1252(c->words[i],b->ansi+i)) return false;
    return true;
}
/* Only a validated, locally built block reaches here; words[used-1] is
 * the trailing block terminator. Vector entries point to guest data only.
 * Wipe unused tails on every republish to avoid stale environment bytes. */
static bool publish(struct kwin_crtenv *s,u64 base) {
    struct kwin_crtenv_bank *b=s->bank;
    const struct block *c=&b->current;
    const bool wide=base!=ANSI;
    const u32 unit=wide?2u:1u;
    u32 pos=0;
    memset(b->vectors,0,sizeof b->vectors);
    for (u32 j=0;j<c->count;j++) {
        if (pos>=c->used || !c->words[pos]) return false;
        b->vectors[j]=base+PG+unit*pos;
        while (pos<c->used && c->words[pos]) ++pos;
        ++pos;
    }
    if (pos!=c->used-(c->count?1u:2u)) return false;
    if (!wide) memset(b->ansi+c->used,0,BLOCK-c->used);
    const void *data=wide?(const void *)c->words:(const void *)b->ansi;
    return kwin_vm_write(s->owner,base+PG,data,unit*BLOCK) &&
           kwin_vm_write(s->owner,base,b->vectors,sizeof b->vectors) &&
           (wide || kwin_vm_write(s->owner,BASE,&base,sizeof base));
}
static bool initial(struct kwin_crtenv *s,const struct kwin_process *p) {
    struct kwin_crtenv_bank *b=s->bank;
    if (b->loaded) return true;
    const struct kwin_startup_layout *l=&p->layout;
    const u64 off=l->environment-l->teb;
    const u32 n=l->environment_bytes;
    if (!p->snapshot || off>l->bytes || n>l->bytes-off || n<4 || (n&1) || n>2*BLOCK)
        return false;
    struct block *c=&b->current;
    c->count=0; c->used=n/2;
    memcpy(c->words,p->snapshot+off,n);
    if (c->words[c->used-1] || c->words[c->used-2]) return false;
    u32 i=0;
    while (i<c->used-1 && c->words[i]) {
        const u32 first=i;
        while (i<c->used && c->words[i]!='=') {
            if (c->words[i]<32 || c->words[i]>126) return false;
            ++i;
        }
        if (i==c->used || i==first || i-first>FIELD_MAX || ++c->count>VAR_MAX)
            return false;
        while (i<c->used && c->words[i]) ++i;
        ++i;
    }
    if (i!=c->used-(c->count?1u:2u) || !publish(s,INITIAL)) return false;
    b->loaded=true;
    return true;
}
/* The initial wmain envp never moves. Later _putenv calls publish a
 * detached current wide vector, as well as the current narrow vector. */
static bool start(struct kwin_crtenv *s,const struct kwin_process *p,bool wide) {
    if (!initial(s,p)) return false;
    struct kwin_crtenv_bank *b=s->bank;
    if (!wide && !b->narrow) {
        if (!encode(b) || !publish(s,ANSI)) return false;
        b->narrow=true;
    } else if (wide && !b->wide) {
        if (b->changed && !publish(s,WIDE)) return false;
        b->wide=true;
    }
    return true;
}
static bool read_arg(struct kwin_crtenv *s,u64 at,bool wide,bool put,u32 *len,u32 *key) {
    const u32 unit=wide?2u:1u,limit=put?BLOCK:FIELD_MAX+1;
    u16 *buf=s->bank->input;
    u8 bytes[256];
    u32 pos=0;
    *key=0;
    if (!at) return false;
    while (pos<limit) {
        u32 n=MIN((limit-pos)*unit,(u32)MIN(sizeof bytes,PG-(at&(PG-1))));
        if (wide) n=n==1?2:n&~1u;
        if (!kwin_vm_read(s->owner,bytes,at,n)) return false;
        for (u32 i=0;i<n;i+=unit) {
            const u16 ch=wide?kd16(bytes+i):kcrt_decode1252(bytes[i]);
            buf[pos]=ch;
            if (!ch) {
                *len=pos;
                if (!put) *key=pos;
                return true;
            }
            if (put && ch=='=' && !*key) {
                if (!pos) return false;
                *key=pos;
            } else if (!*key && (ch<32 || ch>126 || ch=='=' || pos>=FIELD_MAX)) {
                return false;
            }
            ++pos;
        }
        at+=n;
    }
    return false;
}
static bool envcall(struct kwin_crtenv *s,struct kwin_process *p,struct kwin_crtstrings *crt,
                    u32 op,u64 at,u64 *result) {
    struct kwin_crtenv_bank *b=s->bank;
    struct block *c=&b->current;
    const bool wide=op==KENV__wgetenv,put=op==KENV__putenv;
    u32 len,key;
    /* Read the argument before lazy publication. It can itself be
     * a pointer obtained from a previous environment query. */
    if (!read_arg(s,at,wide,put,&len,&key) || !start(s,p,wide)) return false;
    *result=0;
    if (!key) {
        if (!put) return true;
        *result=UINT32_MAX;
        return kwin_crtstrings_error(crt,p,22);
    }
    u32 first=0,next=0;
    bool found=false;
    for (u32 i=0;i<c->count;i++) {
        first=next;
        while (c->words[next]) ++next;
        ++next;
        if (match(c->words+first,b->input,key)) { found=true; break; }
    }
    if (!put) {
        const u64 base=wide?(b->changed?WIDE:INITIAL):ANSI;
        if (found) *result=base+PG+(first+key+1u)*(wide?2u:1u);
        return true;
    }
    const bool erase=key+1==len;
    if (!found && erase) return true;
    if (!found) first=next;
    const u32 record=erase?0:len+1;
    const u32 count=c->count+(u32)!found-(u32)erase;
    const u32 body=c->count?c->used-1u:0;
    const u32 new_body=body-(next-first)+record;
    if (count>VAR_MAX || new_body>=BLOCK) {
        *result=UINT32_MAX;
        return kwin_crtstrings_error(crt,p,12);
    }
    /* A narrow generation has been encoded successfully by start(); its
     * replacement record is also CP1252. No unrepresentable transition. */
    if (!kwin_vm_check(s->owner,BASE,KWIN_CRTENV_BYTES,RW)) return false;
    memmove(c->words+first+record,c->words+next,2u*(body-next));
    if (record) memcpy(c->words+first,b->input,2u*record);
    memset(c->words+new_body,0,2u*(BLOCK-new_body));
    c->used=count?new_body+1:2;
    c->count=count;
    b->changed=true;
    return encode(b) && publish(s,ANSI) && (!b->wide || publish(s,WIDE));
}

static bool random32(u32 *out) {
#if defined(__x86_64__) && !defined(KWIN_GUARD_DENY_RDRAND)
    u32 a,b,c,d;
    __asm__ volatile("cpuid":"=a"(a),"=b"(b),"=c"(c),"=d"(d):"a"(1),"c"(0));
    if (!(c&(1u<<30))) return false;
    for (u32 i=0;i<10;i++) {
        u32 value; u8 ok;
        __asm__ volatile("rdrand %0; setc %1":"=&r"(value),"=qm"(ok)::"cc");
        if (ok) { *out=value; return true; }
    }
#else
    (void)out;
#endif
    return false;
}
static u64 utc_now(void) {
    const u64 epoch=clock_epoch_at(time_us()/1000);
    const i64 bias=(i64)tz_offset_min*60;
    const u64 max=UINT64_C(32535215999);
    if ((bias>0 && epoch<(u64)bias) || (bias<0 && epoch>UINT64_MAX-(u64)(-bias)))
        return UINT64_MAX;
    const u64 now=bias>0?epoch-(u64)bias:epoch+(u64)(-bias);
    return now<=max?now:UINT64_MAX;
}
bool kwin_crtenv_call(struct kwin_crtenv *s,struct kwin_process *p,
                      struct kwin_crtstrings *crt,struct regs *r) {
    if (!s || !s->bank || !p || !s->owner || s->owner!=p->vm || !crt ||
        crt->owner!=p->vm || !crt->initial_locale || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    r->rax=0;
    switch (e->op) {
    case KENV__initialize_narrow_environment: return start(s,p,false);
    case KENV__initialize_wide_environment: return start(s,p,true);
    case KENV__get_initial_wide_environment:
        if (!start(s,p,true)) return false;
        r->rax=INITIAL; return true;
    case KENV___p__environ: r->rax=BASE; return true;
    case KENV_getenv: case KENV__wgetenv: case KENV__putenv:
        return envcall(s,p,crt,e->op,a[0],&r->rax);
    case KENV__set_app_type:
        if ((u32)a[0]>2) return false;
        s->app_type=(u32)a[0]; return true;
    case KENV__set_fmode:
        if ((u32)a[0]!=TEXT && (u32)a[0]!=BIN && (u32)a[0]!=WTEXT) return false;
        s->fmode=(u32)a[0]; return true;
    case KENV___p__commode: r->rax=KWIN_CRTENV_COMMODE; return true;
    case KENV_rand_s: {
        u32 x=0;
        if (!kwin_vm_check(p->vm,a[0],4,KWIN_VM_W)) return false;
        if (!random32(&x)) {
            if (!kwin_crtstrings_error(crt,p,12)) return false;
            r->rax=12;
        }
        return kwin_vm_write(p->vm,a[0],&x,4);
    }
    case KENV__time64:
        r->rax=utc_now();
        return !a[0] || kwin_vm_write(p->vm,a[0],&r->rax,8);
    default: return false;
    }
}
