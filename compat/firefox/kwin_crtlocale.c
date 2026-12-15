/* Microsoft Learn: /cpp/c-runtime-library/reference/localeconv,
 * /reference/configthreadlocale, /reference/setlocale-wsetlocale,
 * /pctype-func. Implement the initial C locale. Win32 ACP 1252 and en-US
 * profile preferences are separate from UCRT CP_ACP and invariant names. */
#include "kwin_crtlocale.h"
#include "kwin_crtbytes.h"
#define LOCALE "api-ms-win-crt-locale-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTLOCALE_APIS(DEF) };
#undef DEF
#define RW (KWIN_VM_R|KWIN_VM_W)
#define R KWIN_CRTLOCALE_RO
#define W KWIN_CRTLOCALE_RW
#define STRIDE 192u
#define C_NAME (R+48)
#define C_WNAME (R+52)
#define POINT (R+56)
#define EMPTY (POINT+2)
#define PCTYPE (R+64+128*2)
#define C_ENABLED 1u
#define C_DISABLED 2u
/* LOCALE.H x64 ABI: ten char* pointers, eight one-byte values,
 * eight wchar_t* pointers (no wide grouping, or wide mon_grouping). */
struct lconv64 { u64 narrow[10]; u8 numeric[8]; u64 wide[8]; };
_Static_assert(sizeof(struct lconv64)==152 && sizeof(struct lconv64)<=STRIDE,"Win64 lconv");
_Static_assert(W+STRIDE*KWIN_CRT_THREADS<=0x4e200000,"private locale cells");
struct local_state { u64 teb; u32 tid,mode; };
struct kwin_crtlocale_bank {
    struct local_state thread[KWIN_CRT_THREADS];
    u32 lock,depth;
    /* Only the first 832 bytes are initially needed to seed a private
     * read-only VM page. Its contents contain no kernel addresses. */
    u8 ro[64];
    u16 classes[128+256];
};
static u16 classify(u32 c) {
    if (c<32 || c==127) return c>=9 && c<=13?0x28:0x20;
    if (c==' ') return 0x48;
    if (c>127) return 0;
    if (c>='0' && c<='9') return 0x84;
    if (c>='A' && c<='Z') return c<='F'?0x81:1;
    if (c>='a' && c<='z') return c<='f'?0x82:2;
    return 0x10;
}
bool kwin_crtlocale_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_crtlocale_import(const struct kwin_crtlocale *s,const char *dll,const char *name,u16 ordinal) {
    return s && s->bank?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}
bool kwin_crtlocale_enable(struct kwin_crtlocale *s,kwin_vm *vm) {
    if (!s || s->owner || s->bank || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    struct kwin_crtlocale_bank *b=kmalloc_try(sizeof *b);
    if (!b) return false;
    memset(b,0,sizeof *b);
    b->ro[C_NAME-R]=b->ro[C_WNAME-R]='C'; b->ro[POINT-R]='.';
    for (u32 c=0;c<256;c++) b->classes[c+128]=classify(c);
    /* Seed from an explicitly sized, contiguous object representation. */
    const u8 *seed=(const u8 *)b+offsetof(struct kwin_crtlocale_bank,ro);
    _Static_assert(offsetof(struct kwin_crtlocale_bank,classes)==
                   offsetof(struct kwin_crtlocale_bank,ro)+64,"classification alignment");
    if (!kwin_vm_map(vm,R,KWIN_VM_PAGE_SIZE,KWIN_VM_R,seed,sizeof b->ro+sizeof b->classes) ||
        !kwin_vm_map(vm,W,STRIDE*KWIN_CRT_THREADS,RW,NULL,0)) {
        kfree(b); return false; /* caller discards the incomplete VM */
    }
    *s=(struct kwin_crtlocale){.owner=vm,.bank=b};
    return true;
}
void kwin_crtlocale_release(struct kwin_crtlocale *s) {
    if (!s) return;
    if (s->bank) { memset(s->bank,0,sizeof *s->bank); kfree(s->bank); }
    *s=(struct kwin_crtlocale){0};
}
static bool slotof(struct kwin_crtlocale *s,const struct kwin_process *p,u32 *slot,bool create) {
    const u32 tid=p->active?p->active->tid:p->tid;
    const u64 teb=p->active?p->active->teb:p->layout.teb;
    if (!tid || !kwin_vm_check(p->vm,teb,0x6c,RW)) return false;
    struct kwin_crtlocale_bank *b=s->bank;
    *slot=KWIN_CRT_THREADS;
    for (u32 i=0;i<KWIN_CRT_THREADS;i++) {
        const struct local_state *t=&b->thread[i];
        if (!t->tid) {
            if (create && *slot==KWIN_CRT_THREADS) *slot=i;
        } else if (t->teb==teb || t->tid==tid) {
            if (t->teb!=teb || t->tid!=tid) return false;
            *slot=i; return true;
        }
    }
    if (!create) return true;
    if (*slot==KWIN_CRT_THREADS) return false;
    b->thread[*slot]=(struct local_state){teb,tid,C_DISABLED}; return true;
}
bool kwin_crtlocale_drop_thread(struct kwin_crtlocale *s,const struct kwin_process *p) {
    u32 slot;
    if (!s || !s->bank || !s->owner || !p || s->owner!=p->vm || !kwin_process_ready(p) ||
        !slotof(s,p,&slot,false)) return false;
    if (slot==KWIN_CRT_THREADS) return true;
    if (s->bank->lock==slot+1) return false;
    const struct lconv64 empty={0};
    if (!kwin_vm_write(p->vm,W+slot*STRIDE,&empty,sizeof empty)) return false;
    s->bank->thread[slot]=(struct local_state){0}; return true;
}
static bool publish(kwin_vm *vm,u32 slot) {
    struct lconv64 l={0};
    l.narrow[0]=l.wide[0]=POINT;
    for (u32 i=1;i<ARRAY_LEN(l.narrow);i++) l.narrow[i]=EMPTY;
    for (u32 i=1;i<ARRAY_LEN(l.wide);i++) l.wide[i]=EMPTY;
    memset(l.numeric,127,sizeof l.numeric);
    return kwin_vm_write(vm,W+slot*STRIDE,&l,sizeof l);
}
static bool set(kwin_vm *vm,u32 slot,u32 cat,u64 src,bool wide,u64 *result) {
    if (cat>5) return false; /* invalid parameter handler not modeled */
    if (src) {
        const u32 unit=wide?2u:1u;
        bool initial=true,done=false;
        for (u32 j=0;j<256;j++) {
            u16 c=0;
            if (src>UINT64_MAX-j*unit || !kwin_vm_read(vm,&c,src+j*unit,unit)) return false;
            if (!c) { done=true; initial=initial && j==1; break; }
            initial=initial && !j && c=='C';
        }
        if (!done) return false;
        /* A supported API reporting an unavailable locale returns NULL.
         * Never imply en-US, UTF-8 or a user default was installed. */
        if (!initial) { *result=0; return true; }
        if ((!cat || cat==3 || cat==4) && !publish(vm,slot)) return false;
    }
    *result=wide?C_WNAME:C_NAME;
    return true;
}
bool kwin_crtlocale_call(struct kwin_crtlocale *s,struct kwin_process *p,
                         struct kwin_crtstrings *crt,struct regs *r) {
    if (!s || !s->bank || !p || !s->owner || s->owner!=p->vm || !crt ||
        crt->owner!=p->vm || !crt->initial_locale || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12]; u32 slot;
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a) ||
        !slotof(s,p,&slot,true)) return false;
    struct kwin_crtlocale_bank *b=s->bank;
    struct local_state *t=&b->thread[slot];
    r->rax=0;
    switch (e->op) {
    case KLOC__configthreadlocale:
        if ((u32)a[0]>2) return false;
        r->rax=t->mode; if ((u32)a[0]) t->mode=(u32)a[0]; return true;
    case KLOC__lock_locales:
        if ((b->lock && b->lock!=slot+1) || b->depth==UINT32_MAX) return false;
        b->lock=slot+1; ++b->depth; return true;
    case KLOC__unlock_locales:
        if (!b->depth || b->lock!=slot+1) return false;
        if (!--b->depth) b->lock=0;
        return true;
    case KLOC_setlocale: case KLOC__wsetlocale:
        if (b->lock && b->lock!=slot+1) return false;
        return set(p->vm,slot,(u32)a[0],a[1],e->op==KLOC__wsetlocale,&r->rax);
    case KLOC_localeconv:
        if (b->lock && b->lock!=slot+1) return false;
        r->rax=W+slot*STRIDE;
        return publish(p->vm,slot);
    case KLOC____lc_locale_name_func: r->rax=R; return true;
    case KLOC____lc_codepage_func: case KLOC____lc_collate_cp_func:
        r->rax=0; return true; /* CP_ACP sentinel of the initial C locale */
    case KLOC____mb_cur_max_func: r->rax=1; return true;
    case KLOC___pctype_func: r->rax=PCTYPE; return true;
    default: return false;
    }
}
