/* Exact delayed-import policy, separate from the Mozilla ordinary admission
 * checks. It is not a loader, does not call into a PE, and never modifies a
 * single guest image byte. Default compiler helpers own their own resolution.
 * Only the WINMM pair has active providers in this profile. */
#include "kwin_ff_delay.h"
#include "kwin_ff_winmm.h"
#include "../delay/kwin_delay.h"
#include "../dll/kwin_bytes.h"
#include <bearssl_hash.h>
#define MBASE UINT64_C(0x180000000)
#define MRAW 736384u
#define MSIZE 0xb9000u
#define RO KWIN_VM_R
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
static const char winmm_path[]="C:\\Windows\\System32\\winmm.dll";
static const struct descriptor {
    const char *dll; u32 name,handle,iat,lookup,first,count;
} tables[]={
    {"dbghelp.dll",0xa291e,0xae300,0xae330,0xa2608,0,7},
    {"OLEAUT32.dll",0xa292a,0xae308,0xae370,0xa2648,7,1},
    {"ole32.dll",0xa2937,0xae310,0xae380,0xa2658,8,4},
    {"CRYPT32.dll",0xa2941,0xae318,0xae3a8,0xa2680,12,11},
    {"USER32.dll",0xa294d,0xae320,0xae408,0xa26e0,23,2},
    {"WINMM.dll",0xa2958,0xae328,0xae420,0xa26f8,25,2}
};
static const struct slot {const char *name; u32 rva,helper,ordinal;} slots[]={
    {"EnumerateLoadedModules64",0xa2710,0x92d26,0},
    {"SymFromAddr",0xa272c,0x92d32,0},
    {"SymGetLineFromAddr64",0xa273a,0x92d3e,0},
    {"SymGetModuleInfo64",0xa2752,0x92d4a,0},
    {"SymInitializeW",0xa2768,0x92d56,0},
    {"SymLoadModule64",0xa277a,0x92d62,0},
    {"SymSetOptions",0xa278c,0x92d6e,0},
    {NULL,0,0x92df1,327},
    {"CoCreateInstance",0xa279c,0x92e74,0},
    {"CoInitializeEx",0xa27b0,0x92e80,0},
    {"CoInitializeSecurity",0xa27c2,0x92e8c,0},
    {"CoUninitialize",0xa27da,0x92e98,0},
    {"CertCloseStore",0xa27ec,0x92f1b,0},
    {"CertFindCertificateInStore",0xa27fe,0x92f27,0},
    {"CertFreeCertificateContext",0xa281c,0x92f33,0},
    {"CertGetNameStringW",0xa283a,0x92f3f,0},
    {"CertOpenStore",0xa2850,0x92f4b,0},
    {"CryptBinaryToStringW",0xa2860,0x92f57,0},
    {"CryptMsgClose",0xa2878,0x92f63,0},
    {"CryptMsgGetParam",0xa2888,0x92f6f,0},
    {"CryptMsgOpenToDecode",0xa289c,0x92f7b,0},
    {"CryptMsgUpdate",0xa28b4,0x92f87,0},
    {"CryptQueryObject",0xa28c6,0x92f93,0},
    {"DefWindowProcW",0xa28da,0x93016,0},
    {"PeekMessageW",0xa28ec,0x93022,0},
    {"timeBeginPeriod",0xa28fc,0x930a5,0},
    {"timeEndPeriod",0xa290e,0x930b1,0},
};
_Static_assert(ARRAY_LEN(tables)==6 && ARRAY_LEN(slots)==27, "release delay manifest");
enum { WIN=5, WIN_FIRST=25, HANDLE=0xae328, IAT=0xae420 };
/* Identity check here does not replace the outer, authenticated source gate. */
static bool digest(const u8 *ptr,size_t n,const char *expected) {
    static const char digits[]="0123456789abcdef";
    br_sha256_context h;
    u8 sum[32];
    br_sha256_init(&h);
    br_sha256_update(&h,ptr,n);
    br_sha256_out(&h,sum);
    for (u32 j=0;j<sizeof sum;++j)
        if (digits[sum[j]>>4]!=expected[2*j] || digits[sum[j]&15]!=expected[2*j+1])
            return false;
    return true;
}
static bool manifest(const struct kwin_ff_pair_input *in,struct kwin_delay_plan *d) {
    struct kwin_pe_plan verify;
    if (!in || !in->source || !in->image || !in->plan || in->bytes!=MRAW || in->length!=MSIZE ||
        !digest(in->source,MRAW,"b70e0997bd8e7ea3e5caf90c84e33c07272e1ee11dba21ab16b596111019b2c4") ||
        !digest(in->image,MSIZE,"3f3b8f05c88c7ca0daf3feab953266ac9309ccdc7d982792d82875e97ec7418b") ||
        kwin_pe_parse(in->source,MRAW,&verify)!=KWIN_PE_OK ||
        memcmp(in->plan,&verify,sizeof verify) || verify.image_base!=MBASE ||
        verify.image_size!=MSIZE || verify.entry_rva!=0x53640 ||
        kwin_delay_inspect(&verify,in->image,MSIZE,MBASE,d)!=KWIN_DELAY_OK ||
        d->tables!=ARRAY_LEN(tables) || d->slots!=ARRAY_LEN(slots) || d->ordinals!=1)
        return false;
    for (u32 i=0;i<d->tables;++i) {
        const struct descriptor *want=tables+i;
        const struct kwin_delay_table *t=d->table+i;
        if (t->dll!=want->name || t->handle!=want->handle || t->iat!=want->iat ||
            t->lookup!=want->lookup || t->first!=want->first || t->count!=want->count ||
            strcmp((const char *)in->image+t->dll,want->dll)) return false;
    }
    for (u32 j=0;j<d->slots;++j) {
        const struct slot *want=slots+j;
        const struct kwin_delay_slot *a=d->slot+j;
        if (a->initial!=want->helper || a->ordinal!=want->ordinal || a->hint ||
            (want->name?(a->name!=want->rva+2 || strcmp((const char *)in->image+a->name,want->name)):
                (a->name || !a->ordinal))) return false;
    }
    return true;
}
static bool ordinary(const struct kwin_dll_registry *g) {
    if (!g || g->failed || !g->builtin || g->count<7) return false;
    const struct kwin_dll_module *m=g->modules+5,*nt=m+1;
    return m->kind==KWIN_DLL_PRIVATE && !strcmp(m->name,"mozglue.dll") &&
        m->base==MBASE && m->image_size==MSIZE && m->plan && m->image &&
        m->plan->image_base==MBASE && m->plan->image_size==MSIZE &&
        nt->kind==KWIN_DLL_BUILTIN && !strcmp(nt->name,"ntdll.dll");
}
static bool readonly(const kwin_vm *vm,u64 va,u32 n,u32 rights) {
    return kwin_vm_check(vm,va,n,rights) && !kwin_vm_check(vm,va,n,KWIN_VM_W) &&
        (rights==RX || !kwin_vm_check(vm,va,n,KWIN_VM_X));
}
bool kwin_ff_delay_prepare(struct kwin_ff_delay *s,kwin_vm *vm,
        struct kwin_dll_registry *reg,const struct kwin_ff_pair_input *in) {
    if (!s || s->owner || s->registry || s->clock || s->immutable || s->grants ||
        s->calls[0] || s->calls[1] || !vm || kwin_vm_cr3(vm) ||
        !ordinary(reg) || reg->count!=7 || reg->linked ||
        !kcrt_exact(vm,KFD_BEGIN) || !kcrt_exact(vm,KFD_END)) return false;
    struct kwin_delay_plan *d=kmalloc_try(sizeof *d);
    if (!d) return false;
    bool ok=manifest(in,d);
    kfree(d);
    if (!ok) return false;
    const struct kwin_dll_module *m=reg->modules+5;
    if (memcmp(m->plan,in->plan,sizeof *m->plan) ||
        memcmp(m->image+0xa2528,in->image+0xa2528,0x43a) ||
        memcmp(m->image+0x92d26,in->image+0x92d26,0x40e) ||
        memcmp(m->image+0xae300,in->image+0xae300,0x138)) return false;
    struct kwin_ff_delay_clock *c=kmalloc_try(sizeof *c);
    if (!c) return false;
    memset(c,0,sizeof *c);
    c->owner=vm;
    c->resolution=KFFD_DEFAULT;
    if (!kwin_vm_map(vm,KFD_WINMM,4096,RO,winmm_path,sizeof winmm_path) ||
        kwin_dll_builtin(reg,winmm_path,KFD_WINMM,4096)!=KWIN_DLL_OK) {
        kfree(c);
        return false;
    }
    *s=(struct kwin_ff_delay){.owner=vm,.registry=reg,.clock=c,.immutable=in->image};
    return true;
}
void kwin_ff_delay_release(struct kwin_ff_delay *s) {
    if (!s) return;
    if (s->clock) kfree(s->clock);
    memset(s,0,sizeof *s);
}
static bool healthy(const struct kwin_ff_delay *s) {
    if (!s || !s->owner || !s->clock || s->clock->owner!=s->owner ||
        !s->immutable || !ordinary(s->registry) || s->registry->count!=8 ||
        !s->registry->linked || !kwin_vm_cr3(s->owner) || (s->grants&~3u)) return false;
    const struct kwin_dll_module *m=s->registry->modules+7;
    char tag[sizeof winmm_path];
    return m->kind==KWIN_DLL_BUILTIN && !strcmp(m->name,"winmm.dll") &&
        !strcmp(m->path,winmm_path) && m->base==KFD_WINMM && m->image_size==4096 &&
        readonly(s->owner,KFD_WINMM,4096,RO) &&
        kwin_vm_read(s->owner,tag,KFD_WINMM,sizeof tag) && !memcmp(tag,winmm_path,sizeof tag) &&
        kcrt_exact(s->owner,KFD_BEGIN) && kcrt_exact(s->owner,KFD_END);
}
static bool same(const struct kwin_ff_delay *s,u32 off,u32 n,u32 rights) {
    /* Never test a multi-page span for lack of write access using the
     * all-pages check alone: one RO page could mask another writable page. */
    u8 tmp[128];
    while (n) {
        u32 k=4096-(off&4095u);
        if (k>n) k=n;
        if (k>sizeof tmp) k=sizeof tmp;
        if (!readonly(s->owner,MBASE+off,k,rights) ||
            !kwin_vm_read(s->owner,tmp,MBASE+off,k) ||
            memcmp(tmp,s->immutable+off,k)) return false;
        n-=k;
        off+=k;
    }
    return true;
}
bool kwin_ff_delay_validate(const struct kwin_ff_delay *s) {
    if (!healthy(s) || !same(s,0xa2528,0x43a,RO) || !same(s,0x92d26,0x40e,RX))
        return false;
    /* Six module handles + 27 cells + six null terminators in one RW/NX page. */
    u8 tmp[0x138];
    if (!kwin_vm_check(s->owner,MBASE+0xae300,sizeof tmp,RW) ||
        kwin_vm_check(s->owner,MBASE+0xae300,sizeof tmp,KWIN_VM_X) ||
        !kwin_vm_read(s->owner,tmp,MBASE+0xae300,sizeof tmp)) return false;
    for (u32 i=0;i<ARRAY_LEN(tables);++i) {
        const struct descriptor *t=tables+i;
        const u64 h=kd64(tmp+(t->handle-0xae300));
        if (h && (i!=WIN || h!=KFD_WINMM || !s->registry->modules[7].refs)) return false;
        if (i==WIN && s->grants && !h) return false;
        const u8 *iat=tmp+(t->iat-0xae300);
        if (kd64(iat+8*t->count)) return false;
        for (u32 j=0;j<t->count;++j) {
            u64 got=kd64(iat+8*j);
            if (got==MBASE+slots[t->first+j].helper) continue;
            if (i!=WIN || !h || !(s->grants&(1u<<j)) ||
                got!=kwin_invoke_address(KFD_BEGIN+j)) return false;
        }
    }
    return true;
}
u64 kwin_ff_delay_service(void *ctx,const char *dll,const char *name,u16 ordinal) {
    const struct kwin_ff_delay *s=ctx;
    if (!healthy(s) || !dll || !name || ordinal || strcmp(dll,"winmm.dll") ||
        !s->registry->modules[7].refs) return 0;
    for (u32 j=0;j<2;++j) if (!strcmp(name,slots[WIN_FIRST+j].name))
        return kwin_ff_winmm_import(s->clock,dll,name,0);
    return 0;
}
static bool cell(const struct kwin_ff_delay *s,u32 off,u64 want) {
    u64 v;
    return kwin_vm_read(s->owner,&v,MBASE+off,sizeof v) && v==want;
}
bool kwin_ff_delay_observe(struct kwin_ff_delay *s,u64 op,u64 module,u64 symbol,u64 result) {
    if (!healthy(s)) return false;
    if (op!=0x242 || module!=KFD_WINMM || !result) return true;
    if (!kwin_ff_delay_validate(s) || !cell(s,HANDLE,KFD_WINMM)) return false;
    /* Only the original IMAGE_IMPORT_BY_NAME string earns a delay grant.
     * Ordinary GetProcAddress with a different spelling or arbitrary address
     * cannot enroll a new target for this restricted candidate. */
    for (u32 j=0;j<2;++j) {
        const struct slot *a=slots+WIN_FIRST+j;
        if (symbol!=MBASE+a->rva+2) continue;
        if (result!=kwin_ff_delay_service(s,"winmm.dll",a->name,0) ||
            !cell(s,IAT+8*j,MBASE+a->helper)) return false;
        s->grants|=1u<<j;
        return true;
    }
    return false;
}
bool kwin_ff_delay_permits(const struct kwin_ff_delay *s,u64 op) {
    if ((op!=KFD_BEGIN && op!=KFD_END) || !kwin_ff_delay_validate(s)) return false;
    const u32 j=(u32)op-KFD_BEGIN;
    return (s->grants&(1u<<j)) && cell(s,HANDLE,KFD_WINMM) &&
        cell(s,IAT+8*j,kwin_invoke_address((u32)op));
}
bool kwin_ff_delay_call(struct kwin_ff_delay *s,struct kwin_process *p,struct regs *r) {
    if (!r || !kwin_ff_delay_permits(s,r->rax)) return false;
    const u32 j=(u32)r->rax-KFD_BEGIN;
    if (!kwin_ff_winmm_call(s->clock,p,r)) return false;
    if (s->calls[j]!=UINT32_MAX) ++s->calls[j];
    return true;
}
