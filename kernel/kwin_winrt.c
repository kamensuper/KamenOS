/* Fast-pass HSTRING and the primary COM apartment for an empty class
 * catalogue. No execution of host COM, DLL registration, implicit apartment
 * creation, fake interface or guest-supplied dispatch. Reference strings
 * remain caller-owned; the guest must keep the header and source immutable.
 * https://learn.microsoft.com/windows/win32/api/winstring/nf-winstring-windowscreatestringreference
 * https://learn.microsoft.com/windows/win32/api/roapi/nf-roapi-rogetactivationfactory
 * https://learn.microsoft.com/windows/win32/api/combaseapi/nf-combaseapi-coinitializeex */
#include "kwin_winrt.h"
#include "kwin_primary.h"
#define E_POINTER           0x80004003u
#define E_INVALIDARG        0x80070057u
#define E_OUTOFMEMORY       0x8007000eu
#define RPC_E_CHANGED_MODE  0x80010106u
#define REGDB_E_CLASSNOTREG 0x80040154u
#define CO_E_NOTINITIALIZED 0x800401f0u
enum { REF_FLAG=1, WORD_LIMIT=65535, STA=2, NO_DDE=4, SPEED=8 };
/* Win64 HSTRING_HEADER is opaque and must remain in guest memory. The
 * reserved word detects accidental changes to borrowed input, not a proof
 * of authenticity. Every pointer and range is checked anew on consumption. */
struct ref { u32 flags,length; u64 checksum,data; };
_Static_assert(sizeof(struct ref)==24 && offsetof(struct ref,data)==16,"Win64 HSTRING_HEADER");
struct entry { const char *dll,*name; u32 op,argc; };
#define KWR_ITEM(dll,name,id,nargs) {dll,#name,id,nargs},
static const struct entry methods[]={ KWIN_WINRT_APIS(KWR_ITEM) };
#undef KWR_ITEM
static const struct entry *method(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(methods);j++) if (op==methods[j].op) return methods+j;
    return NULL;
}
bool kwin_winrt_op(u64 op) { return method(op)!=NULL; }
bool kwin_winrt_enable(struct kwin_winrt *s,kwin_vm *vm) {
    if (!s || s->owner || s->count || s->process || s->tid || s->model ||
        !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(methods);j++) {
        const u32 op=methods[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 bytes[KWIN_THUNK_LEN];
        if (!va || !kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_W) ||
            !kwin_vm_read(vm,bytes,va,sizeof bytes) ||
            memcmp(bytes,expected,sizeof bytes)) return false;
    }
    *s=(struct kwin_winrt){.owner=vm};
    return true;
}
void kwin_winrt_release(struct kwin_winrt *s) {
    if (s) *s=(struct kwin_winrt){0};
}
u64 kwin_winrt_import(const struct kwin_winrt *s,const char *dll,const char *name,u16 ordinal) {
    if (!s || !s->owner || !dll || !name || ordinal) return 0;
    for (u32 j=0;j<ARRAY_LEN(methods);j++)
        if (!strcmp(dll,methods[j].dll) && !strcmp(name,methods[j].name))
            return kwin_invoke_address(methods[j].op);
    return 0;
}
/* Read the counted contents and required trailing null; embedded nulls
 * are legal string data, but cannot identify an activation class. */
static u32 inspect(const kwin_vm *vm,u64 header,u64 src,u32 len,bool for_class,u64 *sum) {
    if (!src) return E_POINTER;
    if (len>WORD_LIMIT) return E_OUTOFMEMORY;
    if (!kwin_vm_check(vm,src,2u*(len+1u),KWIN_VM_R)) return E_POINTER;
    u64 digest=UINT64_C(14695981039346656037)^header^src^len;
    for (u32 i=0;i<=len;) {
        u16 chunk[64];
        const u32 take=MIN((u32)ARRAY_LEN(chunk),len+1u-i);
        if (!kwin_vm_read(vm,chunk,src+i*2u,take*2u)) return E_POINTER;
        for (u32 j=0;j<take;j++,i++) {
            if (i==len ? chunk[j]!=0 : for_class && !chunk[j]) return E_INVALIDARG;
            digest=(digest^chunk[j])*UINT64_C(1099511628211);
        }
    }
    *sum=digest;
    return 0;
}
static u32 reference(kwin_vm *vm,const u64 *a) {
    const u64 src=a[0],header=a[2],out=a[3];
    const u32 len=(u32)a[1];
    const u64 bytes=2u*((u64)len+1u);
    u64 result=0;
    if (!out) return E_INVALIDARG;
    if (!kwin_vm_check(vm,out,8,KWIN_VM_W)) return E_POINTER;
    /* Never invalidate the source or produce a self-referential header.
     * Reject even disjoint virtual addresses that alias the same frames. */
    if ((header && kwin_vm_overlap(vm,header,sizeof(struct ref),out,8)) ||
        (src && len<=WORD_LIMIT && kwin_vm_check(vm,src,bytes,KWIN_VM_R) &&
         kwin_vm_overlap(vm,src,bytes,out,8))) return E_INVALIDARG;
    u32 hr=0;
    if (!header) hr=E_INVALIDARG;
    else if (!kwin_vm_check(vm,header,sizeof(struct ref),KWIN_VM_R|KWIN_VM_W)) hr=E_POINTER;
    else if (src || len) {
        struct ref h={.flags=REF_FLAG,.length=len,.data=src};
        hr=inspect(vm,header,src,len,false,&h.checksum);
        if (!hr && kwin_vm_overlap(vm,header,sizeof h,src,bytes)) hr=E_INVALIDARG;
        if (!hr && len) {
            if (!kwin_vm_write(vm,header,&h,sizeof h)) return E_POINTER;
            result=header;
        }
    }
    if (!kwin_vm_write(vm,out,&result,8)) return E_POINTER;
    return hr;
}
static u32 factory(struct kwin_winrt *s,const u64 *a) {
    const u64 header=a[0],iid=a[1],out=a[2],nil=0;
    kwin_vm *vm=s->owner;
    if (!iid || !out) return E_INVALIDARG;
    if (!kwin_vm_check(vm,out,8,KWIN_VM_W) || !kwin_vm_check(vm,iid,16,KWIN_VM_R))
        return E_POINTER;
    if (kwin_vm_overlap(vm,iid,16,out,8)) return E_INVALIDARG;
    struct ref h;
    u32 hr=0;
    if (!header) hr=E_INVALIDARG;
    else if (!kwin_vm_read(vm,&h,header,sizeof h)) hr=E_POINTER;
    else {
        if (kwin_vm_overlap(vm,header,sizeof h,out,8)) return E_INVALIDARG;
        if (h.flags!=REF_FLAG || !h.length || h.length>WORD_LIMIT) hr=E_INVALIDARG;
        else {
            const u64 bytes=2u*(h.length+1u);
            u64 sum=0;
            if (kwin_vm_check(vm,h.data,bytes,KWIN_VM_R) &&
                kwin_vm_overlap(vm,h.data,bytes,out,8)) return E_INVALIDARG;
            hr=inspect(vm,header,h.data,h.length,true,&sum);
            if (!hr && (sum!=h.checksum || kwin_vm_overlap(vm,h.data,bytes,header,sizeof h)))
                hr=E_INVALIDARG;
        }
    }
    if (!kwin_vm_write(vm,out,&nil,8)) return E_POINTER;
    if (hr) return hr;
    /* The guest has no implicit MTA and no installed activation classes.
     * Resolve against that real empty set, never hand out an interface. */
    return s->count ? REGDB_E_CLASSNOTREG : CO_E_NOTINITIALIZED;
}
static u32 apartment(struct kwin_winrt *s,const struct kwin_process *p,u64 reserved,u32 flags) {
    if (reserved || (flags&~(u32)(STA|NO_DDE|SPEED))) return E_INVALIDARG;
    const u32 model=flags&STA;
    if (s->count && s->model!=model) return RPC_E_CHANGED_MODE;
    if (s->count==UINT32_MAX) return E_OUTOFMEMORY;
    s->process=p;
    s->tid=p->tid;
    s->model=model;
    return s->count++ ? 1u : 0u; /* S_FALSE still needs CoUninitialize */
}
bool kwin_winrt_call(struct kwin_winrt *s,struct kwin_process *p,struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !kwin_primary_lane(p,r) || (s->count && (s->process!=p || s->tid!=p->tid)) ||
        !r || (r->cs&3)!=3) return false;
    const struct entry *e=method(r->rax);
    u64 a[12];
    if (!e || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    switch (e->op) {
    case KWR_WindowsCreateStringReference: r->rax=reference(s->owner,a); break;
    case KWR_RoGetActivationFactory: r->rax=factory(s,a); break;
    case KWR_CoInitialize: r->rax=apartment(s,p,a[0],STA); break;
    case KWR_CoInitializeEx: r->rax=apartment(s,p,a[0],(u32)a[1]); break;
    case KWR_CoUninitialize:
        if (s->count && !--s->count) { s->tid=0; s->process=NULL; s->model=0; }
        r->rax=0;
        break;
    default: return false;
    }
    return true; /* HRESULT only. Do not overwrite the caller's LastError. */
}
