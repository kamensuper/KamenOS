#include "kwin_ff_pair.h"
#include "kwin_crt_exports.h"
#include "kwin_crt_guard.h"
#include "../dll/kwin_bytes.h"
#include <bearssl_hash.h>

/* Descriptor order, slot order, target type. Only the exact five signed
 * import-jump thunks are allowed to call the other DLL directly; none of
 * these identities promotes a suppressed or pending general CFG target. */
struct table { const char *dll; u32 rva,count; };
static const struct table desc[]={
    {"api-ms-win-crt-runtime-l1-1-0.dll",0x50d8,2},
    {"api-ms-win-crt-heap-l1-1-0.dll",0x50b8,3},
    {"api-ms-win-crt-string-l1-1-0.dll",0x50f0,1},
    {"vcruntime140.dll",0x5088,5},
    {"kernel32.dll",0x5000,16}
};
struct need { const char *name; u32 selector,rva,stub; u16 ordinal; u8 gfid; };
#define SERVICE(n,id) {#n,id,0,0,0,0}
#define EXPORT(n,va,stub,ord,flags) {#n,0,va,stub,ord,flags}
static const struct need needs[]={
    SERVICE(terminate,0x252),SERVICE(abort,0x253),
    SERVICE(malloc,0x3b2),SERVICE(calloc,0x3b3),SERVICE(free,0x3b5),
    SERVICE(strcpy_s,0x3ad),
    EXPORT(memcpy,0x1f020,0x4cd0,61,0),
    EXPORT(__processing_throw,0x1220,0x4cbd,32,2),
    EXPORT(__C_specific_handler,0x1a920,0x4cab,9,1),
    EXPORT(memmove,0x1db00,0x4cb1,62,2),
    EXPORT(__current_exception,0x11e0,0x4cb7,28,2),
    SERVICE(RaiseException,0x3cf),SERVICE(GetSystemTimeAsFileTime,0x304),
    SERVICE(GetCurrentThreadId,0x201),SERVICE(GetCurrentProcessId,0x200),
    SERVICE(QueryPerformanceCounter,0x300),SERVICE(RtlUnwindEx,0x3cd),
    SERVICE(FlsFree,0x2c2),SERVICE(FlsSetValue,0x2c4),SERVICE(FlsGetValue,0x2c3),
    SERVICE(FlsAlloc,0x2c1),SERVICE(SetLastError,0x205),SERVICE(GetLastError,0x204),
    SERVICE(DeleteCriticalSection,0x3df),SERVICE(InitializeCriticalSectionEx,0x3db),
    SERVICE(EncodePointer,0x2ae),SERVICE(RtlPcToFileHeader,0x2ad)
};
#undef SERVICE
#undef EXPORT
_Static_assert(ARRAY_LEN(needs)==KFP_COUNT,"review second DLL imports");
static bool digest(const u8 *data,size_t n,const char *expected) {
    br_sha256_context h;
    u8 sum[32];
    static const char hex[]="0123456789abcdef";
    br_sha256_init(&h);
    br_sha256_update(&h,data,n);
    br_sha256_out(&h,sum);
    for (u32 j=0;j<32;++j)
        if (hex[sum[j]>>4]!=expected[2*j] || hex[sum[j]&15]!=expected[2*j+1]) return false;
    return true;
}
static bool second_image(const struct kwin_ff_pair_input *in) {
    struct kwin_pe_plan parsed;
    struct kwin_crt_guard g;
    return digest(in->source,in->bytes,"a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e") &&
        digest(in->image,in->length,"ec8fa0c1caaf0f8dc84ccc906c6a8dcc3401a86376765e0b0529563171de9fb3") &&
        kwin_pe_parse(in->source,in->bytes,&parsed)==KWIN_PE_OK &&
        !memcmp(&parsed,in->plan,sizeof parsed) && parsed.image_size==KFP_SIZE &&
        parsed.entry_rva==0x44a0 && parsed.section_count==6 &&
        parsed.image_base==UINT64_C(0x180000000) &&
        parsed.iat_rva==0x5000 && parsed.iat_size==256 &&
        parsed.reloc_rva==0xb000 && parsed.reloc_size==312 &&
        kwin_crt_inspect(in->plan,in->image,in->length,KFP_BASE,&g)==KWIN_CRT_PROTECTION_REQUIRED &&
        g.guard_flags==0x10417500u && !g.override_count && g.eh_count==6 &&
        g.gfids_count==14 && !g.taken_iat_count &&
        !kwin_crt_conflicts(&g,parsed.iat_rva,parsed.iat_size);
}
static bool fixups(const struct kwin_ff_pair_input *in,struct kwin_ff_pair *proof) {
    const struct kwin_pe_plan *p=in->plan;
    static const u32 page[]={0x5000,0x6000,0x8000},count[]={126,13,3};
    u32 pos=p->reloc_rva;
    for (u32 i=0;i<3;++i) {
        const struct kwin_pe_section *s=p->sections+(i<2?1:2);
        const u8 *b=in->image+pos;
        u32 n=count[i],length=8+2*((n+1)&~1u);
        if (kd32(b)!=page[i] || kd32(b+4)!=length || (s->flags&KWIN_PE_X) ||
            !kdspan(s->file_offset,s->file_size,KFP_RAW)) return false;
        u32 prior=0;
        for (u32 j=0;j<n;++j) {
            u16 slot=kd16(b+8+2*j);
            u32 at=page[i]+(slot&0xfffu);
            if ((slot>>12)!=10 || (at&7) || at<=prior || at<s->rva ||
                !kdspan(at-s->rva,8,s->file_size) ||
                kdintersects(at,8,p->iat_rva,p->iat_size)) return false;
            u64 before=kd64(in->source+s->file_offset+(at-s->rva));
            if (before<p->image_base || before-p->image_base>=KFP_SIZE ||
                kd64(in->image+at)!=KFP_BASE+(before-p->image_base)) return false;
            prior=at;
            ++proof->fixups;
        }
        if ((n&1) && kd16(b+8+2*n)) return false;
        pos+=length;
    }
    return pos==p->reloc_rva+p->reloc_size && proof->fixups==142;
}
struct span { const void *at; size_t n; };
static bool disjoint(const struct kwin_ff_pair_input *in,struct kwin_link_workspace *ws,
                     struct kwin_ff_pair *out,u8 *first,u8 *second) {
    if (!in || !ws || !out || in[0].bytes!=KFR_RAW || in[0].length!=KFR_SIZE ||
        in[1].bytes!=KFP_RAW || in[1].length!=KFP_SIZE) return false;
    const struct span a[]={
        {in,sizeof(*in)*2},{in[0].source,KFR_RAW},{in[1].source,KFP_RAW},
        {in[0].image,KFR_SIZE},{in[1].image,KFP_SIZE},
        {in[0].plan,sizeof(*in[0].plan)},{in[1].plan,sizeof(*in[1].plan)},
        {ws,sizeof(*ws)},{out,sizeof(*out)},{first,KFR_SIZE},{second,KFP_SIZE}
    };
    u32 n=first||second?ARRAY_LEN(a):ARRAY_LEN(a)-2;
    for (u32 i=0;i<n;++i) {
        uintptr_t va=(uintptr_t)a[i].at;
        if (!va || va>UINTPTR_MAX-a[i].n) return false;
        for (u32 j=0;j<i;++j)
            if (kdintersects(va,a[i].n,(uintptr_t)a[j].at,a[j].n)) return false;
    }
    return true;
}
static bool target(const struct kwin_ff_pair_input *in,const struct kwin_crt_exports *exports,
                   const struct kwin_crt_guard *guard,const struct need *need,u32 slot) {
    const struct kwin_pe_export *e=kwin_crt_export_find(exports,need->name,0);
    if (!e || e->kind!=KWIN_EXPORT_RX || e->rva!=need->rva || e->ordinal!=need->ordinal ||
        kwin_crt_export_find(exports,NULL,need->ordinal)!=e ||
        kdrun(in[1].plan,need->stub,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)<6 ||
        !kdrun(in[0].plan,e->rva,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)) return false;
    const u8 *code=in[1].image+need->stub;
    if (code[0]!=0xff || code[1]!=0x25 ||
        (int64_t)need->stub+6+(int32_t)kd32(code+2)!=(int64_t)slot) return false;
    for (u32 i=0;i<guard->gfids_count;++i) {
        const u8 *row=in[0].image+guard->gfids_rva+i*5;
        if (kd32(row)==e->rva) return row[4]==need->gfid;
    }
    return false;
}
static bool bridge(const kwin_vm *vm,u32 op,u64 va) {
    const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
    u8 actual[sizeof expected];
    return va==kwin_invoke_address(op) && kwin_vm_check(vm,va,sizeof actual,KWIN_VM_R|KWIN_VM_X) &&
        !kwin_vm_check(vm,va,sizeof actual,KWIN_VM_W) &&
        kwin_vm_read(vm,actual,va,sizeof actual) && !memcmp(actual,expected,sizeof actual);
}
static bool inspect(const kwin_vm *vm,const struct kwin_ff_pair_input *in,
                    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
                    const struct kwin_crt_exports *exports,struct kwin_ff_pair *proof) {
    struct kwin_crt_guard guard;
    if (kwin_crt_inspect(in[0].plan,in[0].image,KFR_SIZE,KFR_BASE,&guard)!=KWIN_CRT_PROTECTION_REQUIRED ||
        !fixups(in+1,proof) || proof->first.originals!=3 ||
        kwin_link_inspect(in[1].plan,in[1].image,KFP_SIZE,ws)!=KWIN_LINK_OK ||
        ws->table_count!=ARRAY_LEN(desc) || ws->slot_count!=KFP_COUNT) return false;
    u32 pos=0;
    for (u32 i=0;i<ARRAY_LEN(desc);++i) {
        const struct kwin_link_table *t=ws->tables+i;
        char dll[KWIN_LINK_MAX_DLL];
        if (!kdbasename((const char *)in[1].image+t->dll,t->dll_bytes,dll) ||
            strcmp(dll,desc[i].dll) || t->iat!=desc[i].rva || t->bytes!=8*(desc[i].count+1))
            return false;
        for (u32 j=0;j<desc[i].count;++j,++pos) {
            if (pos>=KFP_COUNT || !ws->slots[pos].name_bytes || ws->slots[pos].target) return false;
            const struct need *need=needs+pos;
            const char *name=(const char *)in[1].image+ws->slots[pos].name_rva+2;
            if (strcmp(need->name,name)) return false;
            u64 addr=0;
            u32 slot=t->iat+j*8;
            proof->offsets[pos]=slot;
            if (!need->selector) {
                if (i!=3 || !target(in,exports,&guard,need,slot)) return false;
                addr=KFR_BASE+need->rva;
                ++proof->local;
            } else {
                if (i==3 || !lookup(ctx,dll,name,0,&addr)) return false;
                if (!addr) continue;
                if (!bridge(vm,need->selector,addr)) return false;
                if (proof->first.resolved==KFR_COUNT &&
                    kwin_ff_runtime_service(&proof->first,"kernel32.dll",name,0)!=addr)
                    return false;
                ++proof->external;
            }
            for (u32 k=0;k<pos;++k) if (proof->addresses[k]==addr) return false;
            proof->addresses[pos]=addr;
        }
    }
    return pos==KFP_COUNT && proof->local==KFP_LOCAL;
}
bool kwin_ff_pair_audit(const kwin_vm *vm,const struct kwin_ff_pair_input in[2],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    struct kwin_ff_pair *out) {
    if (!vm || !lookup || !disjoint(in,ws,out,NULL,NULL) || !second_image(in+1)) return false;
    struct kwin_ff_pair proof={0};
    if (!kwin_ff_runtime_audit(vm,in[0].plan,in[0].source,in[0].bytes,in[0].image,
            in[0].length,ws,lookup,ctx,&proof.first)) return false;
    struct kwin_crt_exports *exports=kmalloc_try(sizeof *exports);
    if (!exports) return false;
    bool ok=kwin_crt_exports_inspect(in[0].plan,in[0].image,KFR_SIZE,"vcruntime140.dll",exports) &&
        inspect(vm,in,ws,lookup,ctx,exports,&proof);
    kfree(exports);
    if (ok) *out=proof;
    return ok;
}
struct bind_ctx { const struct kwin_ff_pair *proof; u32 pos; };
static u64 resolve(void *ctx,const char *dll,const char *name,u16 ordinal) {
    struct bind_ctx *b=ctx;
    u32 pos=b->pos,k=0,row=pos;
    if (pos>=KFP_COUNT || !dll || !name || ordinal || strcmp(name,needs[pos].name)) return 0;
    while (k<ARRAY_LEN(desc) && row>=desc[k].count) row-=desc[k++].count;
    if (k>=ARRAY_LEN(desc) || strcmp(desc[k].dll,dll)) return 0;
    ++b->pos;
    return b->proof->addresses[pos];
}
static bool complete(const struct kwin_ff_pair_input *in,const struct kwin_ff_pair *proof,
                     const u8 *first,const u8 *second) {
    for (u32 i=0;i<KFR_COUNT;++i)
        if (kd64(first+proof->first.offsets[i])!=proof->first.addresses[i]) return false;
    for (u32 i=0;i<KFP_COUNT;++i)
        if (kd64(second+proof->offsets[i])!=proof->addresses[i]) return false;
    for (u32 i=0;i<ARRAY_LEN(desc);++i)
        if (kd64(second+desc[i].rva+8*desc[i].count)) return false;
    return !memcmp(second,in[1].image,0x5000) &&
        !memcmp(second+0x5100,in[1].image+0x5100,KFP_SIZE-0x5100);
}
bool kwin_ff_pair_bind(const kwin_vm *vm,const struct kwin_ff_pair_input in[2],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    u8 *first,size_t n1,u8 *second,size_t n2,struct kwin_ff_pair *out) {
    struct kwin_ff_pair proof;
    if (!first || !second || n1!=KFR_SIZE || n2!=KFP_SIZE || !disjoint(in,ws,out,first,second) ||
        !kwin_ff_pair_audit(vm,in,ws,lookup,ctx,&proof) || proof.first.resolved!=KFR_COUNT ||
        proof.local+proof.external!=KFP_COUNT) return false;
    u8 *a=kmalloc_try(KFR_SIZE+KFP_SIZE);
    if (!a) return false;
    u8 *b=a+KFR_SIZE;
    struct bind_ctx state={&proof,0};
    memcpy(b,in[1].image,KFP_SIZE);
    bool ok=kwin_ff_runtime_bind(vm,in[0].plan,in[0].source,in[0].bytes,in[0].image,
                in[0].length,ws,lookup,ctx,a,KFR_SIZE) &&
        kwin_link_bind(in[1].plan,b,KFP_SIZE,resolve,&state,ws)==KWIN_LINK_OK &&
        state.pos==KFP_COUNT && complete(in,&proof,a,b);
    if (ok) {
        memcpy(first,a,KFR_SIZE);
        memcpy(second,b,KFP_SIZE);
        *out=proof;
    }
    kfree(a);
    return ok;
}
