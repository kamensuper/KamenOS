/* vcruntime140.dll is the first DLL in Firefox 157.0's real initialization
 * order. Pin this release, not arbitrary DLLs, providers or guest paths. */
#include "kwin_ff_runtime.h"
#include "kwin_crt_guard.h"
#include "../dll/kwin_bytes.h"
#include <bearssl_hash.h>

/* Original descriptor order. Fields specify the exact Win64 service selector
 * of each function, not an address accepted just because it is executable. */
static const struct descriptor { const char *dll; u32 rva,count; } tables[]={
    {"api-ms-win-crt-runtime-l1-1-0.dll",0x20100,2},
    {"api-ms-win-crt-heap-l1-1-0.dll",0x200e0,3},
    {"api-ms-win-crt-string-l1-1-0.dll",0x20130,2},
    {"api-ms-win-crt-stdio-l1-1-0.dll",0x20118,2},
    {"api-ms-win-crt-convert-l1-1-0.dll",0x200d0,1},
    {"kernel32.dll",0x20000,25}
};
static const struct service { const char *name; u32 selector; } services[]={
    {"terminate",0x252},{"abort",0x253},
    {"calloc",0x3b3},{"malloc",0x3b2},{"free",0x3b5},
    {"strcpy_s",0x3ad},{"strncmp",0x39f},
    {"__stdio_common_vsprintf_s",0x257},{"__stdio_common_vsprintf",0x256},
    {"atol",0x3ec},
    {"EnterCriticalSection",0x3dc},{"GetSystemTimeAsFileTime",0x304},
    {"GetCurrentThreadId",0x201},{"GetCurrentProcessId",0x200},
    {"QueryPerformanceCounter",0x300},{"RtlLookupFunctionEntry",0x3c9},
    {"RtlUnwindEx",0x3cd},{"RtlUnwind",0x3ce},{"LoadLibraryExW",0x24b},
    {"GetModuleHandleW",0x241},{"GetModuleFileNameW",0x247},
    {"FlsFree",0x2c2},{"FlsSetValue",0x2c4},{"FlsGetValue",0x2c3},
    {"FlsAlloc",0x2c1},{"EncodePointer",0x2ae},{"RaiseException",0x3cf},
    {"RtlPcToFileHeader",0x2ad},{"InterlockedPushEntrySList",0x2b1},
    {"InterlockedFlushSList",0x2b2},{"GetLastError",0x204},
    {"LeaveCriticalSection",0x3de},{"InitializeCriticalSectionEx",0x3db},
    {"DeleteCriticalSection",0x3df},{"SetLastError",0x205}
};
_Static_assert(ARRAY_LEN(services)==KFR_COUNT,"review the pinned runtime imports");
const char *kwin_ff_runtime_contract(const char *contract,const char *name) {
    if (!contract || !name) return NULL;
    u32 pos=0;
    for (u32 j=0;j+1<ARRAY_LEN(tables);j++) {
        if (!strcmp(contract,tables[j].dll)) {
            for (u32 k=0;k<tables[j].count;k++)
                if (!strcmp(services[pos+k].name,name)) return "kernel32.dll";
            return NULL;
        }
        pos+=tables[j].count;
    }
    return NULL;
}
u64 kwin_ff_runtime_service(void *ctx,const char *dll,const char *name,u16 ordinal) {
    const struct kwin_ff_runtime *s=ctx;
    if (!s || !s->owner || s->resolved!=KFR_COUNT || !dll || !name || ordinal ||
        strcmp(dll,"kernel32.dll")) return 0;
    for (u32 i=0;i<KFR_COUNT;i++) if (!strcmp(name,services[i].name)) {
        const u64 va=kwin_invoke_address(services[i].selector);
        return va==s->addresses[i] ? va : 0;
    }
    return 0;
}
bool kwin_ff_runtime_permits(const struct kwin_ff_runtime *s,u64 op) {
    if (!s || !s->owner || s->resolved!=KFR_COUNT || op<KWIN_OP_LOW || op>=KWIN_OP_END) return false;
    for (u32 i=0;i<KFR_COUNT;i++) if (op==services[i].selector)
        return kwin_invoke_address((u32)op)==s->addresses[i];
    return false;
}
static bool pinned(const u8 *data,size_t bytes,const char *want) {
    static const char digits[]="0123456789abcdef";
    br_sha256_context h;
    u8 digest[32];
    br_sha256_init(&h);
    br_sha256_update(&h,data,bytes);
    br_sha256_out(&h,digest);
    for (unsigned j=0;j<sizeof digest;++j)
        if (digits[digest[j]>>4]!=want[2*j] || digits[digest[j]&15]!=want[2*j+1])
            return false;
    return true;
}
/* Compare every original DIR64 word with its staged counterpart. These three
 * exact blocks have no padding, no code fixups, and no external pointers. */
static bool rebase(const struct kwin_pe_plan *p,const u8 *source,const u8 *image,
                   struct kwin_ff_runtime *proof) {
    static const u32 page[3]={0x20000,0x21000,0x26000}, count[3]={134,48,14};
    u32 offset=p->reloc_rva;
    if (p->reloc_rva!=0x2b000 || p->reloc_size!=0x1a0 ||
        p->image_base!=UINT64_C(0x180000000)) return false;
    for (u32 j=0;j<3;j++) {
        const u32 size=8+2*count[j];
        const struct kwin_pe_section *s=p->sections+(j<2?2:3);
        const u8 *d=image+offset;
        if (kd32(d)!=page[j] || kd32(d+4)!=size || (s->flags&KWIN_PE_X)) return false;
        for (u32 k=0;k<count[j];k++) {
            u16 slot=kd16(d+8+2*k);
            u32 at=page[j]+(slot&0xfffu);
            if ((slot>>12)!=10 || (slot&7) || at<s->rva ||
                !kdspan(at-s->rva,8,s->file_size) ||
                !kdspan(s->file_offset,s->file_size,KFR_RAW) ||
                kdintersects(at,8,p->iat_rva,p->iat_size)) return false;
            u64 before=kd64(source+s->file_offset+(at-s->rva));
            if (before<p->image_base || before-p->image_base>=KFR_SIZE ||
                kd64(image+at)!=KFR_BASE+(before-p->image_base)) return false;
            ++proof->fixups;
        }
        offset+=size;
    }
    return proof->fixups==196 && offset==p->reloc_rva+p->reloc_size;
}
/* The authenticated DVRT contains three optimized-function override BDDs.
 * This guest profile does not advertise any optional override capability.
 * Follow only supported false predicates, require the original-function
 * terminal, and check its actual signed near branch. Do not patch code or
 * promote any pending GFID, even for an original-function selection. */
static bool defaults(const struct kwin_pe_plan *p,const u8 *image,
                     struct kwin_ff_runtime *proof) {
    const u8 *dvrt=image+0x2b1a0;
    u32 pos=24;
    for (u32 i=0;i<3;i++) {
        const u32 original=kd32(dvrt+pos);
        const u32 offset=kd32(dvrt+pos+4);
        const u32 bytes=kd32(dvrt+pos+8);
        if (!kdspan(pos,16+bytes+12,152) || !kdspan(offset,8,480)) return false;
        const u8 *bdd=dvrt+152+offset;
        const u32 n=kd32(bdd+4);
        if (kd32(bdd)!=1 || n%8 || !n || !kdspan(offset+8,n,480)) return false;
        u32 index=0;
        for (;;) {
            const u8 *node=bdd+8+8*index;
            const u32 left=kd16(node),right=kd16(node+2),feature=kd32(node+4);
            if (!left && !right && !feature) {
                if (index+1!=n/8) return false;
                break;
            }
            if (left<=index || right<=index || left==right || left>=n/8 || right>=n/8 ||
                (feature!=315 && feature!=319)) return false;
            index=left;
        }
        const u8 *fix=dvrt+pos+16+bytes;
        const u32 branch=kd32(fix)+(kd16(fix+8)&0xfffu)-1;
        if (branch!=0x1f010+16*i || kd16(fix+8)>>12!=1 || kd16(fix+10)!=0 ||
            kdrun(p,branch,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)<5 ||
            !kdrun(p,original,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W) ||
            image[branch]!=0xe9 ||
            (int64_t)branch+5+(int32_t)kd32(image+branch+1)!=(int64_t)original)
            return false;
        ++proof->originals;
        pos+=16+bytes+12;
    }
    return pos==152 && proof->originals==3;
}
static bool thunk(const kwin_vm *vm,u32 id,u64 va) {
    const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)id,(u8)(id>>8),0,0,0xcd,0x80,0xc3};
    u8 code[KWIN_THUNK_LEN];
    return va && va==kwin_invoke_address(id) &&
        kwin_vm_check(vm,va,sizeof code,KWIN_VM_R|KWIN_VM_X) &&
        !kwin_vm_check(vm,va,sizeof code,KWIN_VM_W) &&
        kwin_vm_read(vm,code,va,sizeof code) && !memcmp(code,expected,sizeof code);
}
static bool image_ok(const struct kwin_pe_plan *p,const u8 *src,const u8 *image) {
    struct kwin_pe_plan parsed;
    struct kwin_crt_guard guard;
    return pinned(src,KFR_RAW,"d1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7") &&
        pinned(image,KFR_SIZE,"4eb525ab3b32ef20ccc775656cb976c32c91a3551e17d936895ab55ac33f4fa3") &&
        kwin_pe_parse(src,KFR_RAW,&parsed)==KWIN_PE_OK && !memcmp(&parsed,p,sizeof parsed) &&
        parsed.section_count==8 && parsed.image_size==KFR_SIZE && parsed.entry_rva==0x1ba60 &&
        parsed.iat_rva==0x20000 && parsed.iat_size==328 &&
        kwin_crt_inspect(p,image,KFR_SIZE,KFR_BASE,&guard)==KWIN_CRT_PROTECTION_REQUIRED &&
        guard.override_count==3 && guard.eh_count==15 && guard.taken_iat_count==1 &&
        (guard.guard_flags&UINT32_C(0x00400000)) &&
        !kwin_crt_conflicts(&guard,p->iat_rva,p->iat_size);
}
static bool separate(const void *p,size_t n,const void *q,size_t m) {
    return !kdintersects((uintptr_t)p,n,(uintptr_t)q,m);
}
bool kwin_ff_runtime_audit(const kwin_vm *vm,const struct kwin_pe_plan *plan,
    const u8 *source,size_t bytes,const u8 *image,size_t length,
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    struct kwin_ff_runtime *out) {
    if (!vm || !plan || !source || !image || !lookup || !ws || !out ||
        bytes!=KFR_RAW || length!=KFR_SIZE ||
        !separate(ws,sizeof *ws,source,bytes) ||
        !separate(out,sizeof *out,source,bytes) || !separate(out,sizeof *out,image,length) ||
        !separate(out,sizeof *out,plan,sizeof *plan) || !separate(out,sizeof *out,ws,sizeof *ws) ||
        !image_ok(plan,source,image)) return false;
    struct kwin_ff_runtime proof={.owner=vm};
    if (!rebase(plan,source,image,&proof) || !defaults(plan,image,&proof) ||
        kwin_link_inspect(plan,image,length,ws)!=KWIN_LINK_OK ||
        ws->table_count!=ARRAY_LEN(tables) || ws->slot_count!=KFR_COUNT) return false;
    u32 pos=0;
    for (u32 i=0;i<ARRAY_LEN(tables);i++) {
        const struct kwin_link_table *t=ws->tables+i;
        char dll[KWIN_LINK_MAX_DLL];
        if (!kdbasename((const char *)image+t->dll,t->dll_bytes,dll) ||
            strcmp(dll,tables[i].dll) || t->iat!=tables[i].rva ||
            t->bytes!=8*(tables[i].count+1)) return false;
        for (u32 j=0;j<tables[i].count;j++,pos++) {
            if (pos>=KFR_COUNT || !ws->slots[pos].name_bytes || ws->slots[pos].target) return false;
            const char *name=(const char *)image+ws->slots[pos].name_rva+2;
            u64 address=0;
            if (strcmp(name,services[pos].name) || !lookup(ctx,dll,name,0,&address)) return false;
            proof.offsets[pos]=t->iat+j*8;
            if (!address) continue;
            if (!thunk(vm,services[pos].selector,address)) return false;
            for (u32 k=0;k<pos;k++) if (address==proof.addresses[k]) return false;
            proof.addresses[pos]=address;
            ++proof.resolved;
        }
    }
    if (pos!=KFR_COUNT) return false;
    *out=proof;
    return true;
}
struct binding { const struct kwin_ff_runtime *proof; u32 index; };
static u64 resolve(void *ctx,const char *dll,const char *name,u16 ordinal) {
    struct binding *state=ctx;
    u32 i=state->index,t=0,y=i;
    if (!dll || !name || ordinal || i>=KFR_COUNT || strcmp(services[i].name,name)) return 0;
    while (t<ARRAY_LEN(tables) && y>=tables[t].count) y-=tables[t++].count;
    if (t>=ARRAY_LEN(tables) || strcmp(tables[t].dll,dll)) return 0;
    ++state->index;
    return state->proof->addresses[i];
}
bool kwin_ff_runtime_bind(const kwin_vm *vm,const struct kwin_pe_plan *plan,
    const u8 *source,size_t bytes,const u8 *image,size_t length,
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    u8 *out,size_t capacity) {
    struct kwin_ff_runtime proof;
    if (!out || capacity!=KFR_SIZE || !plan || !ws ||
        !separate(out,capacity,source,bytes) || !separate(out,capacity,image,length) ||
        !separate(out,capacity,plan,sizeof *plan) || !separate(out,capacity,ws,sizeof *ws) ||
        !kwin_ff_runtime_audit(vm,plan,source,bytes,image,length,ws,lookup,ctx,&proof) ||
        proof.resolved!=KFR_COUNT) return false;
    memcpy(out,image,length);
    struct binding state={&proof,0};
    if (kwin_link_bind(plan,out,length,resolve,&state,ws)!=KWIN_LINK_OK ||
        state.index!=KFR_COUNT) return false;
    /* Verify every changed cell plus descriptor terminators, and compare
     * the entire remaining image. This buffer is never a live writable IAT. */
    if (memcmp(out,image,plan->iat_rva) ||
        memcmp(out+0x20148,image+0x20148,KFR_SIZE-0x20148)) return false;
    for (u32 j=0;j<KFR_COUNT;j++) {
        u64 address=kd64(out+proof.offsets[j]);
        if (address!=proof.addresses[j] || !thunk(vm,services[j].selector,address)) return false;
    }
    for (u32 i=0;i<ARRAY_LEN(tables);i++)
        if (kd64(out+tables[i].rva+8*tables[i].count)) return false;
    return true;
}
