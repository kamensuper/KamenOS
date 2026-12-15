/* Three-DLL admission is stricter than a count of nonzero import pointers.
 * Match the identities, all relocated words, every typed thunk, every
 * direct-only import and the complete unmodified output before publishing
 * even an inert supervisor copy. No new executable target is granted here. */
#include "kwin_ff_trio.h"
#include "kwin_crt_guard.h"
#include "kwin_crt_exports.h"
#include "../dll/kwin_bytes.h"
#include <bearssl_hash.h>

static const struct table { const char *dll; u32 iat,count; } tables[]={
    {"vcruntime140.dll",0x63260,17},
    {"vcruntime140_1.dll",0x632f0,1},
    {"api-ms-win-crt-heap-l1-1-0.dll",0x63370,5},
    {"api-ms-win-crt-runtime-l1-1-0.dll",0x63458,16},
    {"api-ms-win-crt-string-l1-1-0.dll",0x63590,9},
    {"api-ms-win-crt-locale-l1-1-0.dll",0x633a0,10},
    {"api-ms-win-crt-stdio-l1-1-0.dll",0x634e0,21},
    {"api-ms-win-crt-filesystem-l1-1-0.dll",0x63338,6},
    {"api-ms-win-crt-time-l1-1-0.dll",0x635e0,8},
    {"api-ms-win-crt-environment-l1-1-0.dll",0x63328,1},
    {"api-ms-win-crt-math-l1-1-0.dll",0x633f8,11},
    {"api-ms-win-crt-convert-l1-1-0.dll",0x63300,4},
    {"api-ms-win-crt-utility-l1-1-0.dll",0x63628,1},
    {"kernel32.dll",0x63000,75},
};
#define API(name,op) {#name,op,0,0,0,0,0,0}
#define DIRECT(name,idx,rva,ord,gfid,site,branch) {#name,0,rva,ord,gfid,site,branch,idx}
static const struct row {
    const char *name;
    u32 op,rva,ordinal,gfid,site,branch,module;
} rows[]={
#include "kwin_ff_trio_imports.inc"
};
#undef DIRECT
#undef API
_Static_assert(ARRAY_LEN(rows)==KFC_COUNT,"review the pinned import sequence");
static bool digest(const u8 *ptr,size_t bytes,const char *want) {
    br_sha256_context h;
    u8 sum[32];
    br_sha256_init(&h);
    br_sha256_update(&h,ptr,bytes);
    br_sha256_out(&h,sum);
    const char *digits="0123456789abcdef";
    for (u32 j=0;j<sizeof sum;++j)
        if (digits[sum[j]>>4]!=want[2*j] || digits[sum[j]&15]!=want[2*j+1])
            return false;
    return true;
}
static bool inputs_ok(const struct kwin_ff_pair_input *in,
                      const struct kwin_link_workspace *ws,const struct kwin_ff_trio *out,
                      const u8 *dest,size_t bytes) {
    if (!in || !ws || !out || in[0].bytes!=KFR_RAW || in[1].bytes!=KFP_RAW ||
        in[2].bytes!=KFC_RAW || in[0].length!=KFR_SIZE || in[1].length!=KFP_SIZE ||
        in[2].length!=KFC_SIZE || (dest?bytes!=KFC_ALL:bytes!=0)) return false;
    const struct { const void *ptr; size_t n; } regions[]={
        {in,sizeof(*in)*3},{ws,sizeof(*ws)},{out,sizeof(*out)},
        {in[0].source,KFR_RAW},{in[1].source,KFP_RAW},{in[2].source,KFC_RAW},
        {in[0].image,KFR_SIZE},{in[1].image,KFP_SIZE},{in[2].image,KFC_SIZE},
        {in[0].plan,sizeof(*in[0].plan)},{in[1].plan,sizeof(*in[1].plan)},
        {in[2].plan,sizeof(*in[2].plan)},{dest,bytes}
    };
    for (u32 j=0;j<ARRAY_LEN(regions)-(dest?0u:1u);++j) {
        const uintptr_t p=(uintptr_t)regions[j].ptr;
        if (!p || p>UINTPTR_MAX-regions[j].n) return false;
        for (u32 k=0;k<j;++k) {
            const uintptr_t q=(uintptr_t)regions[k].ptr;
            if (p<q+regions[k].n && q<p+regions[j].n) return false;
        }
    }
    return true;
}
static bool image_ok(const struct kwin_ff_pair_input *in) {
    struct kwin_pe_plan p;
    struct kwin_crt_guard g;
    return digest(in->source,in->bytes,"7c26614e1d733892c2deac7e245ce115504b1d80592dd0a01b08e3e5a55f89ca") &&
        digest(in->image,in->length,"cb25ee72f09f74e15540ce20d5682f6333cf2e302afd229d7daa04c0b2332d5d") &&
        kwin_pe_parse(in->source,in->bytes,&p)==KWIN_PE_OK && !memcmp(&p,in->plan,sizeof p) &&
        p.image_size==KFC_SIZE && p.entry_rva==0x60710 && p.section_count==6 &&
        p.image_base==UINT64_C(0x180000000) && p.iat_rva==0x63000 && p.iat_size==0x638 &&
        p.reloc_rva==0x9c000 && p.reloc_size==2088 &&
        kwin_crt_inspect(in->plan,in->image,in->length,KFC_BASE,&g)==KWIN_CRT_PROTECTION_REQUIRED &&
        g.guard_flags==0x10417500u && !g.override_count && g.eh_count==145 &&
        g.gfids_count==1209 && g.cookie_rva==0x927c0 && !g.taken_iat_count &&
        !kwin_crt_conflicts(&g,p.iat_rva,p.iat_size);
}
static bool fixups(const struct kwin_ff_pair_input *in,struct kwin_ff_trio *proof) {
    const struct kwin_pe_plan *p=in->plan;
    const u32 page[]={0x63000,0x65000,0x66000,0x67000,0x68000,0x92000,0x93000};
    const u32 count[]={63,258,118,350,99,65,60};
    u32 pos=p->reloc_rva,prior=0;
    for (u32 i=0;i<ARRAY_LEN(page);++i) {
        const struct kwin_pe_section *s=p->sections+(i<5?1:2);
        const u8 *b=in->image+pos;
        const u32 n=count[i],length=8+2*((n+1)&~1u);
        if (!kdspan(pos,length,KFC_SIZE) || kd32(b)!=page[i] || kd32(b+4)!=length ||
            (s->flags&KWIN_PE_X) || !kdspan(s->file_offset,s->file_size,KFC_RAW))
            return false;
        for (u32 j=0;j<n;++j) {
            const u16 id=kd16(b+8+2*j);
            const u32 slot=page[i]+(id&4095u);
            if ((id>>12)!=10 || (slot&7) || slot<=prior || slot<s->rva ||
                !kdspan(slot-s->rva,8,s->file_size) ||
                kdintersects(slot,8,p->iat_rva,p->iat_size)) return false;
            const u64 old=kd64(in->source+s->file_offset+slot-s->rva);
            if (old<p->image_base || old-p->image_base>=KFC_SIZE ||
                kd64(in->image+slot)!=KFC_BASE+(old-p->image_base)) return false;
            prior=slot;
            ++proof->fixups;
        }
        if ((n&1) && kd16(b+8+2*n)) return false;
        pos+=length;
    }
    return pos==p->reloc_rva+p->reloc_size && proof->fixups==1013;
}
static bool target(const struct kwin_ff_pair_input *in,const struct kwin_crt_exports *exports,
                   const struct kwin_crt_guard *guard,const struct row *r,u32 slot) {
    const struct kwin_pe_export *e=kwin_crt_export_find(exports,r->name,0);
    if (!e || e->kind!=KWIN_EXPORT_RX || e->rva!=r->rva || e->ordinal!=r->ordinal ||
        kwin_crt_export_find(exports,NULL,(u16)r->ordinal)!=e ||
        kdrun(in[2].plan,r->site,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)<6 ||
        !kdrun(in[r->module].plan,e->rva,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)) return false;
    /* This is an edge in the immutable import graph, never a new indirect
     * call target. In particular neither suppressed exception handler is
     * callable via the ordinary CFG/callback gate. */
    const u8 *branch=in[2].image+r->site;
    if (r->branch!=0x25 || branch[0]!=0xff || branch[1]!=r->branch ||
        (int64_t)r->site+6+(int32_t)kd32(branch+2)!=(int64_t)slot) return false;
    for (u32 j=0;j<guard->gfids_count;++j) {
        const u8 *cell=in[r->module].image+guard->gfids_rva+j*5;
        if (kd32(cell)==e->rva) return cell[4]==r->gfid;
    }
    return false;
}
static bool bridge(const kwin_vm *vm,u32 op,u64 address) {
    const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
    u8 got[KWIN_THUNK_LEN];
    return op>=KWIN_OP_LOW && op<KWIN_OP_END && address==kwin_invoke_address(op) &&
        kwin_vm_check(vm,address,sizeof got,KWIN_VM_R|KWIN_VM_X) &&
        !kwin_vm_check(vm,address,sizeof got,KWIN_VM_W) &&
        kwin_vm_read(vm,got,address,sizeof got) && !memcmp(got,expected,sizeof got);
}
static bool inspect(const kwin_vm *vm,const struct kwin_ff_pair_input *in,
                    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
                    struct kwin_crt_exports *exports,struct kwin_ff_trio *proof) {
    if (kwin_link_inspect(in[2].plan,in[2].image,in[2].length,ws)!=KWIN_LINK_OK ||
        ws->table_count!=ARRAY_LEN(tables) || ws->slot_count!=KFC_COUNT) return false;
    u32 pos=0;
    for (u32 i=0;i<ARRAY_LEN(tables);++i) {
        const struct kwin_link_table *t=ws->tables+i;
        char dll[KWIN_LINK_MAX_DLL];
        if (!kdbasename((const char *)in[2].image+t->dll,t->dll_bytes,dll) ||
            strcmp(dll,tables[i].dll) || t->iat!=tables[i].iat ||
            t->bytes!=8*(tables[i].count+1)) return false;
        struct kwin_crt_guard guard;
        if (i<2 && (!kwin_crt_exports_inspect(in[i].plan,in[i].image,in[i].length,dll,exports) ||
            kwin_crt_inspect(in[i].plan,in[i].image,in[i].length,i?KFP_BASE:KFR_BASE,
                             &guard)!=KWIN_CRT_PROTECTION_REQUIRED)) return false;
        for (u32 j=0;j<tables[i].count;++j,++pos) {
            if (pos>=KFC_COUNT || !ws->slots[pos].name_bytes || ws->slots[pos].target) return false;
            const struct row *r=rows+pos;
            const char *name=(const char *)in[2].image+ws->slots[pos].name_rva+2;
            if (strcmp(r->name,name)) return false;
            const u32 slot=t->iat+j*8;
            proof->offsets[pos]=slot;
            u64 addr=0;
            if (i<2) {
                if (r->module!=i || r->op || !target(in,exports,&guard,r,slot)) return false;
                addr=(i?KFP_BASE:KFR_BASE)+r->rva;
                ++proof->local;
            } else {
                if (r->rva || !lookup(ctx,dll,name,0,&addr)) return false;
                if (!addr) continue;
                if (!bridge(vm,r->op,addr)) return false;
                const u64 overlap=kwin_ff_runtime_service(&proof->pair.first,"kernel32.dll",name,0);
                if (overlap && addr!=overlap) return false;
                ++proof->external;
            }
            for (u32 k=0;k<pos;++k) if (proof->addresses[k]==addr) return false;
            proof->addresses[pos]=addr;
        }
    }
    return pos==KFC_COUNT && proof->local==KFC_LOCAL;
}
bool kwin_ff_trio_audit(const kwin_vm *vm,const struct kwin_ff_pair_input in[3],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    struct kwin_ff_trio *out) {
    if (!vm || !lookup || !inputs_ok(in,ws,out,NULL,0) || !image_ok(in+2)) return false;
    struct kwin_ff_trio *proof=kmalloc_try(sizeof *proof);
    if (!proof) return false;
    memset(proof,0,sizeof *proof);
    struct kwin_crt_exports *x=kmalloc_try(sizeof *x);
    const bool ok=x && kwin_ff_pair_audit(vm,in,ws,lookup,ctx,&proof->pair) &&
        fixups(in+2,proof) && inspect(vm,in,ws,lookup,ctx,x,proof);
    if (ok) *out=*proof;
    if (x) kfree(x);
    kfree(proof);
    return ok;
}
bool kwin_ff_trio_complete(const struct kwin_ff_trio *s) {
    return s && s->pair.first.owner && s->pair.first.resolved==KFR_COUNT &&
        s->pair.external==KFP_COUNT-KFP_LOCAL && s->pair.local==KFP_LOCAL &&
        s->external==KFC_COUNT-KFC_LOCAL && s->local==KFC_LOCAL &&
        s->pair.first.fixups==196 && s->pair.fixups==142 && s->fixups==1013 &&
        s->pair.first.originals==3;
}
bool kwin_ff_trio_permits(const struct kwin_ff_trio *s,u64 op) {
    if (!kwin_ff_trio_complete(s) || op<KWIN_OP_LOW || op>=KWIN_OP_END) return false;
    if (kwin_ff_runtime_permits(&s->pair.first,op)) return true;
    for (u32 j=KFC_LOCAL;j<KFC_COUNT;++j)
        if (rows[j].op==op) return s->addresses[j]==kwin_invoke_address((u32)op);
    return false;
}
const char *kwin_ff_trio_route(const char *contract,const char *name) {
    if (!contract || !name) return NULL;
    if (kwin_ff_runtime_contract(contract,name)) return "kernel32.dll";
    u32 pos=KFC_LOCAL;
    for (u32 i=2;i+1<ARRAY_LEN(tables);++i) {
        if (!strcmp(contract,tables[i].dll)) {
            for (u32 j=0;j<tables[i].count;++j)
                if (rows[pos+j].op && !strcmp(rows[pos+j].name,name)) return "kernel32.dll";
            return NULL;
        }
        pos+=tables[i].count;
    }
    return NULL;
}
u64 kwin_ff_trio_service(void *ctx,const char *dll,const char *name,u16 ordinal) {
    const struct kwin_ff_trio *s=ctx;
    if (!kwin_ff_trio_complete(s) || !dll || !name || ordinal || strcmp(dll,"kernel32.dll"))
        return 0;
    u64 va=kwin_ff_runtime_service((void *)&s->pair.first,dll,name,0);
    if (va) return va;
    for (u32 j=KFC_LOCAL;j<KFC_COUNT;++j)
        if (!strcmp(rows[j].name,name) && kwin_ff_trio_permits(s,rows[j].op))
            return s->addresses[j];
    return 0;
}
struct binding { const struct kwin_ff_trio *proof; u32 pos; };
static u64 resolve(void *ctx,const char *dll,const char *name,u16 ordinal) {
    struct binding *b=ctx;
    u32 pos=b->pos,k=0,row=pos;
    if (pos>=KFC_COUNT || !dll || !name || ordinal || strcmp(name,rows[pos].name)) return 0;
    while (k<ARRAY_LEN(tables) && row>=tables[k].count) row-=tables[k++].count;
    if (k>=ARRAY_LEN(tables) || strcmp(tables[k].dll,dll)) return 0;
    ++b->pos;
    return b->proof->addresses[pos];
}
bool kwin_ff_trio_bind(const kwin_vm *vm,const struct kwin_ff_pair_input in[3],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    u8 *dest,size_t bytes,struct kwin_ff_trio *out) {
    if (!dest || !inputs_ok(in,ws,out,dest,bytes)) return false;
    struct kwin_ff_trio *s=kmalloc_try(sizeof *s);
    u8 *buf=kmalloc_try(KFC_ALL);
    bool ok=false;
    if (!s || !buf || !kwin_ff_trio_audit(vm,in,ws,lookup,ctx,s) ||
        !kwin_ff_trio_complete(s)) goto leave;
    struct kwin_ff_pair pair;
    if (!kwin_ff_pair_bind(vm,in,ws,lookup,ctx,buf,KFR_SIZE,buf+KFR_SIZE,KFP_SIZE,&pair) ||
        memcmp(&s->pair,&pair,sizeof pair)) goto leave;
    struct binding binding={s,0};
    u8 *cpp=buf+KFR_SIZE+KFP_SIZE;
    memcpy(cpp,in[2].image,KFC_SIZE);
    if (kwin_link_bind(in[2].plan,cpp,KFC_SIZE,resolve,&binding,ws)!=KWIN_LINK_OK ||
        binding.pos!=KFC_COUNT || memcmp(cpp,in[2].image,0x63000) ||
        memcmp(cpp+0x63638,in[2].image+0x63638,KFC_SIZE-0x63638)) goto leave;
    for (u32 i=0;i<KFC_COUNT;++i)
        if (!s->addresses[i] || kd64(cpp+s->offsets[i])!=s->addresses[i]) goto leave;
    for (u32 i=0;i<ARRAY_LEN(tables);++i)
        if (kd64(cpp+tables[i].iat+8*tables[i].count)) goto leave;
    memcpy(dest,buf,KFC_ALL);
    *out=*s;
    ok=true;
leave:
    if (s) kfree(s);
    if (buf) kfree(buf);
    return ok;
}
