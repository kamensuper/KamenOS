/* Pinned Firefox 157.0 x64: the first Mozilla DLL following all three
 * Microsoft runtimes. Only the exact release and its pristine stage are
 * accepted. No optional DLL is fetched, mapped or represented as loaded.
 * BSS imports have a typed data edge, never a generic code resolver. */
#include "kwin_ff_moz.h"
#include "kwin_crt_guard.h"
#include "kwin_crt_exports.h"
#include "kwin_load_config.h"
#include "../delay/kwin_delay.h"
#include "../dll/kwin_bytes.h"
#include <bearssl_hash.h>

static const struct table { const char *dll; u32 iat,count,module; } tables[]={
#define KFM_TABLES
#include "kwin_ff_moz_imports.inc"
#undef KFM_TABLES
};
static const struct site { u32 pc,instruction,slot,bytes; } refs[]={
#define KFM_SITES
#include "kwin_ff_moz_imports.inc"
#undef KFM_SITES
};
#define API(name,op) {name,op,3,0,0,0,0,0,0}
#define LOCAL(name,idx,rva,ord,gfid,width,first,n) {name,0,idx,rva,ord,gfid,width,first,n}
static const struct row {
    const char *name;
    u32 op,module,rva,ordinal,gfid,width,first,n;
} rows[]={
#include "kwin_ff_moz_imports.inc"
};
#undef LOCAL
#undef API
_Static_assert(ARRAY_LEN(rows)==KFM_COUNT && ARRAY_LEN(tables)==45 && ARRAY_LEN(refs)==71,
               "review pinned Mozilla import declarations");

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
                      const struct kwin_link_workspace *ws,const struct kwin_ff_moz *out,
                      const u8 *dest,size_t bytes) {
    if (!in || !ws || !out || in[0].bytes!=KFR_RAW || in[1].bytes!=KFP_RAW ||
        in[2].bytes!=KFC_RAW || in[0].length!=KFR_SIZE || in[1].length!=KFP_SIZE ||
        in[2].length!=KFC_SIZE || in[3].bytes!=KFM_RAW || in[3].length!=KFM_SIZE ||
        (dest?bytes!=KFM_ALL:bytes!=0)) return false;
    const struct { const void *ptr; size_t n; } regions[]={
        {in,sizeof(*in)*4},{ws,sizeof(*ws)},{out,sizeof(*out)},
        {in[0].source,KFR_RAW},{in[1].source,KFP_RAW},{in[2].source,KFC_RAW},
        {in[0].image,KFR_SIZE},{in[1].image,KFP_SIZE},{in[2].image,KFC_SIZE},
        {in[0].plan,sizeof(*in[0].plan)},{in[1].plan,sizeof(*in[1].plan)},
        {in[2].plan,sizeof(*in[2].plan)},
        {in[3].source,KFM_RAW},{in[3].image,KFM_SIZE},{in[3].plan,sizeof(*in[3].plan)},
        {dest,bytes}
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
static bool bridge(const kwin_vm *vm,u32 op,u64 address) {
    const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
    u8 got[KWIN_THUNK_LEN];
    return op>=KWIN_OP_LOW && op<KWIN_OP_END && address==kwin_invoke_address(op) &&
        kwin_vm_check(vm,address,sizeof got,KWIN_VM_R|KWIN_VM_X) &&
        !kwin_vm_check(vm,address,sizeof got,KWIN_VM_W) &&
        kwin_vm_read(vm,got,address,sizeof got) && !memcmp(got,expected,sizeof got);
}
static bool image_ok(const struct kwin_ff_pair_input *in,struct kwin_lcfg *g) {
    struct kwin_pe_plan p;
    if (!digest(in->source,in->bytes,"b70e0997bd8e7ea3e5caf90c84e33c07272e1ee11dba21ab16b596111019b2c4") ||
        !digest(in->image,in->length,"3f3b8f05c88c7ca0daf3feab953266ac9309ccdc7d982792d82875e97ec7418b") ||
        kwin_pe_parse(in->source,in->bytes,&p)!=KWIN_PE_OK || memcmp(&p,in->plan,sizeof p) ||
        p.image_size!=KFM_SIZE || p.entry_rva!=0x53640 || p.section_count!=7 ||
        p.image_base!=KFM_BASE || p.iat_rva!=0xaa578 || p.iat_size!=0x8c0 ||
        p.reloc_rva!=0xb8000 || p.reloc_size!=0x554 || p.directory_mask!=0x367f ||
        kwin_lcfg_inspect(in->plan,in->image,in->length,KFM_BASE,g)!=KWIN_LCFG_PROTECTION_REQUIRED ||
        g->guard_flags!=0x500 || g->gfids_count!=553 || g->gfids_stride!=4 ||
        g->gfids_rva!=0xa1bb4 || g->cookie_rva!=0xae040 || g->taken_iat_count ||
        g->slot_rva[KWIN_LCFG_CHECK]!=0xa2458 || g->slot_rva[KWIN_LCFG_DISPATCH]!=0xa2468 ||
        kwin_lcfg_conflicts(g,p.iat_rva,p.iat_size)) return false;
    /* One genuine static TLS block, one signed callback. Installation
     * is deferred until the full private process has been constructed. */
    const u8 *t=in->image+0x9ac90;
    return kd64(t)==KFM_BASE+0xb6000 && kd64(t+8)==KFM_BASE+0xb6030 &&
        kd64(t+16)==KFM_BASE+0xae49c && kd64(t+24)==KFM_BASE+0xa24f8 &&
        !kd32(t+32) && kd32(t+36)==0x400000 && !kd32(in->image+0xae49c) &&
        kd64(in->image+0xa24f8)==KFM_BASE+0x52090 && !kd64(in->image+0xa2500) &&
        kdrun(in->plan,0x52090,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W) &&
        kdrun(in->plan,0xae49c,KWIN_PE_R|KWIN_PE_W,KWIN_PE_X)>=4 &&
        !kwin_lcfg_conflicts(g,0xae49c,4);
}
static bool fixups(const struct kwin_ff_pair_input *in,struct kwin_ff_moz *proof) {
    /* At the preferred address, relocation arithmetic has delta zero.
     * Validate the entire file-backed DIR64 layout anyway, including
     * records for the original signed delay helper entries. */
    static const struct {u32 page,count;} blocks[]={
        {0x94000,3},{0x96000,9},{0x97000,306},{0x98000,31},
        {0x99000,171},{0x9a000,70},{0xa2000,13},{0xae000,41}
    };
    const struct kwin_pe_plan *p=in->plan;
    u32 off=p->reloc_rva,previous=0;
    for (u32 i=0;i<ARRAY_LEN(blocks);++i) {
        const struct kwin_pe_section *sec=p->sections+(i==7?2:1);
        u32 page=blocks[i].page,count=blocks[i].count,length=8+2*((count+1)&~1u);
        if (!kdspan(off,length,KFM_SIZE) || sec->flags&KWIN_PE_X ||
            !kdspan(sec->file_offset,sec->file_size,KFM_RAW)) return false;
        const u8 *b=in->image+off;
        if (kd32(b)!=page || kd32(b+4)!=length || ((count&1)&&kd16(b+8+2*count))) return false;
        for (u32 j=0;j<count;++j) {
            u16 fix=kd16(b+8+2*j);
            u32 addr=page+(fix&4095u);
            if ((fix>>12)!=10 || (addr&7) || addr<=previous || addr<sec->rva ||
                !kdspan(addr-sec->rva,8,sec->file_size) ||
                kdintersects(addr,8,p->iat_rva,p->iat_size)) return false;
            u64 val=kd64(in->source+sec->file_offset+addr-sec->rva);
            if (val<KFM_BASE || val-KFM_BASE>=KFM_SIZE || kd64(in->image+addr)!=val) return false;
            previous=addr;
            ++proof->fixups;
        }
        off+=length;
    }
    return off==p->reloc_rva+p->reloc_size && proof->fixups==644;
}
static bool delay_ok(const struct kwin_ff_pair_input *in,const struct kwin_lcfg *g,
                     struct kwin_delay_plan *d,struct kwin_ff_moz *proof) {
    static const struct {const char *dll; u32 iat,n;} delays[]={
        {"dbghelp.dll",0xae330,7},{"oleaut32.dll",0xae370,1},{"ole32.dll",0xae380,4},
        {"crypt32.dll",0xae3a8,11},{"user32.dll",0xae408,2},{"winmm.dll",0xae420,2}
    };
    if (kwin_delay_inspect(in->plan,in->image,in->length,KFM_BASE,d)!=KWIN_DELAY_OK ||
        d->tables!=ARRAY_LEN(delays) || d->slots!=27 || d->ordinals!=1) return false;
    for (u32 i=0;i<d->tables;++i) {
        const struct kwin_delay_table *t=d->table+i;
        u32 n=8*(t->count+1);
        if (strcasecmp((const char *)in->image+t->dll,delays[i].dll) ||
            t->handle!=0xae300+8*i || t->iat!=delays[i].iat || t->count!=delays[i].n ||
            t->first!=proof->delayed || kwin_lcfg_conflicts(g,t->handle,8) ||
            kwin_lcfg_conflicts(g,t->iat,n) || kdintersects(0xae49c,4,t->handle,8) ||
            kdintersects(0xae49c,4,t->iat,n) || kd64(in->image+t->handle)) return false;
        for (u32 j=0;j<t->count;++j) {
            const struct kwin_delay_slot *a=d->slot+t->first+j;
            if (a->ordinal!=(i==1?327u:0u) ||
                !kdrun(in->plan,a->initial,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W) ||
                kd64(in->image+t->iat+8*j)!=KFM_BASE+a->initial) return false;
            ++proof->delayed;
        }
    }
    return proof->delayed==27;
}
static bool sites(const struct kwin_ff_pair_input *in,const struct row *r,u32 iat) {
    if (!r->n || r->first>=ARRAY_LEN(refs) || r->n>ARRAY_LEN(refs)-r->first) return false;
    for (u32 j=0;j<r->n;++j) {
        const struct site *a=refs+r->first+j;
        if (a->slot!=iat || (a->bytes!=6 && a->bytes!=7) ||
            kdrun(in->plan,a->pc,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)<a->bytes) return false;
        const u8 *bytes=in->image+a->pc;
        u32 opcode=0;
        for (u32 k=0;k<a->bytes-4;++k) opcode=(opcode<<8)|bytes[k];
        if (opcode!=a->instruction ||
            (int64_t)a->pc+a->bytes+(int32_t)kd32(bytes+a->bytes-4)!=(int64_t)iat)
            return false;
        if (r->width) {
            /* Only RIP-relative reads of an address from the read-only
             * normal import slot. This slot may never become callable. */
            if (opcode!=0x488b05 && opcode!=0x488b0d) return false;
        } else if (opcode!=0xff15 && opcode!=0xff25 && opcode!=0x48ff25) {
            /* Two signed streambuf helpers keep a direct import address
             * in a nonvolatile GPR. Neither is a general CFG grant. */
            if (iat==0xaaad0 && opcode==0x4c8b3d && a->pc==0x859bd) continue;
            if (iat!=0xaaad8 || !((opcode==0x4c8b25 && a->pc==0x7d1b7) ||
                (opcode==0x488b3d && a->pc==0x7d213))) return false;
        }
    }
    return true;
}
static bool bss(const struct kwin_pe_plan *p,u32 at,u32 width) {
    for (u32 j=0;j<p->section_count;++j) {
        const struct kwin_pe_section *s=p->sections+j;
        if (at>=s->rva && kdspan(at-s->rva,width,s->size))
            return s->flags==(KWIN_PE_R|KWIN_PE_W) && at-s->rva>=s->file_size;
    }
    return false;
}
static bool local(const struct kwin_ff_pair_input *in,const struct kwin_crt_exports *exports,
                  const struct kwin_crt_guard *guard,const struct row *r,u32 iat) {
    const struct kwin_pe_export *e=kwin_crt_export_find(exports,r->name,0);
    if (!e || r->module>=3 || e->rva!=r->rva || e->ordinal!=r->ordinal ||
        kwin_crt_export_find(exports,NULL,(u16)r->ordinal)!=e || !sites(in+3,r,iat))
        return false;
    const struct kwin_ff_pair_input *source=in+r->module;
    const struct kwin_pe_plan *p=source->plan;
    if (r->width)
        return r->module==2 && (r->width==4 || r->width==8) && r->gfid==255 &&
            e->kind==KWIN_EXPORT_BSS && kwin_crt_launcher_width(exports,e)==r->width &&
            !kwin_crt_conflicts(guard,e->rva,r->width) &&
            !kdintersects(e->rva,r->width,p->iat_rva,p->iat_size) &&
            bss(p,e->rva,r->width);
    if (e->kind!=KWIN_EXPORT_RX || !kdrun(p,e->rva,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W))
        return false;
    for (u32 j=0;j<guard->gfids_count;++j) {
        const u8 *cell=source->image+guard->gfids_rva+j*5;
        if (kd32(cell)==e->rva) return cell[4]==r->gfid;
    }
    return false;
}
static bool inspect(const kwin_vm *vm,const struct kwin_ff_pair_input *in,
                    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
                    struct kwin_crt_exports *exports,struct kwin_ff_moz *proof) {
    static const u64 bases[]={KFR_BASE,KFP_BASE,KFC_BASE};
    const struct kwin_ff_pair_input *input=in+3;
    if (kwin_link_inspect(input->plan,input->image,input->length,ws)!=KWIN_LINK_OK ||
        ws->table_count!=ARRAY_LEN(tables) || ws->slot_count!=KFM_COUNT) return false;
    u32 pos=0;
    for (u32 i=0;i<ARRAY_LEN(tables);++i) {
        const struct kwin_link_table *t=ws->tables+i;
        char dll[KWIN_LINK_MAX_DLL];
        if (!kdbasename((const char *)input->image+t->dll,t->dll_bytes,dll) ||
            strcmp(dll,tables[i].dll) || t->iat!=tables[i].iat ||
            t->bytes!=8*(tables[i].count+1)) return false;
        u32 m=tables[i].module;
        struct kwin_crt_guard guard;
        if (m<3 && (!kwin_crt_exports_inspect(in[m].plan,in[m].image,in[m].length,dll,exports) ||
            kwin_crt_inspect(in[m].plan,in[m].image,in[m].length,bases[m],&guard)
                !=KWIN_CRT_PROTECTION_REQUIRED)) return false;
        for (u32 j=0;j<tables[i].count;++j,++pos) {
            if (pos>=KFM_COUNT || !ws->slots[pos].name_bytes || ws->slots[pos].target) return false;
            const struct row *r=rows+pos;
            const char *name=(const char *)input->image+ws->slots[pos].name_rva+2;
            if (strcmp(r->name,name) || r->module!=m) return false;
            const u32 slot=t->iat+j*8;
            proof->offsets[pos]=slot;
            u64 addr=0;
            if (m<3) {
                if (r->op || r->first!=proof->sites || !local(in,exports,&guard,r,slot)) return false;
                addr=bases[m]+r->rva;
                if (r->width) ++proof->data; else ++proof->code;
                proof->sites+=r->n;
            } else {
                if (r->rva || !lookup(ctx,dll,name,0,&addr)) return false;
                if (!addr) continue;
                if (!bridge(vm,r->op,addr)) return false;
                const u64 existing=kwin_ff_trio_service(&proof->trio,"kernel32.dll",name,0);
                if (existing && addr!=existing) return false;
                ++proof->external;
            }
            for (u32 k=0;k<pos;++k) if (proof->addresses[k]==addr) return false;
            proof->addresses[pos]=addr;
        }
    }
    return pos==KFM_COUNT && proof->code==45 && proof->data==4 &&
        proof->sites==ARRAY_LEN(refs);
}
bool kwin_ff_moz_audit(const kwin_vm *vm,const struct kwin_ff_pair_input in[4],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    struct kwin_ff_moz *out) {
    struct kwin_lcfg g;
    if (!vm || !lookup || !inputs_ok(in,ws,out,NULL,0) || !image_ok(in+3,&g)) return false;
    struct kwin_ff_moz *proof=kmalloc_try(sizeof *proof);
    if (!proof) return false;
    memset(proof,0,sizeof *proof);
    struct kwin_crt_exports *x=kmalloc_try(sizeof *x);
    struct kwin_delay_plan *d=kmalloc_try(sizeof *d);
    const bool ok=x && d && kwin_ff_trio_audit(vm,in,ws,lookup,ctx,&proof->trio) &&
        fixups(in+3,proof) && delay_ok(in+3,&g,d,proof) && inspect(vm,in,ws,lookup,ctx,x,proof);
    if (ok) *out=*proof;
    if (x) kfree(x);
    if (d) kfree(d);
    kfree(proof);
    return ok;
}
bool kwin_ff_moz_complete(const struct kwin_ff_moz *s) {
    return s && kwin_ff_trio_complete(&s->trio) && s->external==KFM_COUNT-KFM_LOCAL &&
        s->code==45 && s->data==4 && s->sites==ARRAY_LEN(refs) && s->fixups==644 && s->delayed==27;
}
bool kwin_ff_moz_permits(const struct kwin_ff_moz *s,u64 op) {
    if (!kwin_ff_moz_complete(s) || op<KWIN_OP_LOW || op>=KWIN_OP_END) return false;
    if (kwin_ff_trio_permits(&s->trio,op)) return true;
    for (u32 j=0;j<KFM_COUNT;++j)
        if (rows[j].module==3 && rows[j].op==op)
            return s->addresses[j]==kwin_invoke_address((u32)op);
    return false;
}
const char *kwin_ff_moz_route(const char *contract,const char *name) {
    if (!contract || !name) return NULL;
    if (kwin_ff_trio_route(contract,name)) return "kernel32.dll";
    u32 pos=0;
    for (u32 i=0;i<ARRAY_LEN(tables);++i) {
        const struct table *t=tables+i;
        if (t->module==3 && !strcmp(contract,t->dll) &&
            !strncmp(contract,"api-ms-",7)) {
            for (u32 j=0;j<t->count;++j) if (rows[pos+j].op && !strcmp(rows[pos+j].name,name))
                return "kernel32.dll";
            return NULL;
        }
        pos+=t->count;
    }
    return NULL;
}
u64 kwin_ff_moz_service(void *ctx,const char *dll,const char *name,u16 ordinal) {
    const struct kwin_ff_moz *s=ctx;
    if (!kwin_ff_moz_complete(s) || !dll || !name || ordinal) return 0;
    bool kernel=!strcmp(dll,"kernel32.dll");
    if (!kernel && strcmp(dll,"ntdll.dll")) return 0;
    if (kernel) {
        u64 va=kwin_ff_trio_service((void *)&s->trio,dll,name,0);
        if (va) return va;
    }
    u32 pos=0;
    for (u32 i=0;i<ARRAY_LEN(tables);++i) {
        const struct table *t=tables+i;
        if (t->module==3 && kernel==!!strcmp(t->dll,"ntdll.dll")) {
            for (u32 j=0;j<t->count;++j) {
                const struct row *r=rows+pos+j;
                if (!strcmp(r->name,name) && kwin_ff_moz_permits(s,r->op))
                    return s->addresses[pos+j];
            }
        }
        pos+=t->count;
    }
    return 0;
}
bool kwin_ff_moz_bind(const kwin_vm *vm,const struct kwin_ff_pair_input in[4],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    u8 *dest,size_t bytes,struct kwin_ff_moz *out) {
    if (!dest || !inputs_ok(in,ws,out,dest,bytes)) return false;
    struct kwin_ff_moz *s=kmalloc_try(sizeof *s);
    u8 *buf=kmalloc_try(KFM_ALL);
    bool ok=false;
    if (!s || !buf || !kwin_ff_moz_audit(vm,in,ws,lookup,ctx,s) ||
        !kwin_ff_moz_complete(s)) goto leave;
    struct kwin_ff_trio trio;
    if (!kwin_ff_trio_bind(vm,in,ws,lookup,ctx,buf,KFC_ALL,&trio) ||
        memcmp(&s->trio,&trio,sizeof trio)) goto leave;
    u8 *glue=buf+KFC_ALL;
    memcpy(glue,in[3].image,KFM_SIZE);
    /* A second resolution audit must agree before the sole commit.
     * Do not pass BSS imports through the code-only generic resolver. */
    struct kwin_ff_moz *second=kmalloc_try(sizeof *second);
    if (!second) goto leave;
    bool equal=kwin_ff_moz_audit(vm,in,ws,lookup,ctx,second) && !memcmp(second,s,sizeof *s);
    kfree(second);
    if (!equal) goto leave;
    for (u32 i=0;i<KFM_COUNT;++i) {
        u32 off=s->offsets[i];
        if (!s->addresses[i] || off<0xaa578 || off>0xaae30 || (off&7)) goto leave;
        kdput64(glue+off,s->addresses[i]);
    }
    if (memcmp(glue,in[3].image,0xaa578) ||
        memcmp(glue+0xaae38,in[3].image+0xaae38,KFM_SIZE-0xaae38)) goto leave;
    for (u32 i=0;i<ARRAY_LEN(tables);++i)
        if (kd64(glue+tables[i].iat+8*tables[i].count)) goto leave;
    memcpy(dest,buf,KFM_ALL);
    *out=*s;
    ok=true;
leave:
    if (s) kfree(s);
    if (buf) kfree(buf);
    return ok;
}
