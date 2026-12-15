/* Exact signed Firefox 157.0 startup. The product is one map-ready
 * supervisor staging buffer, not executable authority or a DLL install.
 * Require all 806 normal service and private import roles; 105 delayed
 * imports are separate, checked on first use by an optional sidecar.
 * The launcher's external-process operations are policy denials, not
 * support for privileged host operations. Never execute a PE here. */
#include "kwin_ff_main.h"
#include "kwin_crt_guard.h"
#include "kwin_crt_exports.h"
#include "kwin_load_config.h"
#include "../delay/kwin_delay.h"
#include "../dll/kwin_bytes.h"
#include <bearssl_hash.h>

static const struct table { const char *dll; u32 iat,count,module; } tables[]={
#define KFX_TABLES
#include "kwin_ff_main_imports.inc"
#undef KFX_TABLES
};
static const struct site { u32 pc,instruction,slot,bytes; } refs[]={
#define KFX_SITES
#include "kwin_ff_main_imports.inc"
#undef KFX_SITES
};
#define API(name,op) {name,op,4,0,0,0,0,0,0}
#define LOCAL(name,idx,rva,ord,gfid,width,first,n) {name,0,idx,rva,ord,gfid,width,first,n}
static const struct row {
    const char *name;
    u32 op,module,rva,ordinal,gfid,width,first,n;
} rows[]={
#include "kwin_ff_main_imports.inc"
};
#undef LOCAL
#undef API
_Static_assert(ARRAY_LEN(rows)==KFX_COUNT && ARRAY_LEN(tables)==19 && ARRAY_LEN(refs)==383,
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
                      const struct kwin_link_workspace *ws,const struct kwin_ff_main *out,
                      const u8 *dest,size_t bytes) {
    if (!in || !ws || !out || in[0].bytes!=KFR_RAW || in[1].bytes!=KFP_RAW ||
        in[2].bytes!=KFC_RAW || in[0].length!=KFR_SIZE || in[1].length!=KFP_SIZE ||
        in[2].length!=KFC_SIZE || in[3].bytes!=KFM_RAW || in[3].length!=KFM_SIZE ||
        in[4].bytes!=KFX_RAW || in[4].length!=KFX_SIZE ||
        (dest?bytes!=KFX_ALL:bytes!=0)) return false;
    const struct { const void *ptr; size_t n; } regions[]={
        {in,sizeof(*in)*5},{ws,sizeof(*ws)},{out,sizeof(*out)},
        {in[0].source,KFR_RAW},{in[1].source,KFP_RAW},{in[2].source,KFC_RAW},
        {in[0].image,KFR_SIZE},{in[1].image,KFP_SIZE},{in[2].image,KFC_SIZE},
        {in[0].plan,sizeof(*in[0].plan)},{in[1].plan,sizeof(*in[1].plan)},
        {in[2].plan,sizeof(*in[2].plan)},
        {in[3].source,KFM_RAW},{in[3].image,KFM_SIZE},{in[3].plan,sizeof(*in[3].plan)},
        {in[4].source,KFX_RAW},{in[4].image,KFX_SIZE},{in[4].plan,sizeof(*in[4].plan)},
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
    if (!digest(in->source,in->bytes,"6a6175344a8cb4215d3c5202f718531adc0c13828e36f47a13a934cee61c0c7b") ||
        !digest(in->image,in->length,"2fbcd0b4501ccc48d8aa255cf6178ecf2d360fc26effaafb4d825778bf2081c3") ||
        kwin_pe_parse(in->source,in->bytes,&p)!=KWIN_PE_OK || memcmp(&p,in->plan,sizeof p) ||
        p.image_size!=KFX_SIZE || p.entry_rva!=0x3aeb0 || p.section_count!=8 ||
        p.image_base!=KFX_BASE || p.iat_rva!=0x6f9d8 || p.iat_size!=0xab8 ||
        p.reloc_rva!=0x109000 || p.reloc_size!=0x4ac || p.directory_mask!=0x367f ||
        kwin_lcfg_inspect(in->plan,in->image,in->length,KFX_BASE,g)!=KWIN_LCFG_PROTECTION_REQUIRED ||
        g->guard_flags!=0x500 || g->gfids_count!=303 || g->gfids_stride!=4 ||
        g->gfids_rva!=0x6d4ec || g->cookie_rva!=0x75040 || g->taken_iat_count!=1 ||
        g->taken_iat_rva!=0x6d9a8 || kd32(in->image+0x6d9a8)!=0x6faf0 ||
        g->slot_rva[KWIN_LCFG_CHECK]!=0x6d9b0 || g->slot_rva[KWIN_LCFG_DISPATCH]!=0x6d9c0 ||
        kwin_lcfg_conflicts(g,p.iat_rva,p.iat_size)) return false;
    const u8 *t=in->image+0x68b30;
    return kd64(t)==KFX_BASE+0x7a000 && kd64(t+8)==KFX_BASE+0x7a021 &&
        kd64(t+16)==KFX_BASE+0x755a0 && kd64(t+24)==KFX_BASE+0x6da38 &&
        !kd32(t+32) && kd32(t+36)==0x400000 && !kd32(in->image+0x755a0) &&
        kd64(in->image+0x6da38)==KFX_BASE+0x34a80 &&
        kd64(in->image+0x6da40)==KFX_BASE+0x38120 && !kd64(in->image+0x6da48) &&
        kdrun(in->plan,0x34a80,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W) &&
        kdrun(in->plan,0x38120,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W) &&
        kdrun(in->plan,0x755a0,KWIN_PE_R|KWIN_PE_W,KWIN_PE_X)>=4 &&
        !kwin_lcfg_conflicts(g,0x755a0,4);
}
static bool fixups(const struct kwin_ff_pair_input *in,struct kwin_ff_main *proof) {
    /* At the preferred address, relocation arithmetic has delta zero.
     * Validate the entire file-backed DIR64 layout anyway, including
     * records for the original signed delay helper entries. */
    static const struct {u32 page,count;} blocks[]={
        {0x63000,3},{0x65000,68},{0x66000,128},{0x67000,176},
        {0x68000,81},{0x6d000,11},{0x75000,93},{0x7a000,1}
    };
    const struct kwin_pe_plan *p=in->plan;
    u32 off=p->reloc_rva,previous=0;
    for (u32 i=0;i<ARRAY_LEN(blocks);++i) {
        const struct kwin_pe_section *sec=p->sections+(i==7?5:i==6?2:1);
        u32 page=blocks[i].page,count=blocks[i].count,length=8+2*((count+1)&~1u);
        if (!kdspan(off,length,KFX_SIZE) || sec->flags&KWIN_PE_X ||
            !kdspan(sec->file_offset,sec->file_size,KFX_RAW)) return false;
        const u8 *b=in->image+off;
        if (kd32(b)!=page || kd32(b+4)!=length || ((count&1)&&kd16(b+8+2*count))) return false;
        for (u32 j=0;j<count;++j) {
            u16 fix=kd16(b+8+2*j);
            u32 addr=page+(fix&4095u);
            if ((fix>>12)!=10 || (addr&7) || addr<=previous || addr<sec->rva ||
                !kdspan(addr-sec->rva,8,sec->file_size) ||
                kdintersects(addr,8,p->iat_rva,p->iat_size)) return false;
            u64 val=kd64(in->source+sec->file_offset+addr-sec->rva);
            if (val<KFX_BASE || val-KFX_BASE>=KFX_SIZE || kd64(in->image+addr)!=val) return false;
            previous=addr;
            ++proof->fixups;
        }
        off+=length;
    }
    return off==p->reloc_rva+p->reloc_size && proof->fixups==561;
}
static bool delay_ok(const struct kwin_ff_pair_input *in,const struct kwin_lcfg *g,
                     struct kwin_delay_plan *d,struct kwin_ff_main *proof) {
    static const struct {const char *dll; u32 iat,n;} delays[]={
        {"advapi32.dll",0x75270,54},{"oleaut32.dll",0x75428,5},{"ole32.dll",0x75458,6},
        {"userenv.dll",0x75490,1},{"shell32.dll",0x754a0,2},{"winmm.dll",0x754b8,1},
        {"user32.dll",0x754c8,9}
    };
    static const u16 ordinals[]={327,2,6,9,8};
    if (kwin_delay_inspect(in->plan,in->image,in->length,KFX_BASE,d)!=KWIN_DELAY_OK ||
        d->tables!=ARRAY_LEN(delays) || d->slots!=78 || d->ordinals!=5) return false;
    for (u32 i=0;i<d->tables;++i) {
        const struct kwin_delay_table *t=d->table+i;
        u32 n=8*(t->count+1);
        if (strcasecmp((const char *)in->image+t->dll,delays[i].dll) ||
            t->handle!=0x75238+8*i || t->iat!=delays[i].iat || t->count!=delays[i].n ||
            t->first!=proof->delayed || kwin_lcfg_conflicts(g,t->handle,8) ||
            kwin_lcfg_conflicts(g,t->iat,n) || kdintersects(0x755a0,4,t->handle,8) ||
            kdintersects(0x755a0,4,t->iat,n) || kd64(in->image+t->handle)) return false;
        for (u32 j=0;j<t->count;++j) {
            const struct kwin_delay_slot *a=d->slot+t->first+j;
            if (a->ordinal!=(i==1?ordinals[j]:0u) ||
                !kdrun(in->plan,a->initial,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W) ||
                kd64(in->image+t->iat+8*j)!=KFX_BASE+a->initial) return false;
            ++proof->delayed;
        }
    }
    return proof->delayed==78;
}
static bool sites(const struct kwin_ff_pair_input *in,const struct row *r,u32 iat) {
    /* The release still imports calloc even though link-time DCE left
     * no direct RIP-relative consumer in firefox.exe. Resolve its exact
     * original export anyway; do not infer a general indirect call. */
    if (!r->n) return iat==0x6fb38 && r->module==3 && r->ordinal==393 &&
        r->rva==0x3e0c0 && !strcmp(r->name,"calloc") && !r->width;
    if (r->first>=ARRAY_LEN(refs) || r->n>ARRAY_LEN(refs)-r->first) return false;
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
            if (r->n!=1 || !((iat==0x6fb18 && opcode==0x4c8b3d && a->pc==0x2318e) ||
                (iat==0x6fd58 && opcode==0x488b05 && a->pc==0x43445))) return false;
        } else if (opcode!=0xff15 && opcode!=0xff25 && opcode!=0x48ff25) {
            /* The manifest additionally pins each exact consumer RVA,
             * register encoding and destination slot. */
            if (iat==0x6faf0 && opcode==0x488b05 && a->pc==0x40264) continue;
            if ((iat!=0x6fb40 && iat!=0x6fb58 && iat!=0x6fd38 && iat!=0x6fdb0) ||
                (opcode!=0x488b1d && opcode!=0x4c8b35 && opcode!=0x4c8b3d &&
                 opcode!=0x4c8b25 && opcode!=0x488b3d)) return false;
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
        kwin_crt_export_find(exports,NULL,(u16)r->ordinal)!=e || !sites(in+4,r,iat))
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
/* The pinned mozglue export table contains code as well as data. It
 * is not a generic code-only DLL. Validate sorted names, distinct exact
 * ordinals, each target's section role and the expected 409+30 split.
 * No export table grants CFG authority or executable rights. */
bool kwin_ff_glue_exports(const struct kwin_ff_pair_input *in,u32 *directory,u32 *bytes) {
    if (!in || !in->image || !in->plan || in->length!=KFM_SIZE ||
        in->plan->image_size!=KFM_SIZE || !directory || !bytes ||
        !digest(in->image,KFM_SIZE,"3f3b8f05c88c7ca0daf3feab953266ac9309ccdc7d982792d82875e97ec7418b"))
        return false;
    const u8 *p=in->image;
    const struct kwin_pe_plan *plan=in->plan;
    const u32 dir=0xa2962,size=0x6fb9,nt=kd32(p+60);
    if (!kdspan(nt,24+120,plan->headers_size) || kd32(p+nt+24+112)!=dir ||
        kd32(p+nt+24+116)!=size || kdrun(plan,dir,KWIN_PE_R,KWIN_PE_W|KWIN_PE_X)<size ||
        kd32(p+dir+12)!=0xa298a || memcmp(p+0xa298a,"mozglue.dll",12) ||
        kd32(p+dir+16)!=1 || kd32(p+dir+20)!=439 || kd32(p+dir+24)!=439 ||
        kd32(p+dir+28)!=0xa2996 || kd32(p+dir+32)!=0xa3072 || kd32(p+dir+36)!=0xa374e)
        return false;
    const char *last=NULL;
    const struct kwin_pe_section *data=plan->sections+2;
    if (plan->section_count!=7 || data->rva!=0xae000 || data->size!=15508 ||
        data->file_size!=1536 || data->flags!=(KWIN_PE_R|KWIN_PE_W)) return false;
    u32 code=0,initialized=0,zeroed=0;
    for (u32 j=0;j<439;++j) {
        u32 f=kd32(p+0xa2996+4*j),n=kd32(p+0xa3072+4*j);
        if (kd16(p+0xa374eu+2*j)!=j || n<dir || n>=dir+size ||
            !kdascii(p+n,dir+size-n,KWIN_LINK_MAX_NAME) ||
            (last && kdcmp(last,(const char *)(p+n))>=0)) return false;
        last=(const char *)(p+n);
        if (f>=0x1000 && f<0x1000+598324 && kdrun(plan,f,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W))
            ++code;
        else if (f>=data->rva && f-data->rva<data->size) {
            if (f-data->rva<data->file_size) ++initialized;
            else if (!p[f]) ++zeroed;
            else return false;
        }
        else return false;
    }
    *directory=dir;
    *bytes=size;
    return code==409 && initialized==2 && zeroed==28;
}
static bool glue_local(const struct kwin_ff_pair_input *in,const struct row *r,u32 iat) {
    if (r->module!=3 || !r->ordinal || r->ordinal>439 || !sites(in+4,r,iat)) return false;
    const u8 *p=in[3].image;
    u32 j=r->ordinal-1;
    if (kd32(p+0xa2996+4*j)!=r->rva || kd16(p+0xa374eu+2*j)!=j ||
        strcmp((const char *)p+kd32(p+0xa3072+4*j),r->name)) return false;
    if (r->width)
        return iat==0x6fb18 && r->rva==0xb138c && r->ordinal==334 &&
            r->gfid==255 && r->width==4 && bss(in[3].plan,r->rva,4);
    if (r->gfid || !kdrun(in[3].plan,r->rva,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)) return false;
    for (u32 k=0;k<553;++k) if (kd32(p+0xa1bb4+4*k)==r->rva) return true;
    return false;
}
/* Link-time identical-code folding and the three NT lock/CV aliases
 * are present in this exact import graph. No other duplicate allowed. */
static bool allowed_alias(u32 a,u32 b) {
    static const u32 pairs[][2]={
        {0x6f9f0,0x6fa08},{0x6f9f8,0x6fa00},{0x6f9f8,0x6fa10},{0x6fa00,0x6fa10},
        {0x6fd48,0x6fd60},{0x6fd48,0x6fd90},{0x6fd60,0x6fd90},{0x6fda8,0x6fdb8},
        {0x6fbd0,0x6fde0},{0x6fc68,0x700d0},{0x6fc98,0x701e0}
    };
    for (u32 i=0;i<ARRAY_LEN(pairs);++i)
        if (a==pairs[i][0] && b==pairs[i][1]) return true;
    return false;
}
static bool inspect(const kwin_vm *vm,const struct kwin_ff_pair_input *in,
                    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
                    struct kwin_crt_exports *exports,struct kwin_ff_main *proof) {
    static const u64 bases[]={KFR_BASE,KFP_BASE,KFC_BASE,KFM_BASE};
    const struct kwin_ff_pair_input *input=in+4;
    u32 dir,size;
    if (!kwin_ff_glue_exports(in+3,&dir,&size)) return false;
    if (kwin_link_inspect(input->plan,input->image,input->length,ws)!=KWIN_LINK_OK ||
        ws->table_count!=ARRAY_LEN(tables) || ws->slot_count!=KFX_COUNT) return false;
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
            if (pos>=KFX_COUNT || !ws->slots[pos].name_bytes || ws->slots[pos].target) return false;
            const struct row *r=rows+pos;
            const char *name=(const char *)input->image+ws->slots[pos].name_rva+2;
            if (strcmp(r->name,name) || r->module!=m) return false;
            const u32 slot=t->iat+j*8;
            proof->offsets[pos]=slot;
            u64 addr=0;
            if (m<4) {
                if (r->op || r->first!=proof->sites ||
                    !(m==3?glue_local(in,r,slot):local(in,exports,&guard,r,slot))) return false;
                addr=bases[m]+r->rva;
                if (r->width) ++proof->data; else ++proof->code;
                proof->sites+=r->n;
            } else {
                if (r->rva || !lookup(ctx,dll,name,0,&addr)) return false;
                if (!addr) continue;
                if (!bridge(vm,r->op,addr)) return false;
                const u64 existing=kwin_ff_moz_service(&proof->moz,"kernel32.dll",name,0);
                if (existing && addr!=existing) return false;
                ++proof->external;
            }
            for (u32 k=0;k<pos;++k) if (proof->addresses[k]==addr &&
                !allowed_alias(proof->offsets[k],slot)) return false;
            proof->addresses[pos]=addr;
        }
    }
    return pos==KFX_COUNT && proof->code==86 && proof->data==2 &&
        proof->sites==ARRAY_LEN(refs);
}
bool kwin_ff_main_audit(const kwin_vm *vm,const struct kwin_ff_pair_input in[5],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    struct kwin_ff_main *out) {
    struct kwin_lcfg g;
    if (!vm || !lookup || !inputs_ok(in,ws,out,NULL,0) || !image_ok(in+4,&g)) return false;
    struct kwin_ff_main *proof=kmalloc_try(sizeof *proof);
    if (!proof) return false;
    memset(proof,0,sizeof *proof);
    struct kwin_crt_exports *x=kmalloc_try(sizeof *x);
    struct kwin_delay_plan *d=kmalloc_try(sizeof *d);
    const bool ok=x && d && kwin_ff_moz_audit(vm,in,ws,lookup,ctx,&proof->moz) &&
        fixups(in+4,proof) && delay_ok(in+4,&g,d,proof) && inspect(vm,in,ws,lookup,ctx,x,proof);
    if (ok) *out=*proof;
    if (x) kfree(x);
    if (d) kfree(d);
    kfree(proof);
    return ok;
}
bool kwin_ff_main_complete(const struct kwin_ff_main *s) {
    return s && kwin_ff_moz_complete(&s->moz) && s->external==KFX_COUNT-KFX_LOCAL &&
        s->code==86 && s->data==2 && s->sites==ARRAY_LEN(refs) && s->fixups==561 && s->delayed==78;
}
bool kwin_ff_main_permits(const struct kwin_ff_main *s,u64 op) {
    if (!kwin_ff_main_complete(s) || op<KWIN_OP_LOW || op>=KWIN_OP_END) return false;
    if (kwin_ff_moz_permits(&s->moz,op)) return true;
    for (u32 j=0;j<KFX_COUNT;++j)
        if (rows[j].module==4 && rows[j].op==op)
            return s->addresses[j]==kwin_invoke_address((u32)op);
    return false;
}
const char *kwin_ff_main_route(const char *contract,const char *name) {
    if (!contract || !name) return NULL;
    if (kwin_ff_moz_route(contract,name)) return "kernel32.dll";
    u32 pos=0;
    for (u32 i=0;i<ARRAY_LEN(tables);++i) {
        const struct table *t=tables+i;
        if (t->module==4 && !strcmp(contract,t->dll) &&
            !strncmp(contract,"api-ms-",7)) {
            for (u32 j=0;j<t->count;++j) if (rows[pos+j].op && !strcmp(rows[pos+j].name,name))
                return "kernel32.dll";
            return NULL;
        }
        pos+=t->count;
    }
    return NULL;
}
u64 kwin_ff_main_service(void *ctx,const char *dll,const char *name,u16 ordinal) {
    const struct kwin_ff_main *s=ctx;
    if (!kwin_ff_main_complete(s) || !dll || !name || ordinal) return 0;
    bool kernel=!strcmp(dll,"kernel32.dll");
    if (!kernel && strcmp(dll,"ntdll.dll") && strcmp(dll,"shlwapi.dll")) return 0;
    u64 va=kwin_ff_moz_service((void *)&s->moz,dll,name,0);
    if (va) return va;
    u32 pos=0;
    for (u32 i=0;i<ARRAY_LEN(tables);++i) {
        const struct table *t=tables+i;
        if (t->module==4 && (!strcmp(dll,t->dll) || (kernel && !strncmp(t->dll,"api-ms-",7)))) {
            for (u32 j=0;j<t->count;++j) {
                const struct row *r=rows+pos+j;
                if (!strcmp(r->name,name) && kwin_ff_main_permits(s,r->op))
                    return s->addresses[pos+j];
            }
        }
        pos+=t->count;
    }
    return 0;
}
bool kwin_ff_main_bind(const kwin_vm *vm,const struct kwin_ff_pair_input in[5],
    struct kwin_link_workspace *ws,kwin_ff_runtime_lookup lookup,void *ctx,
    u8 *dest,size_t bytes,struct kwin_ff_main *out) {
    if (!dest || !inputs_ok(in,ws,out,dest,bytes)) return false;
    struct kwin_ff_main *s=kmalloc_try(sizeof *s);
    u8 *buf=kmalloc_try(KFX_ALL);
    bool ok=false;
    if (!s || !buf || !kwin_ff_main_audit(vm,in,ws,lookup,ctx,s) ||
        !kwin_ff_main_complete(s)) goto leave;
    struct kwin_ff_moz moz;
    if (!kwin_ff_moz_bind(vm,in,ws,lookup,ctx,buf,KFM_ALL,&moz) ||
        memcmp(&s->moz,&moz,sizeof moz)) goto leave;
    u8 *exe=buf+KFM_ALL;
    memcpy(exe,in[4].image,KFX_SIZE);
    /* A second resolution audit must agree before the sole commit.
     * Do not pass BSS imports through the code-only generic resolver. */
    struct kwin_ff_main *second=kmalloc_try(sizeof *second);
    if (!second) goto leave;
    bool equal=kwin_ff_main_audit(vm,in,ws,lookup,ctx,second) && !memcmp(second,s,sizeof *s);
    kfree(second);
    if (!equal) goto leave;
    for (u32 i=0;i<KFX_COUNT;++i) {
        u32 off=s->offsets[i];
        if (!s->addresses[i] || off<0x6f9d8 || off>0x70488 || (off&7)) goto leave;
        kdput64(exe+off,s->addresses[i]);
    }
    if (memcmp(exe,in[4].image,0x6f9d8) ||
        memcmp(exe+0x70490,in[4].image+0x70490,KFX_SIZE-0x70490)) goto leave;
    for (u32 i=0;i<ARRAY_LEN(tables);++i)
        if (kd64(exe+tables[i].iat+8*tables[i].count)) goto leave;
    memcpy(dest,buf,KFX_ALL);
    *out=*s;
    ok=true;
leave:
    if (s) kfree(s);
    if (buf) kfree(buf);
    return ok;
}

/* Registry walk is deliberately separate from the constructor above.
 * No 32-bit pointer or caller-provided IAT is executed. Resolve the 806
 * names independently via the module registry, including all six BSS
 * exports, without misclassifying data as a code callback. Validate the
 * whole graph before committing any IAT or dependency. The temporary
 * view is unobservable by the guest and does not change the live router. */
static bool reg_exports(const struct kwin_dll_module *m) {
    u32 a=m->directory,n=m->directory_bytes;
    const u8 *p=m->image;
    if (!p || !m->plan || n<40 || !kdspan(a,n,m->image_size) ||
        kdrun(m->plan,a,KWIN_PE_R,KWIN_PE_W|KWIN_PE_X)<n ||
        !m->functions || m->functions>KWIN_DLL_MAX_EXPORTS || !m->names ||
        m->names>m->functions || m->eat<a || m->npt<a || m->ordinal_table<a ||
        !kdspan(m->eat-a,4*m->functions,n) || !kdspan(m->npt-a,4*m->names,n) ||
        !kdspan(m->ordinal_table-a,2*m->names,n) ||
        m->first_ordinal!=kd32(p+a+16) || m->functions!=kd32(p+a+20) ||
        m->names!=kd32(p+a+24) || m->eat!=kd32(p+a+28) ||
        m->npt!=kd32(p+a+32) || m->ordinal_table!=kd32(p+a+36)) return false;
    const char *last=NULL;
    for (u32 j=0;j<m->names;++j) {
        u32 name=kd32(p+m->npt+4*j),index=kd16(p+m->ordinal_table+2*j);
        if (index>=m->functions || name<a || name-a>=n ||
            !kdascii(p+name,n-(name-a),KWIN_LINK_MAX_NAME) ||
            (last && kdcmp(last,(const char *)(p+name))>=0)) return false;
        u32 at=kd32(p+m->eat+4*index);
        /* These four authenticated release DLLs have no forwarders. */
        if (!at || at>=m->image_size || (at>=a && at-a<n)) return false;
        last=(const char *)(p+name);
    }
    return true;
}
struct reg_image {
    u32 index,bytes,count,edges;
    const char *name;
    u64 base;
    const u32 *offsets;
    const u64 *addresses;
};
static bool reg_links(const struct kwin_ff_main *proof,struct kwin_dll_registry *v,
                      const struct reg_image *image,struct kwin_link_workspace *ws) {
    struct kwin_dll_module *m=v->modules+image->index;
    if (kwin_link_inspect(m->plan,m->image,m->image_size,ws)!=KWIN_LINK_OK ||
        ws->slot_count!=image->count) return false;
    u32 pos=0,edges=0,shlwapi=0;
    for (u32 j=0;j<ws->table_count;++j) {
        const struct kwin_link_table *t=ws->tables+j;
        char dll[KWIN_LINK_MAX_DLL];
        if (!kdbasename((const char *)m->image+t->dll,t->dll_bytes,dll) ||
            t->bytes<16 || (t->bytes&7) || kd64(m->image+t->iat+t->bytes-8)) return false;
        for (u32 k=2;k<6;++k)
            if (!strcmp(v->modules[k].name,dll)) edges|=1u<<k;
        for (u32 k=0;k<t->bytes-8;k+=8,++pos) {
            if (pos>=image->count || image->offsets[pos]!=t->iat+k || !ws->slots[pos].name_bytes ||
                ws->slots[pos].target || !image->addresses[pos]) return false;
            const char *name=(const char *)m->image+ws->slots[pos].name_rva+2;
            u64 va;
            if (!strcmp(dll,"shlwapi.dll")) {
                /* Three exact typed path APIs have no dynamic module
                 * handle in this profile. Do not invent a loaded module. */
                if (image->index || t->iat!=0x6fce8 || t->bytes!=32 ||
                    strcmp(name,rows[pos].name) || !rows[pos].op) return false;
                va=kwin_ff_main_service((void *)proof,dll,name,0);
                ++shlwapi;
            } else va=kwin_dll_resolve(v,dll,name,0);
            if (!va || va!=image->addresses[pos]) return false;
        }
    }
    if (pos!=image->count || edges!=image->edges || shlwapi!=(image->index?0u:3u))
        return false;
    m->dependencies=edges;
    return true;
}
static bool separate(const void *a,size_t na,const void *b,size_t nb) {
    uintptr_t x=(uintptr_t)a,y=(uintptr_t)b;
    return x && y && x<=UINTPTR_MAX-na && y<=UINTPTR_MAX-nb &&
        (x+na<=y || y+nb<=x);
}
bool kwin_ff_main_registry(const struct kwin_ff_main *proof,struct kwin_dll_registry *r,
                          struct kwin_dll_registry *view,struct kwin_link_workspace *ws) {
    if (!kwin_ff_main_complete(proof) || !r || !view || !ws || r->linked || r->failed ||
        r->initializing || !r->builtin || !r->route || r->ctx || r->count!=12 ||
        r->modules[1].kind!=KWIN_DLL_BUILTIN || r->modules[1].base!=KWIN_THUNK_VA ||
        r->modules[1].image_size!=8192 || strcmp(r->modules[1].name,"kernel32.dll") ||
        r->modules[6].kind!=KWIN_DLL_BUILTIN || r->modules[6].base!=0x60014000 ||
        r->modules[6].image_size!=4096 || strcmp(r->modules[6].name,"ntdll.dll")) return false;
    const struct kwin_ff_trio *t=&proof->moz.trio;
    const struct kwin_ff_pair *p=&t->pair;
    const struct reg_image image[]={
        {2,KFR_SIZE,KFR_COUNT,0,"vcruntime140.dll",KFR_BASE,p->first.offsets,p->first.addresses},
        {3,KFP_SIZE,KFP_COUNT,4,"vcruntime140_1.dll",KFP_BASE,p->offsets,p->addresses},
        {4,KFC_SIZE,KFC_COUNT,12,"msvcp140.dll",KFC_BASE,t->offsets,t->addresses},
        {5,KFM_SIZE,KFM_COUNT,28,"mozglue.dll",KFM_BASE,proof->moz.offsets,proof->moz.addresses},
        {0,KFX_SIZE,KFX_COUNT,60,"firefox.exe",KFX_BASE,proof->offsets,proof->addresses}
    };
    struct region { const void *ptr; size_t len; };
    struct region regions[4+2*ARRAY_LEN(image)]={{proof,sizeof *proof},{r,sizeof *r},
                                                  {view,sizeof *view},{ws,sizeof *ws}};
    for (u32 j=0;j<ARRAY_LEN(image);++j) {
        const struct reg_image *a=image+j;
        const struct kwin_dll_module *m=r->modules+a->index;
        if (!m->pinned || !m->refs || !m->plan || !m->image || m->image_size!=a->bytes ||
            m->plan->image_size!=a->bytes || m->plan->entry_rva!=m->entry_rva ||
            m->base!=a->base || m->kind!=(a->index?KWIN_DLL_PRIVATE:KWIN_DLL_MAIN) ||
            !kdvalid(m->plan,a->bytes) || !kdascii((const u8 *)m->name,sizeof m->name,sizeof m->name) ||
            strcmp(m->name,a->name) || (a->index && !reg_exports(m))) return false;
        regions[4+2*j]=(struct region){m->image,m->image_size};
        regions[5+2*j]=(struct region){m->plan,sizeof *m->plan};
    }
    for (u32 j=0;j<ARRAY_LEN(regions);++j) for (u32 k=0;k<j;++k)
        if (!separate(regions[j].ptr,regions[j].len,regions[k].ptr,regions[k].len)) return false;
    *view=*r;
    view->builtin=kwin_ff_main_service;
    view->route=kwin_ff_main_route;
    view->ctx=(void *)proof;
    for (u32 j=0;j<ARRAY_LEN(image);++j)
        if (!reg_links(proof,view,image+j,ws)) return false;
    if (!kwin_dll_order(view) || view->order_count!=4) return false;
    for (u32 j=0;j<4;++j) if (view->order[j]!=j+2) return false;
    for (u32 j=0;j<ARRAY_LEN(image);++j) {
        const struct reg_image *a=image+j;
        struct kwin_dll_module *m=r->modules+a->index;
        m->dependencies=view->modules[a->index].dependencies;
        for (u32 k=0;k<a->count;++k) kdput64(m->image+a->offsets[k],a->addresses[k]);
    }
    memcpy(r->order,view->order,view->order_count);
    r->order_count=view->order_count;
    r->linked=true;
    *view=*r;
    return true;
}
