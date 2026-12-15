#ifdef KWIN_FF_TRIO_ENABLED
#include "kwin_ff_trio_run.h"
#ifdef KWIN_FF_MOZ_ENABLED
#include "kwin_ff_quad.h"
#ifdef KWIN_FF_EXE_ENABLED
#include "kwin_ff_exe.h"
#endif
#endif
#endif
/*
 * Offline KamenOS admission path for the five original images of the Mozilla launch graph.
 * No general-purpose EXE launch. All data remains unpublished until every
 * required provider, mitigation, callback and process policy can be enforced.
 * A rejection does not authorize even one instruction or a TLS callback.
 */
#include "k.h"
#include "kwin_bind.h"
#include "kwin_load_config.h"
#include "kwin_pe_exports.h"
#include "kwin_ff_namespace.h"
#include "kwin_ff_five.h"
#include "kwin_ff_gate.h"
#include "kwin_ff_order.h"
#include "kwin_ff_live.h"
#include "kwin_ff_runtime.h"
#ifdef KWIN_FF_DUO_ENABLED
#include "kwin_ff_duo.h"
#endif
#ifdef KWIN_FF_LEAF_ENABLED
#include "kwin_ff_leaf.h"
#endif
#include "kwin_crt_exports.h"
#include "kwin_crt_guard.h"
#include "../dll/kwin_bytes.h"
#include "../delay/kwin_delay.h"
#include <bearssl_hash.h>

extern const u8 kwin_ff_wer_identity[32];
extern const u8 kwin_ff_original_0[],kwin_ff_original_0_end[];
extern const u8 kwin_ff_original_1[],kwin_ff_original_1_end[];
extern const u8 kwin_ff_original_2[],kwin_ff_original_2_end[];
extern const u8 kwin_ff_original_3[],kwin_ff_original_3_end[];
extern const u8 kwin_ff_original_4[],kwin_ff_original_4_end[];
/* Private placements, not host mappings. Three of the four supplied DLLs
 * must be relocated off the shared preferred VA 0x180000000. */
static const u64 bases[]={0x140000000ull,0x180000000ull,0x181000000ull,0x182000000ull,0x183000000ull};
struct source {
    const char *name,*digest;
    const u8 *start,*end;
    u32 bytes;
};
static const struct source input[]={
    {"firefox.exe","6a6175344a8cb4215d3c5202f718531adc0c13828e36f47a13a934cee61c0c7b",
        kwin_ff_original_0,kwin_ff_original_0_end,1081984},
    {"mozglue.dll","b70e0997bd8e7ea3e5caf90c84e33c07272e1ee11dba21ab16b596111019b2c4",
        kwin_ff_original_1,kwin_ff_original_1_end,736384},
    {"msvcp140.dll","7c26614e1d733892c2deac7e245ce115504b1d80592dd0a01b08e3e5a55f89ca",
        kwin_ff_original_2,kwin_ff_original_2_end,643512},
    {"vcruntime140.dll","d1f4225df2cd877dbf130d5668a021dce3f94118455ff5ec952061c30afc9ce7",
        kwin_ff_original_3,kwin_ff_original_3_end,178616},
    {"vcruntime140_1.dll","a7146c08f89fe5b04541ab507cdb59ff7b44534d4ba3c668a426c6450a03434e",
        kwin_ff_original_4,kwin_ff_original_4_end,50112}
};

struct inert {
    struct kwin_pe_plan pe;
    struct kwin_lcfg config;
    struct kwin_crt_guard crt;
    enum kwin_crt_status crt_protection;
    struct kwin_link_workspace imports;
    struct kwin_delay_plan delay;
    u8 *image;
    u32 tls_slot;
    enum kwin_lcfg_status protection;
};
struct counts {
    u32 dll_code,dll_data,rx,missing;
    char first_dll[KWIN_LINK_MAX_DLL];
    const char *first_symbol;
};
struct pending {
    struct inert file[ARRAY_LEN(input)];
    struct kwin_crt_exports crt[3];
    struct kwin_five_guard guard;
    struct kwin_ff_order startup;
    u32 dependencies[KWIN_FIVE_IMAGES];
    struct kwin_guard_copy copies[KWIN_FIVE_IMAGES];
    struct kwin_pe_exports glue;
    struct kwin_ff_namespace providers;
    kwin_vm *vm;
    struct counts found[ARRAY_LEN(input)];
};
static bool verify_source(const struct source *s) {
    if ((uintptr_t)s->end<(uintptr_t)s->start ||
        (uintptr_t)s->end-(uintptr_t)s->start!=s->bytes) return false;
    br_sha256_context ctx;
    u8 sum[32];
    char hex[65];
    const char *digits="0123456789abcdef";
    br_sha256_init(&ctx);
    br_sha256_update(&ctx,s->start,s->bytes);
    br_sha256_out(&ctx,sum);
    for (u32 j=0;j<sizeof sum;j++) {
        hex[2*j]=digits[sum[j]>>4]; hex[2*j+1]=digits[sum[j]&15];
    }
    hex[64]=0;
    if (strcmp(hex,s->digest)) return false;
    klog("KWIN-FF: source %s bytes=%u sha256=%s",s->name,s->bytes,hex);
    return true;
}

/* Index is a writable slot despite belonging to a mostly readonly TLS
 * description. Check it as a future write range; no TLS installation or
 * callback occurs here. The static TLS backend must also validate templates,
 * allocate independent TEBs and record the eventual callback order. */
static bool tls_slot(struct inert *d) {
    const struct kwin_pe_plan *p=&d->pe;
    if (p->headers_size<64 || !(p->directory_mask&(1u<<9))) return false;
    u32 nt=kd32(d->image+60);
    if (!kdspan(nt,24+112+10*8,p->headers_size)) return false;
    const u8 *dir=d->image+nt+24+112+9*8;
    u32 loc=kd32(dir);
    if (kd32(dir+4)!=40 || kddata(p,loc)<40) return false;
    u64 va=kd64(d->image+loc+16);
    if (va<p->image_base || va-p->image_base>p->image_size-4 || (va&3)) return false;
    u32 rva=(u32)(va-p->image_base);
    for (u32 i=0;i<p->section_count;i++) {
        const struct kwin_pe_section *s=&p->sections[i];
        if (s->flags==(KWIN_PE_R|KWIN_PE_W) && rva>=s->rva && kdspan(rva-s->rva,4,s->size)) {
            if (kwin_lcfg_conflicts(&d->config,rva,4) ||
                kdintersects(rva,4,p->iat_rva,p->iat_size)) return false;
            d->tls_slot=rva;
            return true;
        }
    }
    return false;
}

static bool aliases(const struct inert *d,u32 rva,u32 size) {
    if (kwin_lcfg_conflicts(&d->config,rva,size) ||
        kdintersects(d->tls_slot,4,rva,size) ||
        kdintersects(d->pe.iat_rva,d->pe.iat_size,rva,size)) return true;
    for (u32 j=0;j<d->delay.tables;++j) {
        const struct kwin_delay_table *t=&d->delay.table[j];
        if (kdintersects(rva,size,t->handle,8) ||
            kdintersects(rva,size,t->iat,(t->count+1)*8)) return true;
    }
    return false;
}

static const char *inspect(struct inert *d,u32 i) {
    struct kwin_pe_plan *p=&d->pe;
    const struct source *s=&input[i];
    if (kwin_pe_parse(s->start,s->bytes,p)!=KWIN_PE_OK) return "parse";
    /* Only the five authenticated release images of the launch dependency closure.
     * Retain W^X, executable entry and all declared mandatory directories. */
    if (p->image_size<4096 || p->image_size>(2u<<20) || !p->entry_rva ||
        p->directory_mask!=(i<2?0x367fu:0x147fu) ||
        p->image_base!=(i?bases[1]:bases[0]) || !!(p->characteristics&0x2000u)!=!!i ||
        !kdrun(p,p->entry_rva,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)) return "layout";
    d->image=kmalloc_try(p->image_size);
    if (!d->image) return "memory";
    if (kwin_pe_stage(s->start,s->bytes,p,bases[i],d->image,p->image_size)) return "stage";
    if (kwin_link_inspect(p,d->image,p->image_size,&d->imports)!=KWIN_LINK_OK) return "imports";
    if (i>=2) {
        d->crt_protection=kwin_crt_inspect(p,d->image,p->image_size,bases[i],&d->crt);
        if (d->crt_protection!=KWIN_CRT_PROTECTION_REQUIRED) return "crt-config";
        if (kwin_crt_conflicts(&d->crt,p->iat_rva,p->iat_size)) return "crt-iat";
        klog("KWIN-FF: pe %s image=%u base=%lx entry=%x dirs=%x normal=%u delay=0 ordinals=0 cfg=%u",
             s->name,p->image_size,bases[i],p->entry_rva,p->directory_mask,
             d->imports.slot_count,d->crt.gfids_count);
        return NULL;
    }
    if (kwin_delay_inspect(p,d->image,p->image_size,p->image_base,&d->delay)!=KWIN_DELAY_OK)
        return "delay";
    d->protection=kwin_lcfg_inspect(p,d->image,p->image_size,p->image_base,&d->config);
    if (d->protection!=KWIN_LCFG_PROTECTION_REQUIRED) return "load-config";
    if (!tls_slot(d)) return "tls-index";
    if (kwin_lcfg_conflicts(&d->config,p->iat_rva,p->iat_size)) return "iat-overlap";
    for (u32 j=0;j<d->delay.tables;j++) {
        const struct kwin_delay_table *t=&d->delay.table[j];
        u32 n=(t->count+1)*8;
        if (kwin_lcfg_conflicts(&d->config,t->handle,8) ||
            kwin_lcfg_conflicts(&d->config,t->iat,n) ||
            kdintersects(d->tls_slot,4,t->handle,8) ||
            kdintersects(d->tls_slot,4,t->iat,n)) return "delay-overlap";
    }
    klog("KWIN-FF: pe %s image=%u base=%lx entry=%x dirs=%x normal=%u delay=%u ordinals=%u cfg=%u",
         s->name,p->image_size,p->image_base,p->entry_rva,p->directory_mask,
         d->imports.slot_count,d->delay.slots,d->delay.ordinals,d->config.gfids_count);
    return NULL;
}
static bool stage_assets(struct kwin_ff_namespace *n,void *ctx) {
    struct pending *s=ctx;
    for (u32 j=0;j<ARRAY_LEN(input);j++)
        if (!kwin_ff_identity_add(&n->identity,j,input[j].name,input[j].start,
                                   input[j].bytes,input[j].digest)) return false;
    for (u32 j=0;j<KVER_IMAGES;j++) {
        if (!kwin_version_add(&n->versions,j,&s->file[j].pe,input[j].start,input[j].bytes)) return false;
    }
    return true;
}
static bool provider_namespace(struct pending *s) {
    if (!stage_assets(&s->providers,s)) return false;
    s->vm=kwin_vm_create();
    return s->vm && kwin_invoke_map(s->vm) &&
           kwin_ff_namespace_open(&s->providers,s->vm,&s->file[0].pe);
}
static bool runtime_lookup(void *ctx,const char *dll,const char *name,u16 ordinal,u64 *address) {
    return kwin_ff_namespace_lookup(ctx,dll,name,ordinal,address);
}
static bool runtime_leaf(struct pending *s) {
    struct inert *d=&s->file[3];
    struct kwin_ff_runtime proof;
    if (s->dependencies[3] || d->crt.eh_count!=15 ||
        !kwin_ff_runtime_audit(s->vm,&d->pe,input[3].start,input[3].bytes,d->image,
                               d->pe.image_size,&d->imports,runtime_lookup,&s->providers,&proof) ||
        proof.resolved!=s->found[3].rx || proof.resolved+s->found[3].missing!=KFR_COUNT)
        return false;
    u32 linked=0;
    if (proof.resolved==KFR_COUNT) {
        u8 *scratch=kmalloc_try(KFR_SIZE);
        if (!scratch) return false;
        bool ok=kwin_ff_runtime_bind(s->vm,&d->pe,input[3].start,input[3].bytes,d->image,
                    d->pe.image_size,&d->imports,runtime_lookup,&s->providers,scratch,KFR_SIZE);
        kfree(scratch);
        if (!ok) return false;
        linked=KFR_COUNT;
    }
    klog("KWIN-FF: runtime leaf=3 dir64=%u defaults=%u eh=%u typed=%u/%u private-iat=%u active=0",
         proof.fixups,proof.originals,d->crt.eh_count,proof.resolved,KFR_COUNT,linked);
    return true;
}
#ifdef KWIN_FF_DUO_ENABLED
static bool runtime_pair(struct pending *s) {
    struct kwin_ff_pair_input items[2];
    for (u32 j=0;j<2;++j) {
        struct inert *d=s->file+3+j;
        items[j]=(struct kwin_ff_pair_input){&d->pe,input[3+j].start,d->image,
                                            input[3+j].bytes,d->pe.image_size};
    }
    struct kwin_ff_pair proof;
    struct kwin_link_workspace *ws=&s->file[4].imports;
    if (s->dependencies[4]!=(1u<<3) || s->file[4].crt.eh_count!=6 ||
        !kwin_ff_pair_audit(s->vm,items,ws,runtime_lookup,&s->providers,&proof) ||
        proof.first.resolved!=s->found[3].rx || proof.external!=s->found[4].rx ||
        proof.local!=s->found[4].dll_code || proof.local!=KFP_LOCAL ||
        proof.external+proof.local+s->found[4].missing!=KFP_COUNT) return false;
    u32 committed=0;
    if (proof.first.resolved==KFR_COUNT && proof.external+proof.local==KFP_COUNT) {
        u8 *buf=kmalloc_try(KFR_SIZE+KFP_SIZE);
        if (!buf) return false;
        bool ok=kwin_ff_pair_bind(s->vm,items,ws,runtime_lookup,&s->providers,
                                 buf,KFR_SIZE,buf+KFR_SIZE,KFP_SIZE,&proof);
        kfree(buf);
        if (!ok) return false;
        committed=KFR_COUNT+KFP_COUNT;
    }
    klog("KWIN-FF: pair order=3,4 dir64=%u eh=%u services=%u direct=%u private-iat=%u active=0",
         proof.first.fixups+proof.fixups,s->file[3].crt.eh_count+s->file[4].crt.eh_count,
         proof.first.resolved+proof.external,proof.local,committed);
    return true;
}
#endif
static bool prepare_guard(struct pending *s) {
    /* Only the secondary copies receive cookies and the two loader-owned
     * guard pointers. The resulting signed-image VM is never activated. */
    struct kwin_guard_input in[KWIN_FIVE_IMAGES];
    for (u32 i=0;i<KWIN_FIVE_IMAGES;++i) {
        struct inert *d=&s->file[i];
        in[i]=(struct kwin_guard_input){&d->pe,d->image,d->pe.image_size,bases[i]};
    }
    if (!kwin_five_index(&s->guard,in)) return false;
    u32 count=s->guard.candidates;
    if (count!=1311 || s->guard.fid_suppressed!=6 ||
        s->guard.export_suppressed!=865 || s->guard.override_pending!=4) return false;
    klog("KWIN-FF: policy candidates=%u fid-denied=%u export-denied=%u override-pending=%u",
         count,s->guard.fid_suppressed,s->guard.export_suppressed,s->guard.override_pending);
    bool rng=kwin_guard_entropy_available();
    if (rng) {
        for (u32 i=0;i<KWIN_FIVE_IMAGES;i++) {
            u8 *buf=kmalloc_try(in[i].bytes);
            if (!buf) return false;
            memcpy(buf,in[i].image,in[i].bytes);
            s->copies[i]=(struct kwin_guard_copy){buf,in[i].bytes};
        }
        enum kwin_guard_status status=kwin_five_seed(&s->guard,in,s->copies);
        if (status==KWIN_GUARD_INVALID) return false;
        if (status==KWIN_GUARD_NO_ENTROPY) rng=false;
    }
    if (s->guard.seeded) {
        struct kwin_gate_proof proof;
        enum kwin_gate_status rc=kwin_ff_gate_probe(in,&proof);
        if (rc!=KWIN_GATE_REHEARSED) return false;
        klog("KWIN-FF: dryframe images=%u slots=%u check=%u dispatch=%u deny=%u negative=%u live=0",
             proof.images,proof.slots,proof.checked,proof.dispatched,proof.denied,proof.negative);
#if !defined(KWIN_FF_LEAF_ENABLED) && !defined(KWIN_FF_DUO_ENABLED) && !defined(KWIN_FF_TRIO_ENABLED)
        enum kwin_ff_setup setup=kwin_ff_order_prepare(&s->startup,s->vm,in,s->copies,
                                                       &s->guard,s->dependencies);
        if (setup!=KFF_SETUP_OK) {
            klog("KWIN-FF: startup failed=%u",(u32)setup);
            return false;
        }
        if (!kwin_crtinit_guard(&s->providers.crtinit,&s->startup.callbacks,
                                kwin_ff_live_target)) return false;
        if (!kwin_ff_local_guard(&s->providers.local,&s->startup.callbacks,
                                 kwin_ff_live_target)) return false;
        if (!kwin_nls_guard(&s->providers.nls,&s->startup.callbacks,
                            kwin_ff_live_target)) return false;
        const struct kwin_ff_order *o=&s->startup;
        if (!kwin_ff_unwind_bind(&s->providers.unwind,o) ||
            !kwin_ff_unwind_arm(&s->providers.unwind,&s->startup.callbacks,kwin_ff_live_image) ||
            !kwin_ff_unwind_wer(&s->providers.unwind,kwin_ff_wer_identity))
            return false;
        klog("KWIN-FF: startup order=%u,%u,%u,%u edges=%u tls=%u callbacks=%u steps=%u iat-ro=%u active=0",
             (u32)o->graph.order[0],(u32)o->graph.order[1],(u32)o->graph.order[2],(u32)o->graph.order[3],
             o->edges,o->tls_modules,o->tls.count,o->nsteps,o->readonly_iats);
#endif
        u64 pid=0;
        struct kwin_ff_live_proof live;
        if (!kwin_ff_namespace_lookup(&s->providers,"kernel32.dll","GetCurrentProcessId",0,&pid) ||
            !pid || !kwin_ff_live_control(&s->guard,pid,&live)) return false;
        klog("KWIN-FF: cfg-control cpl=3 check=%u dispatch=%u provider=%u deny=%u pe=0",
             live.check,live.dispatch,live.provider,live.denied);
    }
#ifdef KWIN_FF_TRIO_ENABLED
#ifdef KWIN_FF_MOZ_ENABLED
    klog("KWIN-MOZ: guard targets=%u entropy=%u seeded=%u",count,(u32)rng,(u32)s->guard.seeded);
#else
    klog("KWIN-TRIO: guard targets=%u entropy=%u seeded=%u",count,(u32)rng,(u32)s->guard.seeded);
#endif
#elif defined(KWIN_FF_DUO_ENABLED)
    klog("KWIN-DUO: guard targets=%u entropy=%u seeded=%u",count,(u32)rng,(u32)s->guard.seeded);
#elif defined(KWIN_FF_LEAF_ENABLED)
    klog("KWIN-LEAF: guard targets=%u entropy=%u seeded=%u",count,(u32)rng,(u32)s->guard.seeded);
#else
    klog("KWIN-FF: guard targets=%u entropy=%u seeded=%u enforcement=0",count,(u32)rng,(u32)s->guard.seeded);
#endif
    return true;
}
static bool local_target(struct pending *s,u32 target,const char *name,u16 ordinal,
                         struct counts *c) {
    const struct inert *d=&s->file[target];
    const struct kwin_pe_export *e=target==1?
        kwin_pe_export_find(&s->glue,name,ordinal):
        kwin_crt_export_find(&s->crt[target-2],name,ordinal);
    if (!e) return false;
    if (e->kind==KWIN_EXPORT_RX) {
        if (!kdrun(&d->pe,e->rva,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)) return false;
        c->dll_code++;
        return true;
    }
    /* Every data export used by this release is a BSS slot; reject other
     * classes, untrusted widths, mutable policy aliases and executable pages. */
    if (e->kind!=KWIN_EXPORT_BSS || !name) return false;
    u32 width;
    if (target==1) {
        width=4;
        if (e->ordinal!=334 || strcmp(name,"?sChildProcessType@startup@mozilla@@3W4GeckoProcessType@@A")
            || aliases(d,e->rva,width)) return false;
    } else {
        width=kwin_crt_launcher_width(&s->crt[target-2],e);
        if (!width || kwin_crt_conflicts(&d->crt,e->rva,width) ||
            kdintersects(d->pe.iat_rva,d->pe.iat_size,e->rva,width)) return false;
    }
    if ((width!=4 && width!=8) || (e->rva&(width-1)) || !kdspan(e->rva,width,d->pe.image_size))
        return false;
    for (u32 i=0;i<width;++i) if (d->image[e->rva+i]) return false;
    c->dll_data++;
    return true;
}

static bool relate(struct pending *s,u32 which) {
    const struct inert *d=&s->file[which];
    const struct kwin_link_workspace *w=&d->imports;
    struct counts *c=&s->found[which];

    u32 index=0;
    for (u32 i=0;i<w->table_count;i++) {
        const struct kwin_link_table *t=&w->tables[i];
        char dll[KWIN_LINK_MAX_DLL];
        if (!kdbasename((const char *)d->image+t->dll,t->dll_bytes,dll)) return false;
        for (u32 j=0;j+8<t->bytes;j+=8) {
            if (index>=w->slot_count) return false;
            const struct kwin_link_slot *a=&w->slots[index++];
            const char *name=a->name_bytes?(const char *)d->image+a->name_rva+2:NULL;
            u16 ordinal=name?0:(u16)a->name_rva;
            if (a->target) return false;
            u32 target=1;
            while (target<ARRAY_LEN(input) && strcmp(dll,input[target].name)) ++target;
            if (target<ARRAY_LEN(input)) {
                if (target==which || !local_target(s,target,name,ordinal,c)) return false;
                s->dependencies[which]|=UINT32_C(1)<<target;
                continue;
            }
            u64 addr=0;
            if (!kwin_ff_namespace_lookup(&s->providers,dll,name,ordinal,&addr)) return false;
            if (addr) {
                if (!kwin_vm_check(s->vm,addr,KWIN_THUNK_LEN,KWIN_VM_R|KWIN_VM_X) ||
                    kwin_vm_check(s->vm,addr,KWIN_THUNK_LEN,KWIN_VM_W)) return false;
                c->rx++;
            } else {
                if (!c->missing) {
                    strlcpy(c->first_dll,dll,sizeof c->first_dll);
                    c->first_symbol=name?name:"ordinal";
                }
                c->missing++;
            }
        }
    }
    if (index!=w->slot_count || (c->missing && !c->first_symbol) ||
        index!=c->dll_code+c->dll_data+c->missing+c->rx) return false;
    if (c->missing)
        klog("KWIN-FF: link %s code=%u data=%u providers=%u missing=%u first=%s!%s",
             input[which].name,c->dll_code,c->dll_data,c->rx,c->missing,c->first_dll,c->first_symbol);
    else
        klog("KWIN-FF: link %s code=%u data=%u providers=%u missing=0 first=none",
             input[which].name,c->dll_code,c->dll_data,c->rx);
    return true;
}

void kwin_firefox_attempt(void) {
#ifdef KWIN_FF_TRIO_ENABLED
    bool trio=false;
#elif defined(KWIN_FF_DUO_ENABLED)
    bool duo=false;
#elif defined(KWIN_FF_LEAF_ENABLED)
    enum kwin_leaf_result leaf=KFL_BLOCKED;
#endif
    const u64 initial=mm_used_bytes;
    const char *stage="source", *reason="sha256";
    struct pending *s=NULL;
    for (u32 i=0;i<ARRAY_LEN(input);i++) if (!verify_source(&input[i])) goto out;
    stage="allocation"; reason="budget";
    s=kmalloc_try(sizeof *s);
    if (!s) goto out;
    memset(s,0,sizeof *s);
    for (u32 i=0;i<ARRAY_LEN(input);i++) {
        stage=input[i].name;
        reason=inspect(&s->file[i],i);
        if (reason) goto out;
    }
    stage="namespace"; reason="overlap";
    for (u32 i=0;i<ARRAY_LEN(input);i++) for (u32 j=0;j<i;j++)
        if (kdintersects(bases[i],s->file[i].pe.image_size,bases[j],s->file[j].pe.image_size)) goto out;
    const struct kwin_pe_plan *q=&s->file[1].pe;
    reason="mozglue-exports";
    if (!kwin_pe_exports_inspect(q,s->file[1].image,q->image_size,input[1].name,&s->glue))
        goto out;
    reason="crt-exports";
    for (u32 i=2;i<ARRAY_LEN(input);i++)
        if (!kwin_crt_exports_inspect(&s->file[i].pe,s->file[i].image,
            s->file[i].pe.image_size,input[i].name,&s->crt[i-2])) goto out;
    reason="services";
    if (!provider_namespace(s)) goto out;
    reason="import-resolution";
    u32 missing=0,local=0;
    for (u32 i=0;i<ARRAY_LEN(input);i++) {
        if (!relate(s,i)) goto out;
        missing+=s->found[i].missing;
        local+=s->found[i].dll_code+s->found[i].dll_data;
    }
    if (local!=160u) { reason="local-closure"; goto out; }
    reason="runtime-leaf";
    if (!runtime_leaf(s)) goto out;
#ifdef KWIN_FF_DUO_ENABLED
    reason="runtime-pair";
    if (!runtime_pair(s)) goto out;
#endif
    reason="guard-input";
    if (!prepare_guard(s)) goto out;
#ifdef KWIN_FF_EXE_ENABLED
    (void)missing;
    stage="runtime-exe"; reason="cfg-cookie";
    if (s->guard.seeded) {
        struct kwin_guard_copy copies[5];
        struct kwin_ff_pair_input items[5];
        static const u32 order[]={3,4,2,1,0};
        for (u32 j=0;j<5;++j) {
            u32 index=order[j];
            struct inert *d=&s->file[index];
            copies[j]=s->copies[index];
            items[j]=(struct kwin_ff_pair_input){&d->pe,input[index].start,d->image,input[index].bytes,d->pe.image_size};
        }
        trio=kwin_ff_exe_run(items,copies,&s->guard,stage_assets,s);
        reason=trio?"returned":"blocked";
    }
#elif defined(KWIN_FF_MOZ_ENABLED)
    (void)missing;
    stage="runtime-moz"; reason="cfg-cookie";
    if (s->guard.seeded) {
        struct kwin_guard_copy copies[4];
        struct kwin_ff_pair_input items[4];
        static const u32 order[]={3,4,2,1};
        for (u32 j=0;j<4;++j) {
            u32 index=order[j];
            struct inert *d=&s->file[index];
            copies[j]=s->copies[index];
            items[j]=(struct kwin_ff_pair_input){&d->pe,input[index].start,d->image,input[index].bytes,d->pe.image_size};
        }
        trio=kwin_ff_quad_run(items,copies,&s->guard,stage_assets,s);
        reason=trio?"returned":"blocked";
    }
#elif defined(KWIN_FF_TRIO_ENABLED)
    (void)missing;
    stage="runtime-trio"; reason="cfg-cookie";
    if (s->guard.seeded) {
        struct kwin_guard_copy copies[3];
        struct kwin_ff_pair_input items[3];
        for (u32 j=0;j<3;++j) {
            u32 index=(j+1)%3+2;
            struct inert *d=&s->file[index];
            copies[j]=s->copies[index];
            items[j]=(struct kwin_ff_pair_input){&d->pe,input[index].start,d->image,input[index].bytes,d->pe.image_size};
        }
        trio=kwin_ff_trio_run(items,copies,&s->guard,stage_assets,s);
        reason=trio?"returned":"blocked";
    }
#elif defined(KWIN_FF_DUO_ENABLED)
    (void)missing;
    stage="runtime-pair";
    reason="cfg-cookie";
    if (s->guard.seeded) {
        struct kwin_guard_input modules[2];
        for (u32 j=0;j<2;++j) {
            struct inert *d=&s->file[3+j];
            modules[j]=(struct kwin_guard_input){&d->pe,d->image,d->pe.image_size,bases[3+j]};
        }
        duo=kwin_ff_duo_run(modules,s->copies+3,&s->guard,
                            input[3].start,input[3].bytes,input[4].start,input[4].bytes);
        reason=duo?"returned":"blocked";
    }
#elif defined(KWIN_FF_LEAF_ENABLED)
    (void)missing;
    stage="runtime-only"; reason="cfg-cookie";
    if (s->guard.seeded) {
        const struct inert *d=&s->file[3];
        const struct kwin_guard_input module={&d->pe,d->image,d->pe.image_size,bases[3]};
        leaf=kwin_ff_leaf_run(&module,&s->copies[3],&s->guard,input[3].start,input[3].bytes);
        reason=leaf==KFL_DETACHED?"returned":"refused";
    }
#else
    /* The guard/cookie policy, the remaining DLL graph and lifecycle are
     * ALL mandatory. Checking imports as data is not admission. */
    if (s->file[0].protection==KWIN_LCFG_PROTECTION_REQUIRED ||
        s->file[1].protection==KWIN_LCFG_PROTECTION_REQUIRED) {
        stage="protection"; reason=s->guard.seeded?"cfg-dispatch":"cfg-cookie";
    } else if (missing) {
        stage="imports"; reason="unresolved";
    } else {
        stage="lifecycle"; reason="unavailable";
    }
#endif
out:
    if (s) {
        kwin_ff_order_close(&s->startup);
        kwin_ff_namespace_close(&s->providers);
        if (s->vm) kwin_vm_destroy(s->vm);
        for (u32 j=0;j<KWIN_FIVE_IMAGES;j++) if (s->copies[j].image) {
            /* Do not leave per-load cookie bytes in the free pool. */
            volatile u8 *bytes=s->copies[j].image;
            for (size_t z=0;z<s->copies[j].bytes;z++) bytes[z]=0;
            kfree(s->copies[j].image);
        }
        for (u32 i=0;i<ARRAY_LEN(input);i++) if (s->file[i].image) kfree(s->file[i].image);
        kfree(s);
    }
#ifdef KWIN_FF_EXE_ENABLED
    klog("KWIN-EXE: STOP stage=%s reason=%s complete=%u browser=0 published=0 reclaimed=%u",
         stage,reason,(u32)trio,(u32)(mm_used_bytes==initial));
#elif defined(KWIN_FF_MOZ_ENABLED)
    klog("KWIN-MOZ: STOP stage=%s reason=%s complete=%u browser=0 published=0 reclaimed=%u",
         stage,reason,(u32)trio,(u32)(mm_used_bytes==initial));
#elif defined(KWIN_FF_TRIO_ENABLED)
    klog("KWIN-TRIO: STOP stage=%s reason=%s complete=%u browser=0 published=0 reclaimed=%u",
         stage,reason,(u32)trio,(u32)(mm_used_bytes==initial));
#elif defined(KWIN_FF_DUO_ENABLED)
    klog("KWIN-DUO: STOP stage=%s reason=%s complete=%u browser=0 published=0 reclaimed=%u",
         stage,reason,(u32)duo,(u32)(mm_used_bytes==initial));
#elif defined(KWIN_FF_LEAF_ENABLED)
    klog("KWIN-LEAF: STOP stage=%s reason=%s state=%u browser=0 published=0 reclaimed=%u",
         stage,reason,(u32)leaf,(u32)(mm_used_bytes==initial));
#else
    klog("KWIN-FF: STOP stage=%s reason=%s entered=0 published=0 reclaimed=%u",
         stage,reason,(u32)(mm_used_bytes==initial));
#endif
}
