/* PE64 load-config validation for a narrow, immutable staged-image subset.
 * Input remains inert. No image pointer is dereferenced as a native VA.
 * Unsupported mitigation flags, dynamic fixups, extra metadata or imprecise
 * ranges stop here; no field is blanked to relax kwin_pe_check_start(). */
#include "kwin_load_config.h"

enum { CFG64 = 320, GUARD_CF = 0x4000, CFG_FLAGS = 0x500, CFG_DIR = 10,
       CERT_DIR = 4, DIR_COUNT = 16, MAX_GFID = 262144, MAX_IAT = 4096,
       R = KWIN_PE_R, RX = KWIN_PE_R|KWIN_PE_X, RW = KWIN_PE_R|KWIN_PE_W };

struct view {
    const struct kwin_pe_plan *p;
    const uint8_t *image, *sections, *dirs;
    uint64_t base;
    uint32_t ndirs;
};
static uint16_t u16at(const uint8_t *s) {
    return (uint16_t)(s[0] | ((uint16_t)s[1]<<8));
}
static uint32_t u32at(const uint8_t *s) {
    return (uint32_t)u16at(s) | ((uint32_t)u16at(s+2)<<16);
}
static uint64_t u64at(const uint8_t *s) {
    return (uint64_t)u32at(s) | ((uint64_t)u32at(s+4)<<32);
}
static bool bounded(uint32_t off,uint32_t n,uint32_t cap) {
    return n && off<=cap && n<=cap-off;
}
static bool intersects(uint64_t a,uint64_t na,uint64_t b,uint64_t nb) {
    return na && nb && (a<b ? b-a<na : a-b<nb);
}
static bool at_rva(uint64_t va,uint64_t base,uint32_t *rva) {
    if (va<base || va-base>UINT32_MAX) return false;
    *rva=(uint32_t)(va-base);
    return true;
}

/* Return only explicitly initialized bytes: not zero-fill or raw padding.
 * Exact permissions distinguish metadata, sealed function-pointer slots,
 * mutable cookie state and executable targets. Headers are not sections. */
static bool span(const struct view *v,uint32_t rva,uint32_t n,uint32_t flags) {
    if (!bounded(rva,n,v->p->image_size) || rva<v->p->headers_size) return false;
    for (uint32_t i=0;i<v->p->section_count;++i) {
        const struct kwin_pe_section *s=v->p->sections+i;
        if (rva<s->rva) break;
        if (s->flags!=flags || !bounded(rva-s->rva,n,s->file_size)) continue;
        uint32_t vs=u32at(v->sections+40*i+8);
        return bounded(rva-s->rva,n,s->size) && (!vs || bounded(rva-s->rva,n,vs));
    }
    return false;
}
static bool immutable_shape(const struct kwin_lcfg *m) {
    return m && m->directory_size==CFG64 && m->image_size && m->gfids_count &&
           m->gfids_count<=MAX_GFID && m->gfids_stride==4 && m->taken_iat_count<=MAX_IAT &&
           m->guard_flags==CFG_FLAGS && (m->dll_characteristics&GUARD_CF) && m->cookie_rva &&
           m->gfids_rva && !!m->taken_iat_rva==!!m->taken_iat_count;
}
struct region { uint32_t at,n; };
static struct region region(const struct kwin_lcfg *m,unsigned i) {
    switch (i) {
    case 0: return (struct region){m->directory_rva,m->directory_size};
    case 1: return (struct region){m->cookie_rva,8};
    case 2: return (struct region){m->gfids_rva,m->gfids_count*m->gfids_stride};
    case 3: return (struct region){m->taken_iat_rva,m->taken_iat_count*4};
    default: {
        uint32_t slot=m->slot_rva[i-4];
        return (struct region){slot,slot?8u:0u};
    }
    }
}
bool kwin_lcfg_conflicts(const struct kwin_lcfg *m,uint32_t rva,uint32_t n) {
    if (!immutable_shape(m) || !bounded(rva,n,m->image_size)) return true;
    for (unsigned i=0;i<4+KWIN_LCFG_SLOTS;++i) {
        struct region a=region(m,i);
        if (intersects(a.at,a.n,rva,n)) return true;
    }
    return false;
}
/* Exclude conflicts with all other directory bodies. Authenticode's entry
 * is a file offset, not a mapped RVA, and cannot be tested as a VA here. */
static bool alias(const struct view *v,const struct kwin_lcfg *m) {
    for (unsigned i=0;i<4+KWIN_LCFG_SLOTS;++i) {
        struct region a=region(m,i);
        if (!a.n) continue;
        for (unsigned j=0;j<i;++j) {
            struct region b=region(m,j);
            if (intersects(a.at,a.n,b.at,b.n)) return true;
        }
        for (uint32_t j=0;j<v->ndirs;++j) {
            if (j==CFG_DIR || j==CERT_DIR) continue;
            const uint8_t *d=v->dirs+8*j;
            if (intersects(a.at,a.n,u32at(d),u32at(d+4))) return true;
        }
    }
    return false;
}

static bool header(struct view *v) {
    const uint8_t *buf=v->image;
    const struct kwin_pe_plan *p=v->p;
    uint32_t bound=p->headers_size;
    if (bound<64 || bound>p->image_size || buf[0]!='M' || buf[1]!='Z') return false;
    uint32_t nt=u32at(buf+60);
    if (nt<64 || !bounded(nt,24,bound)) return false;
    const uint8_t *coff=buf+nt;
    uint32_t oh=u16at(coff+20);
    if (u32at(coff)!=0x4550 || u16at(coff+4)!=0x8664 ||
        u16at(coff+6)!=p->section_count || u16at(coff+22)!=p->characteristics ||
        oh<112 || !bounded(nt+24,oh,bound) ||
        !bounded(nt+24+oh,40*p->section_count,bound)) return false;
    const uint8_t *opt=coff+24;
    v->ndirs=u32at(opt+108);
    if (v->ndirs>DIR_COUNT || v->ndirs*8>oh-112 || u16at(opt)!=0x20b ||
        u64at(opt+24)!=p->image_base || u32at(opt+56)!=p->image_size ||
        u32at(opt+60)!=bound || u32at(opt+16)!=p->entry_rva) return false;
    v->dirs=opt+112;
    v->sections=opt+oh;
    for (uint32_t i=0;i<p->section_count;++i) {
        const uint8_t *s=v->sections+40*i;
        const struct kwin_pe_section *orig=p->sections+i;
        uint32_t vs=u32at(s+8),raw=u32at(s+16),attr=u32at(s+36);
        uint32_t flags=((attr&0x40000000u)?KWIN_PE_R:0u) |
                       ((attr&0x80000000u)?KWIN_PE_W:0u) |
                       ((attr&0x20000000u)?KWIN_PE_X:0u);
        if (u32at(s+12)!=orig->rva || raw!=orig->file_size || u32at(s+20)!=orig->file_offset ||
            (vs>raw?vs:raw)!=orig->size || !bounded(orig->rva,orig->size,p->image_size) ||
            flags!=orig->flags) return false;
    }
    return true;
}

/* Address-taken IAT entries are ordinary, live, non-terminator IAT slots.
 * Independently check the contiguous tables declared in the import records;
 * name resolution, writes and bridge ownership remain the binder's job. */
static bool taken_iat(const struct view *v,const struct kwin_lcfg *m) {
    if (!m->taken_iat_count) return true;
    const struct kwin_pe_plan *p=v->p;
    if (p->iat_size>8*(MAX_IAT+128) || p->import_size>20*129 ||
        !span(v,p->iat_rva,p->iat_size,R) || !span(v,p->import_rva,p->import_size,R) ||
        (p->iat_rva&7u) || (p->iat_size&7u) || p->import_size%20u ||
        v->ndirs<=12 || u32at(v->dirs+96)!=p->iat_rva || u32at(v->dirs+100)!=p->iat_size ||
        u32at(v->dirs+8)!=p->import_rva || u32at(v->dirs+12)!=p->import_size)
        return false;
    uint32_t seen=0,end=p->iat_rva+p->iat_size,cursor=p->iat_rva;
    const uint8_t *referenced=v->image+m->taken_iat_rva;
    for (uint32_t i=0;i<p->import_size;i+=20) {
        const uint8_t *d=v->image+p->import_rva+i;
        uint32_t first=u32at(d+16);
        if (!first)
            return i+20==p->import_size && !u64at(d) && !u64at(d+8) &&
                   cursor==end && seen==m->taken_iat_count;
        if (first!=cursor || !u32at(d+12)) return false;
        while (cursor<end && u64at(v->image+cursor)) {
            if (seen<m->taken_iat_count && u32at(referenced+4*seen)==cursor) ++seen;
            cursor+=8;
        }
        if (cursor==end || cursor==first) return false;
        cursor+=8;
    }
    return false;
}

static enum kwin_lcfg_status inspect(struct view *v,struct kwin_lcfg *m) {
    if (!header(v)) return KWIN_LCFG_LAYOUT;
    const struct kwin_pe_plan *p=v->p;
    m->base=v->base;
    m->image_size=p->image_size;
    m->dll_characteristics=u16at(v->dirs-112+70);
    if (v->ndirs>CFG_DIR) {
        m->directory_rva=u32at(v->dirs+CFG_DIR*8);
        m->directory_size=u32at(v->dirs+CFG_DIR*8+4);
    }
    if (!(p->directory_mask&(1u<<CFG_DIR))) {
        if (m->directory_rva || m->directory_size || (m->dll_characteristics&GUARD_CF))
            return KWIN_LCFG_METADATA;
        return KWIN_LCFG_NONE;
    }
    if (!m->directory_rva || m->directory_rva%8 ||
        !span(v,m->directory_rva,m->directory_size,R)) return KWIN_LCFG_LAYOUT;
    if (m->directory_size!=CFG64) return KWIN_LCFG_UNSUPPORTED;
    const uint8_t *cfg=v->image+m->directory_rva;
    if (u32at(cfg)!=CFG64) return KWIN_LCFG_METADATA;
    m->guard_flags=u32at(cfg+144);
    /* Both pinned images have high-entropy VA, dynamic base, NX, and CFG.
     * Only terminal-service awareness varies. No silent defaults for other
     * load-config options (e.g. EH continuation, longjmp, or DVRT). */
    if ((m->dll_characteristics & 0x7fffu)!=0x4160 || m->guard_flags!=CFG_FLAGS)
        return KWIN_LCFG_UNSUPPORTED;
    for (uint32_t j=4;j<280;++j) {
        if ((j>=88 && j<96) || (j>=112 && j<148) || (j>=160 && j<176)) continue;
        if (cfg[j]) return KWIN_LCFG_UNSUPPORTED;
    }
    if (!at_rva(u64at(cfg+88),v->base,&m->cookie_rva) || m->cookie_rva%8 ||
        !span(v,m->cookie_rva,8,RW)) return KWIN_LCFG_POINTER;
    const uint16_t offsets[KWIN_LCFG_SLOTS]={112,120,280,288,296,304,312};
    for (unsigned i=0;i<KWIN_LCFG_SLOTS;++i) {
        uint64_t address=u64at(cfg+offsets[i]);
        if (!address && i>=KWIN_LCFG_XFG_CHECK) continue;
        uint32_t *rva=m->slot_rva+i;
        if (!at_rva(address,v->base,rva) || *rva%8 || !span(v,*rva,8,R))
            return KWIN_LCFG_POINTER;
        uint64_t initial=u64at(v->image+*rva);
        uint32_t target;
        if (i==KWIN_LCFG_CAST) {
            if (initial) return KWIN_LCFG_UNSUPPORTED;
        } else if (!at_rva(initial,v->base,&target) || !span(v,target,1,RX))
            return KWIN_LCFG_POINTER;
    }
    uint64_t count=u64at(cfg+136);
    if (!count || count>MAX_GFID) return KWIN_LCFG_METADATA;
    m->gfids_count=(uint32_t)count;
    m->gfids_stride=4; /* only GuardFlags=0x500 */
    if (!at_rva(u64at(cfg+128),v->base,&m->gfids_rva) || m->gfids_rva%4 ||
        !span(v,m->gfids_rva,4*m->gfids_count,R)) return KWIN_LCFG_POINTER;
    count=u64at(cfg+168);
    if (count>MAX_IAT || (!count)!=(!u64at(cfg+160))) return KWIN_LCFG_METADATA;
    if (count) {
        m->taken_iat_count=(uint32_t)count;
        if (!at_rva(u64at(cfg+160),v->base,&m->taken_iat_rva) || m->taken_iat_rva%4 ||
            !span(v,m->taken_iat_rva,4*m->taken_iat_count,R)) return KWIN_LCFG_POINTER;
    }
    if (alias(v,m)) return KWIN_LCFG_ALIAS;
    uint32_t previous=0;
    for (uint32_t i=0;i<m->gfids_count;++i) {
        uint32_t rva=u32at(v->image+m->gfids_rva+4*i);
        if (rva<=previous || rva%16 || !span(v,rva,1,RX)) return KWIN_LCFG_TARGET;
        previous=rva;
    }
    if (!taken_iat(v,m)) return KWIN_LCFG_IAT;
    return KWIN_LCFG_PROTECTION_REQUIRED;
}

enum kwin_lcfg_status kwin_lcfg_inspect(const struct kwin_pe_plan *p,
    const uint8_t *image,size_t n,uint64_t base,struct kwin_lcfg *out) {
    if (!out || !p || !image || intersects((uintptr_t)image,n,(uintptr_t)out,sizeof *out) ||
        intersects((uintptr_t)p,sizeof *p,(uintptr_t)out,sizeof *out)) return KWIN_LCFG_ARGUMENT;
    *out=(struct kwin_lcfg){0};
    if (!p->image_size || p->image_size>KWIN_PE_MAX_BYTES || p->image_size>n ||
        !p->section_count || p->section_count>KWIN_PE_MAX_SECTIONS ||
        base<0x10000 || (base&0xffffu) || base>(UINT64_C(1)<<47)-p->image_size ||
        (base!=p->image_base && !p->reloc_size) ||
        intersects((uintptr_t)p,sizeof *p,(uintptr_t)image,n)) return KWIN_LCFG_ARGUMENT;
    struct view v={.p=p,.image=image,.base=base};
    struct kwin_lcfg m={0};
    enum kwin_lcfg_status s=inspect(&v,&m);
    if (s==KWIN_LCFG_PROTECTION_REQUIRED) *out=m;
    return s;
}
const char *kwin_lcfg_error(enum kwin_lcfg_status s) {
    switch (s) {
    case KWIN_LCFG_NONE: return "no load configuration";
    case KWIN_LCFG_PROTECTION_REQUIRED: return "validated metadata; CFG and per-load cookie required";
    case KWIN_LCFG_UNSUPPORTED: return "unsupported load-configuration or guard policy";
    case KWIN_LCFG_ARGUMENT: return "invalid input or overlapping buffers";
    case KWIN_LCFG_LAYOUT: return "wrong image layout or metadata extent";
    case KWIN_LCFG_METADATA: return "inconsistent mitigation metadata";
    case KWIN_LCFG_POINTER: return "bad mitigation address or permissions";
    case KWIN_LCFG_ALIAS: return "overlap with reserved load-configuration data";
    case KWIN_LCFG_TARGET: return "invalid CFG target table";
    case KWIN_LCFG_IAT: return "invalid address-taken IAT";
    default: return "unknown load-configuration status";
    }
}
