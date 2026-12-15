/* Strict 0x10417500 guard profile. Unlike the Mozilla pair these CRTs
 * carry a byte of metadata per GFID, EH continuation and taken-IAT row.
 * Suppression is preserved, never interpreted as an authorization.
 * Volatile metadata and VCRUNTIME's dynamic function-override program are
 * checked as inert data. No processor selection or code rewriting. */
#include "kwin_crt_guard.h"
#include <bearssl_hash.h>

enum { GUARD=0x10417500, RO=KWIN_PE_R, RX=RO|KWIN_PE_X, RW=RO|KWIN_PE_W,
       BYTES=320, TABLES=7, META=3, RANGES=TABLES+META };
struct range { uint32_t begin,bytes; };
struct spec {
    uint32_t size,entry,cfg,cookie,slot;
    uint32_t check,dispatch,extended,copy;
    uint32_t suppressed,exports;
    /* GFIDS, taken-IAT, EH, volatile header, accesses, ranges, dynamic. */
    struct range tables[TABLES];
    const char *sha256;
};
static const struct spec pinned[]={
    {0x9d000,0x60710,0x68b50,0x927c0,0x63638,0x3840,0x60a40,0x60a60,0x60970,0,808,
      {{0x63b50,6045},{0,0},{0x63878,725},{0x6c4d4,24},{0x6c4ec,332},{0x6c638,24},{0,0}},
      "9c5fd937b92797f814c7080f331c4dfba959f443f2d086b115492d7434ad0639"},
    {0x2c000,0x1ba60,0x21c30,0x26040,0x20148,0x5c10,0x1d920,0x1d940,0,5,56,
      {{0x201c4,535},{0x203dc,5},{0x20178,75},{0x227ec,24},{0x22804,164},{0x228a8,32},{0x2b1a0,632}},
      "723c983cbdb73eadd21aac9fdbcf2da5d8f5fad19742d02ceb234e378f24fe58"},
    {0xc000,0x44a0,0x60b0,0x8040,0x5100,0x3960,0x4cf0,0x4d10,0x4cd0,1,1,
      {{0x5158,70},{0,0},{0x5138,30},{0x63ec,24},{0x6404,108},{0x6470,32},{0,0}},
      "f42da8236b355b033aaa493a203becf0a84fd9f122c8b8af1825b19e17af8936"}
};
struct view {
    const struct kwin_pe_plan *p;
    const struct spec *s;
    const uint8_t *img,*sections,*dirs;
    uint64_t base;
};
static uint16_t get16(const uint8_t *p) {
    return (uint16_t)(p[0]|((uint16_t)p[1]<<8));
}
static uint32_t get32(const uint8_t *p) {
    return (uint32_t)get16(p)|((uint32_t)get16(p+2)<<16);
}
static uint64_t get64(const uint8_t *p) {
    return (uint64_t)get32(p)|((uint64_t)get32(p+4)<<32);
}
static bool fits(uint32_t at,uint32_t n,uint32_t limit) {
    return n && at<=limit && n<=limit-at;
}
static bool overlaps(uint64_t a,uint64_t n,uint64_t b,uint64_t m) {
    return n && m && (a<b?b-a<n:a-b<m);
}
static const struct spec *which(uint32_t size) {
    for (unsigned i=0;i<sizeof pinned/sizeof pinned[0];++i)
        if (pinned[i].size==size) return pinned+i;
    return NULL;
}
static struct range reserved(const struct spec *s,unsigned i) {
    switch (i) {
    case 0: return (struct range){s->cfg,BYTES};
    case 1: return (struct range){s->cookie,8};
    case 2: return (struct range){s->slot,s->copy?56u:48u};
    default: return s->tables[i-META];
    }
}
bool kwin_crt_conflicts(const struct kwin_crt_guard *m,uint32_t rva,uint32_t bytes) {
    const struct spec *s=m?which(m->image_size):NULL;
    if (!s || m->guard_flags!=GUARD || m->directory_rva!=s->cfg ||
        m->cookie_rva!=s->cookie || !fits(rva,bytes,s->size)) return true;
    for (unsigned i=0;i<RANGES;++i) {
        struct range a=reserved(s,i);
        if (overlaps(a.begin,a.bytes,rva,bytes)) return true;
    }
    return false;
}
static bool span(const struct view *v,uint32_t rva,uint32_t n,uint32_t flags) {
    if (!fits(rva,n,v->s->size) || rva<v->p->headers_size) return false;
    for (unsigned i=0;i<v->p->section_count;++i) {
        const struct kwin_pe_section *s=v->p->sections+i;
        if (rva<s->rva) break;
        if (flags!=s->flags || !fits(rva-s->rva,n,s->file_size)) continue;
        return fits(rva-s->rva,n,get32(v->sections+i*40+8));
    }
    return false;
}
static bool layout(struct view *v) {
    const struct kwin_pe_plan *p=v->p;
    const uint8_t *img=v->img;
    uint32_t n=p->headers_size;
    if (!v->s || n<64 || n>p->image_size || get16(img)!=0x5a4d ||
        p->entry_rva!=v->s->entry || p->image_base!=UINT64_C(0x180000000) ||
        !(p->characteristics&0x2000u) || p->directory_mask!=0x147fu || !p->reloc_size) return false;
    uint32_t nt=get32(img+60);
    if (nt<64 || !fits(nt,24+240,n) || get32(img+nt)!=0x4550 ||
        get16(img+nt+4)!=0x8664 || get16(img+nt+6)!=p->section_count ||
        get16(img+nt+20)!=240 || get16(img+nt+22)!=p->characteristics ||
        !fits(nt+24+240,40*p->section_count,n)) return false;
    const uint8_t *o=img+nt+24;
    if (get16(o)!=0x20b || get32(o+16)!=p->entry_rva || get64(o+24)!=p->image_base ||
        get32(o+56)!=p->image_size || get32(o+60)!=n || get16(o+70)!=0x4160 ||
        get32(o+108)!=16) return false;
    v->sections=o+240; v->dirs=o+112;
    for (unsigned i=0;i<p->section_count;++i) {
        const struct kwin_pe_section *s=p->sections+i;
        const uint8_t *h=v->sections+40*i;
        uint32_t vs=get32(h+8),raw=get32(h+16),a=get32(h+36);
        uint32_t flags=((a&0x40000000u)?RO:0u)|((a&0x80000000u)?KWIN_PE_W:0u)|
                       ((a&0x20000000u)?KWIN_PE_X:0u);
        if (!vs || get32(h+12)!=s->rva || raw!=s->file_size || get32(h+20)!=s->file_offset ||
            (vs>raw?vs:raw)!=s->size || !fits(s->rva,s->size,p->image_size) || flags!=s->flags)
            return false;
    }
    uint32_t mask=0;
    for (unsigned i=0;i<16;++i) {
        const uint8_t *d=v->dirs+i*8;
        uint32_t rva=get32(d),size=get32(d+4);
        if (!rva && !size) continue;
        if (!rva || !size || (i!=4 && !fits(rva,size,p->image_size))) return false;
        mask|=1u<<i;
    }
    return mask==p->directory_mask && get32(v->dirs+80)==v->s->cfg && get32(v->dirs+84)==BYTES &&
        get32(v->dirs+96)==p->iat_rva && get32(v->dirs+100)==p->iat_size &&
        get32(v->dirs+40)==p->reloc_rva && get32(v->dirs+44)==p->reloc_size &&
        span(v,p->iat_rva,p->iat_size,RO);
}
static bool shape(const struct view *v) {
    const struct spec *s=v->s;
    for (unsigned i=0;i<RANGES;++i) {
        struct range a=reserved(s,i);
        if (!a.bytes) continue;
        if (!span(v,a.begin,a.bytes,i==1?RW:RO)) return false;
        for (unsigned j=0;j<i;++j) {
            struct range b=reserved(s,j);
            if (overlaps(a.begin,a.bytes,b.begin,b.bytes)) return false;
        }
        for (unsigned j=0;j<16;++j) {
            if (j==4 || j==10) continue;
            const uint8_t *d=v->dirs+8*j;
            if (overlaps(a.begin,a.bytes,get32(d),get32(d+4))) return false;
        }
    }
    return true;
}
/* Compare the complete normalized 320-byte LOAD_CONFIG, not just flags.
 * All other policy fields must be absent for this exact pinned profile. */
static bool fields(const struct view *v) {
    const struct spec *s=v->s;
    const struct range *t=s->tables;
    const uint64_t b=v->base, a=b+s->slot;
    const uint64_t expected[40]={
        [0]=BYTES,[11]=b+s->cookie,[14]=a,[15]=a+16,[16]=b+t[0].begin,
        [17]=t[0].bytes/5u,[18]=GUARD,[20]=t[1].bytes?b+t[1].begin:0,
        [21]=t[1].bytes/5u,[28]=t[6].bytes?UINT64_C(0x8000001a0):0,
        [32]=b+t[3].begin,[33]=b+t[2].begin,[34]=t[2].bytes/5u,
        [35]=a+8,[36]=a+24,[37]=a+32,[38]=a+40,[39]=s->copy?a+48:0
    };
    for (unsigned i=0;i<40;++i)
        if (get64(v->img+s->cfg+8*i)!=expected[i]) return false;
    return true;
}
static bool slots(const struct view *v) {
    const struct spec *s=v->s;
    uint32_t dest[7]={s->check,s->check,s->dispatch,s->extended,s->extended,0,s->copy};
    for (unsigned i=0;i<(s->copy?7u:6u);++i) {
        uint64_t entry=get64(v->img+s->slot+8*i);
        if (dest[i]) {
            if (entry!=v->base+dest[i] || !span(v,dest[i],1,RX)) return false;
        } else if (entry) return false;
    }
    return true;
}
static bool tables(const struct view *v,struct kwin_crt_guard *m) {
    const struct spec *s=v->s;
    for (unsigned t=0;t<3;++t) {
        struct range a=s->tables[t];
        uint32_t prev=0;
        for (uint32_t i=0;i<a.bytes;i+=5) {
            const uint8_t *row=v->img+a.begin+i;
            uint32_t rva=get32(row);
            if (rva<=prev) return false;
            prev=rva;
            if (t==1) {
                if (rva!=0x20100 || row[4] || rva<v->p->iat_rva ||
                    !fits(rva-v->p->iat_rva,8,v->p->iat_size) || !get64(v->img+rva)) return false;
                ++m->taken_iat_count;
                continue;
            }
            if (!span(v,rva,1,RX)) return false;
            if (t==2) {
                if (row[4]) return false;
                ++m->eh_count;
            } else {
                if (rva%16 || row[4]>2) return false;
                ++m->gfids_count;
                m->fid_suppressed+=row[4]==1;
                m->export_suppressed+=row[4]==2;
            }
        }
    }
    return m->fid_suppressed==s->suppressed && m->export_suppressed==s->exports;
}
static bool volatile_tables(const struct view *v,struct kwin_crt_guard *m) {
    const struct range *t=v->s->tables;
    const uint8_t *head=v->img+t[3].begin;
    if (get32(head)!=24 || get32(head+4)!=0x80038003u ||
        get32(head+8)!=t[4].begin || get32(head+12)!=t[4].bytes ||
        get32(head+16)!=t[5].begin || get32(head+20)!=t[5].bytes) return false;
    uint32_t prev=0;
    for (uint32_t off=0;off<t[4].bytes;off+=4) {
        uint32_t rva=get32(v->img+t[4].begin+off);
        if (rva<=prev || !span(v,rva,1,RX)) return false;
        prev=rva;
        ++m->volatile_count;
    }
    uint32_t end=0;
    for (uint32_t off=0;off<t[5].bytes;off+=8) {
        const uint8_t *row=v->img+t[5].begin+off;
        uint32_t rva=get32(row),size=get32(row+4);
        if (rva<end || !span(v,rva,size,RX)) return false;
        end=rva+size;
        ++m->range_count;
    }
    return true;
}
/* Bound the version-1 function-override records and associated decision
 * graphs. The feature expressions remain opaque, pinned, and unexecuted.
 * All three front-thunk sites still need a real platform policy. */
static bool dynamic(const struct view *v,struct kwin_crt_guard *m) {
    struct range r=v->s->tables[6];
    if (!r.bytes) return true;
    if (v->p->section_count!=8 || v->p->sections[7].rva+0x1a0!=r.begin ||
        v->p->reloc_rva+v->p->reloc_size!=r.begin) return false;
    const uint8_t *d=v->img+r.begin;
    if (get32(d)!=1 || get32(d+4)!=624 || get64(d+8)!=7 || get32(d+16)!=612 ||
        get32(d+20)!=128) return false;
    unsigned pos=24,tree=152;
    for (unsigned i=0;i<3;++i) {
        if (!fits(pos,16,152) || !fits(tree,8,r.bytes)) return false;
        uint32_t orig=get32(d+pos),offset=get32(d+pos+4),size=get32(d+pos+8);
        if (!span(v,orig,1,RX) || offset!=tree-152 || size!=(i==1?28u:8u) ||
            get32(d+pos+12)!=12 || !fits(pos+16,size+12,152)) return false;
        pos+=16;
        for (uint32_t j=0;j<size;j+=4)
            if (!span(v,get32(d+pos+j),1,RX)) return false;
        pos+=size;
        if (get32(d+pos)!=0x1f000 || get32(d+pos+4)!=12 ||
            get32(d+pos+8)!=0x1011+i*16 || !span(v,0x1f010+i*16,5,RX)) return false;
        pos+=12;
        uint32_t n=get32(d+tree+4);
        if (get32(d+tree)!=1 || n%8 || !fits(tree+8,n,r.bytes)) return false;
        tree+=8;
        for (uint32_t k=0;k<n/8;++k) {
            const uint8_t *node=d+tree+8*k;
            uint32_t left=get16(node),right=get16(node+2),value=get32(node+4);
            if (k==n/8-1) {
                if (left || right || value) return false;
            } else if (left==right) {
                if (left!=k || value>=size/4) return false;
            } else if (left<=k || right<=k || left>=n/8 || right>=n/8) return false;
        }
        tree+=n;
        ++m->override_count;
    }
    return pos==152 && tree==r.bytes;
}
static bool digest(const struct view *v) {
    static const char digits[]="0123456789abcdef";
    uint8_t sum[32];
    br_sha256_context ctx;
    br_sha256_init(&ctx);
    for (unsigned i=0;i<TABLES;++i) {
        struct range r=v->s->tables[i];
        if (r.bytes) br_sha256_update(&ctx,v->img+r.begin,r.bytes);
    }
    br_sha256_out(&ctx,sum);
    for (unsigned i=0;i<32;++i)
        if (digits[sum[i]>>4]!=v->s->sha256[2*i] ||
            digits[sum[i]&15u]!=v->s->sha256[2*i+1]) return false;
    return true;
}
enum kwin_crt_status kwin_crt_inspect(const struct kwin_pe_plan *p,
        const uint8_t *image,size_t bytes,uint64_t base,struct kwin_crt_guard *out) {
    if (!p || !image || !out || overlaps((uintptr_t)image,bytes,(uintptr_t)out,sizeof *out) ||
        overlaps((uintptr_t)p,sizeof *p,(uintptr_t)out,sizeof *out)) return KWIN_CRT_ARGUMENT;
    *out=(struct kwin_crt_guard){0};
    if (p->image_size!=bytes || !p->section_count || p->section_count>KWIN_PE_MAX_SECTIONS ||
        !which(p->image_size) || base<0x10000 || base%65536 ||
        base>(UINT64_C(1)<<47)-p->image_size ||
        overlaps((uintptr_t)p,sizeof *p,(uintptr_t)image,bytes)) return KWIN_CRT_ARGUMENT;
    struct view v={.p=p,.s=which(p->image_size),.img=image,.base=base};
    if (!layout(&v)) return KWIN_CRT_LAYOUT;
    if (!shape(&v)) return KWIN_CRT_ALIAS;
    if (!fields(&v)) return KWIN_CRT_POLICY;
    if (!slots(&v)) return KWIN_CRT_POINTER;
    struct kwin_crt_guard m={.base=base,.image_size=p->image_size,.directory_rva=v.s->cfg,
        .guard_flags=GUARD,.cookie_rva=v.s->cookie,.gfids_rva=v.s->tables[0].begin};
    if (!tables(&v,&m)) return KWIN_CRT_TABLE;
    if (!volatile_tables(&v,&m)) return KWIN_CRT_VOLATILE;
    if (!dynamic(&v,&m)) return KWIN_CRT_DYNAMIC;
    if (!digest(&v)) return KWIN_CRT_DIGEST;
    *out=m;
    return KWIN_CRT_PROTECTION_REQUIRED;
}
const char *kwin_crt_error(enum kwin_crt_status status) {
    switch (status) {
    case KWIN_CRT_PROTECTION_REQUIRED: return "mandatory runtime mitigations not installed";
    case KWIN_CRT_ARGUMENT: return "invalid input or unsupported CRT identity";
    case KWIN_CRT_LAYOUT: return "unsupported CRT layout";
    case KWIN_CRT_POLICY: return "unsupported or inconsistent guard flags or options";
    case KWIN_CRT_POINTER: return "invalid CRT dispatch slot";
    case KWIN_CRT_ALIAS: return "metadata conflict or permission error";
    case KWIN_CRT_TABLE: return "invalid CFG, EH, or address-taken IAT table";
    case KWIN_CRT_VOLATILE: return "invalid volatile metadata";
    case KWIN_CRT_DYNAMIC: return "invalid dynamic override metadata";
    case KWIN_CRT_DIGEST: return "metadata differs from pinned release";
    default: return "unknown guard status";
    }
}
