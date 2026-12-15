/* KamenOS: bounded, private DLL graph over standard PE export tables.
 * https://learn.microsoft.com/windows/win32/debug/pe-format#the-edata-section-image-only
 * Guest code can never modify this registry or the held export snapshots.
 * Builtin thunks and direct exports are guest VAs, never C function pointers. */
#include "kwin_dll.h"
#include "kwin_bytes.h"
#include "k.h"

static bool active(const struct kwin_dll_registry *r) {
    return r && r->count && r->count<=KWIN_DLL_MAX_MODULES && !r->failed;
}

static bool same(const char *a, const char *b) {
    while (*a && kdfold(*a)==kdfold(*b)) { ++a; ++b; }
    return !*a && !*b;
}

static bool module_name(const char *s, uint32_t n, char *out) {
    if (!kdbasename(s,n,out)) return false;
    bool ext=false;
    for (uint32_t j=0; j+1<n; ++j) if (out[j]=='.') ext=true;
    if (!ext) {
        if (n>KWIN_LINK_MAX_DLL-4) return false;
        memcpy(out+n-1,".dll",5);
    }
    return true;
}

static bool reserved(const char *s) {
    return (s[0]=='a' && s[1]=='p' && s[2]=='i' && s[3]=='-') ||
           (s[0]=='e' && s[1]=='x' && s[2]=='t' && s[3]=='-');
}

bool kwin_dll_route(struct kwin_dll_registry *r,kwin_dll_route_fn fn) {
    if (!active(r) || !fn || r->linked || r->route) return false;
    for (uint32_t i=0;i<r->count;i++)
        if (reserved(r->modules[i].name)) return false;
    r->route=fn;
    return true;
}

static struct kwin_dll_module *find(struct kwin_dll_registry *r,const char *s,
                                     const char *symbol,bool importing,uint16_t ordinal) {
    if (!active(r)) return NULL;
    if (!s) return &r->modules[0];
    uint32_t n=kdascii((const uint8_t *)s,KWIN_DLL_MAX_PATH,KWIN_DLL_MAX_PATH);
    if (!n) return NULL;
    char name[KWIN_LINK_MAX_DLL]={0};
    bool absolute=n>=4 && s[1]==':' && s[2]=='\\';
    if (!absolute && !module_name(s,n,name)) return NULL;
    if (r->route && !absolute && reserved(name)) {
        if (importing && (!symbol || ordinal)) return NULL;
        const char *host=r->route(name,symbol);
        if (!host) return NULL;
        for (uint32_t i=0;i<r->count;i++) {
            struct kwin_dll_module *m=&r->modules[i];
            if (m->kind==KWIN_DLL_BUILTIN && !kdcmp(m->name,host)) return m;
        }
        return NULL;
    }
    for (uint32_t i=0; i<r->count; ++i) {
        struct kwin_dll_module *m=&r->modules[i];
        if (absolute ? same(s,m->path) : !kdcmp(name,m->name)) return m;
    }
    return NULL;
}

struct kwin_dll_module *kwin_dll_find(struct kwin_dll_registry *r,const char *s) {
    return find(r,s,NULL,false,0);
}

struct kwin_dll_module *kwin_dll_by_address(struct kwin_dll_registry *r, uint64_t va,
                                           bool interior) {
    if (!active(r)) return NULL;
    for (uint32_t i=0;i<r->count;++i) {
        struct kwin_dll_module *m=&r->modules[i];
        if (va==m->base || (interior && va>m->base && va-m->base<m->image_size))
            return m;
    }
    return NULL;
}

static enum kwin_dll_status reserve(struct kwin_dll_registry *r,
                                   const char *path, uint64_t addr, uint32_t size,
                                   uint32_t entry, enum kwin_dll_kind kind,
                                   struct kwin_dll_module **dest) {
    if (!r || !path || !dest) return KWIN_DLL_ARGUMENT;
    if (r->linked || r->failed || ((kind==KWIN_DLL_MAIN)!=(r->count==0)))
        return KWIN_DLL_STATE;
    if (r->count>=KWIN_DLL_MAX_MODULES) return KWIN_DLL_LIMIT;
    if (!kdguest(addr) || !size || size>KWIN_PE_MAX_BYTES || !kdguest(addr+size-1) ||
        (addr%KWIN_PE_PAGE) || (size%KWIN_PE_PAGE) || entry>=size)
        return KWIN_DLL_ADDRESS;

    uint32_t n=kdascii((const uint8_t *)path,KWIN_DLL_MAX_PATH,KWIN_DLL_MAX_PATH);
    if (n<5 || kdfold(path[0])<'a' || kdfold(path[0])>'z' ||
        path[1]!=':' || path[2]!='\\') return KWIN_DLL_PATH;
    uint32_t leaf=3;
    for (uint32_t i=3;i<n-1;++i) {
        if (path[i]=='\\') {
            if (i==leaf || path[i-1]=='.' || path[i-1]==' ') return KWIN_DLL_PATH;
            leaf=i+1;
        } else if (path[i]==':' || path[i]=='/' || path[i]=='*' || path[i]=='?' ||
                   path[i]=='"' || path[i]=='<' || path[i]=='>' || path[i]=='|')
            return KWIN_DLL_PATH;
    }
    struct kwin_dll_module *m=&r->modules[r->count];
    memset(m,0,sizeof(*m));
    if (!kdbasename(path+leaf,n-leaf,m->name) ||
        (r->route && reserved(m->name))) return KWIN_DLL_PATH;
    if (kind!=KWIN_DLL_MAIN && (n-leaf<=5 || kdcmp(m->name+n-leaf-5,".dll")))
        return KWIN_DLL_PATH;
    for (uint32_t i=0;i<r->count;++i) {
        const struct kwin_dll_module *prev=&r->modules[i];
        if (!kdcmp(m->name,prev->name)) return KWIN_DLL_DUPLICATE;
        if (kdintersects(addr,size,prev->base,prev->image_size)) return KWIN_DLL_ADDRESS;
    }
    memcpy(m->path,path,n);
    m->base=addr; m->image_size=size; m->entry_rva=entry; m->kind=kind;
    *dest=m;
    return KWIN_DLL_OK;
}

enum kwin_dll_status kwin_dll_init(struct kwin_dll_registry *r, const char *path,
    uint64_t base, uint32_t size, uint32_t entry, kwin_link_resolve_fn cb, void *ctx) {
    if (!r) return KWIN_DLL_ARGUMENT;
    memset(r,0,sizeof(*r));
    struct kwin_dll_module *m;
    enum kwin_dll_status rc=reserve(r,path,base,size,entry,KWIN_DLL_MAIN,&m);
    if (rc) return rc;
    r->builtin=cb; r->ctx=ctx;
    r->count=1;
    return KWIN_DLL_OK;
}

enum kwin_dll_status kwin_dll_builtin(struct kwin_dll_registry *r, const char *path,
                                       uint64_t base, uint32_t size) {
    if (!r || !r->builtin) return KWIN_DLL_ARGUMENT;
    struct kwin_dll_module *m;
    enum kwin_dll_status rc=reserve(r,path,base,size,0,KWIN_DLL_BUILTIN,&m);
    if (!rc) ++r->count;
    return rc;
}

/* This compatibility level deliberately requires all export metadata inside
 * one read-only directory. This is a conservative subset of PE and means
 * neither the import binder nor guest writes can change the lookup graph. */
static bool in_directory(const struct kwin_dll_module *m,uint32_t a,uint32_t n) {
    return a>=m->directory && kdspan(a-m->directory,n,m->directory_bytes);
}
static const char *directory_string(const struct kwin_dll_module *m,uint32_t a,
                                    uint32_t cap) {
    if (!in_directory(m,a,1) || !kdascii(m->image+a,m->directory_bytes-(a-m->directory),cap))
        return NULL;
    return (const char *)m->image+a;
}

static bool forward(const char *s,char *dll,const char **name,uint16_t *ord) {
    char tmp[KWIN_LINK_MAX_DLL];
    uint32_t i=0;
    while (s[i] && s[i]!='.') {
        if (i>=KWIN_LINK_MAX_DLL-1) return false;
        tmp[i]=s[i];
        i++;
    }
    if (!i || !s[i] || !s[i+1]) return false;
    tmp[i]=0;
    if (!module_name(tmp,i+1,dll)) return false;
    const char *tail=s+i+1;
    if (tail[0]!='#') {
        if (!kdascii((const uint8_t *)tail,KWIN_LINK_MAX_NAME,KWIN_LINK_MAX_NAME))
            return false;
        *name=tail; *ord=0;
        return true;
    }
    if (!tail[1]) return false;
    uint32_t value=0;
    for (++tail; *tail; ++tail) {
        if (*tail<'0' || *tail>'9') return false;
        value=value*10u+(uint32_t)(*tail-'0');
        if (value>UINT16_MAX) return false;
    }
    *name=NULL; *ord=(uint16_t)value;
    return true;
}

static bool validate_exports(struct kwin_dll_module *m) {
    const struct kwin_pe_plan *p=m->plan;
    const uint8_t *img=m->image;
    /* A nonempty export directory was already checked by kwin_pe_parse.
     * All offsets here are from the PE32+ optional header. */
    if (!(p->directory_mask&1u) || p->headers_size<64) return false;
    uint32_t nt=kd32(img+60);
    if (!kdspan(nt,24+120,p->headers_size)) return false;
    const uint8_t *opt=img+nt+24;
    if (!(kd16(opt+70)&0x100u)) return false; /* NX-compatible images only */
    uint32_t a=kd32(opt+112), n=kd32(opt+116);
    if (n<40 || kdrun(p,a,KWIN_PE_R,KWIN_PE_W|KWIN_PE_X)<n) return false;
    if (kdintersects(a,n,p->iat_rva,p->iat_size) ||
        kdintersects(a,n,p->import_rva,p->import_size)) return false;
    m->directory=a; m->directory_bytes=n;
    const uint8_t *d=img+a;
    const char *claimed=directory_string(m,kd32(d+12),KWIN_LINK_MAX_DLL);
    if (kd32(d) || !claimed || !same(claimed,m->name)) return false;
    m->first_ordinal=kd32(d+16);
    m->functions=kd32(d+20); m->names=kd32(d+24);
    m->eat=kd32(d+28); m->npt=kd32(d+32); m->ordinal_table=kd32(d+36);
    if (!m->functions || m->functions>KWIN_DLL_MAX_EXPORTS || m->names>KWIN_DLL_MAX_EXPORTS ||
        m->first_ordinal>65536u-m->functions ||
        !in_directory(m,m->eat,4*m->functions) ||
        (m->names && (!in_directory(m,m->npt,4*m->names) ||
                      !in_directory(m,m->ordinal_table,2*m->names)))) return false;
    for (uint32_t i=0;i<m->functions;++i) {
        uint32_t f=kd32(img+m->eat+i*4);
        if (!f) continue; /* sparse ordinal hole */
        if (in_directory(m,f,1)) {
            const char *s=directory_string(m,f,KWIN_LINK_MAX_DLL+KWIN_LINK_MAX_NAME);
            char mod[KWIN_LINK_MAX_DLL];
            const char *name;
            uint16_t ord;
            if (!s || !forward(s,mod,&name,&ord)) return false;
        } else if (!kdrun(p,f,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)) return false;
    }
    const char *last=NULL;
    for (uint32_t i=0;i<m->names;++i) {
        const char *s=directory_string(m,kd32(img+m->npt+i*4),KWIN_LINK_MAX_NAME);
        uint16_t idx=kd16(img+m->ordinal_table+2*i);
        if (!s || (last && kdcmp(last,s)>=0) || idx>=m->functions ||
            !kd32(img+m->eat+4u*idx)) return false;
        last=s;
    }
    return true;
}

static enum kwin_dll_status stage(bool init, bool tls, struct kwin_dll_registry *r,
    const char *path, const uint8_t *file, size_t file_bytes,
    uint64_t base, struct kwin_pe_plan *plan, uint8_t *img, size_t cap) {
    if (!r || !path || !file || !plan || !img) return KWIN_DLL_ARGUMENT;
    if (!active(r) || r->linked) return KWIN_DLL_STATE;
    if (kdintersects((uintptr_t)r,sizeof(*r),(uintptr_t)img,cap) ||
        kdintersects((uintptr_t)r,sizeof(*r),(uintptr_t)plan,sizeof(*plan)) ||
        kdintersects((uintptr_t)plan,sizeof(*plan),(uintptr_t)file,file_bytes) ||
        kdintersects((uintptr_t)plan,sizeof(*plan),(uintptr_t)img,cap))
        return KWIN_DLL_ARGUMENT;
    for (uint32_t i=0;i<r->count;i++) {
        const struct kwin_dll_module *other=&r->modules[i];
        if (other->kind!=KWIN_DLL_PRIVATE) continue;
        if (kdintersects((uintptr_t)img,cap,(uintptr_t)other->image,other->image_size) ||
            kdintersects((uintptr_t)plan,sizeof(*plan),(uintptr_t)other->image,other->image_size) ||
            kdintersects((uintptr_t)img,cap,(uintptr_t)other->plan,sizeof(*plan)) ||
            kdintersects((uintptr_t)plan,sizeof(*plan),(uintptr_t)other->plan,sizeof(*plan)))
            return KWIN_DLL_ARGUMENT;
    }
    if (kwin_pe_parse(file,file_bytes,plan)!=KWIN_PE_OK) return KWIN_DLL_PE;
    /* TLS is opt-in AND mandatory for the TLS-specific path. No load
     * config, bound/delay IAT, CLR or reserved dirs. Import-bearing
     * private DLLs must declare their complete IAT span. */
    const uint32_t permitted=(1u<<0)|(1u<<1)|(1u<<2)|(1u<<3)|(1u<<4)|
                             (1u<<5)|(1u<<6)|(1u<<9)|(1u<<12);
    if (tls != !!(plan->directory_mask&(1u<<9))) return KWIN_DLL_UNSUPPORTED;
    if (!(plan->characteristics&0x2000u) || (!init && plan->entry_rva) ||
        (plan->directory_mask&~permitted) || (!!plan->import_size != !!plan->iat_size))
        return KWIN_DLL_UNSUPPORTED;
    struct kwin_dll_module *m;
    enum kwin_dll_status rc=reserve(r,path,base,plan->image_size,plan->entry_rva,KWIN_DLL_PRIVATE,&m);
    if (rc) return rc;
    if (kwin_pe_stage(file,file_bytes,plan,base,img,cap)!=KWIN_PE_OK) return KWIN_DLL_PE;
    m->image=img; m->plan=plan;
    if (!validate_exports(m)) return KWIN_DLL_EXPORTS;
    ++r->count;
    return KWIN_DLL_OK;
}

enum kwin_dll_status kwin_dll_stage(struct kwin_dll_registry *r,
    const char *path,const uint8_t *file,size_t file_bytes,uint64_t base,
    struct kwin_pe_plan *plan,uint8_t *img,size_t cap) {
    return stage(false,false,r,path,file,file_bytes,base,plan,img,cap);
}

enum kwin_dll_status kwin_dll_stage_initializable(struct kwin_dll_registry *r,
    const char *path,const uint8_t *file,size_t file_bytes,uint64_t base,
    struct kwin_pe_plan *plan,uint8_t *img,size_t cap) {
    return stage(true,false,r,path,file,file_bytes,base,plan,img,cap);
}

enum kwin_dll_status kwin_dll_stage_tls(struct kwin_dll_registry *r,
    const char *path,const uint8_t *file,size_t file_bytes,uint64_t base,
    struct kwin_pe_plan *plan,uint8_t *img,size_t cap) {
    return stage(true,true,r,path,file,file_bytes,base,plan,img,cap);
}

static bool find_index(const struct kwin_dll_module *m, const char *name,
                       uint16_t ordinal, uint32_t *idx) {
    if (!name) {
        if (ordinal<m->first_ordinal || ordinal-m->first_ordinal>=m->functions) return false;
        *idx=ordinal-m->first_ordinal;
        return true;
    }
    uint32_t lo=0, hi=m->names;
    while (lo<hi) {
        uint32_t mid=lo+(hi-lo)/2;
        uint32_t a=kd32(m->image+m->npt+4*mid);
        const char *key=(const char *)m->image+a;
        int cmp=kdcmp(name,key);
        if (!cmp) {
            *idx=kd16(m->image+m->ordinal_table+2*mid);
            return true;
        }
        if (cmp<0) hi=mid; else lo=mid+1;
    }
    return false;
}

static uint64_t resolve_with_edges(void *ctx, const char *dll, const char *name,
                                   uint16_t ordinal, uint32_t *edges) {
    struct kwin_dll_registry *r=ctx;
    if (!active(r) || !dll) return 0;
    struct kwin_dll_module *m=find(r,dll,name,true,ordinal);
    uint64_t seen[KWIN_DLL_MAX_FORWARD];
    for (uint32_t i=0; m && i<KWIN_DLL_MAX_FORWARD; i++) {
        if (m->kind==KWIN_DLL_MAIN) return 0;
        if (m->kind==KWIN_DLL_BUILTIN) {
            uint64_t target=r->builtin(r->ctx,m->name,name,ordinal);
            return kdguest(target)?target:0;
        }
        if (edges) *edges|=UINT32_C(1)<<(m-r->modules);
        uint32_t idx;
        if (!find_index(m,name,ordinal,&idx)) return 0;
        uint64_t key=((uint64_t)(m-r->modules)<<32)|idx;
        for (uint32_t j=0;j<i;++j) if (seen[j]==key) return 0;
        seen[i]=key;
        uint32_t a=kd32(m->image+m->eat+4*idx);
        if (!a) return 0;
        if (!in_directory(m,a,1)) return m->base+a;
        char mod[KWIN_LINK_MAX_DLL];
        if (!forward((const char *)m->image+a,mod,&name,&ordinal)) return 0;
        m=find(r,mod,name,true,ordinal);
    }
    return 0;
}

uint64_t kwin_dll_resolve(void *ctx, const char *dll, const char *name, uint16_t ordinal) {
    return resolve_with_edges(ctx,dll,name,ordinal,NULL);
}

struct resolving {
    struct kwin_dll_registry *r;
    uint32_t edges;
};

static uint64_t lookup_record(void *ctx, const char *dll,const char *name,uint16_t ordinal) {
    struct resolving *state=ctx;
    return resolve_with_edges(state->r,dll,name,ordinal,&state->edges);
}

_Static_assert(KWIN_DLL_MAX_MODULES<=32,"dependency bitset fits in uint32_t");

bool kwin_dll_order(struct kwin_dll_registry *r) {
    if (!active(r) || r->linked) return false;
    r->order_count=0;
    uint32_t pending=0;
    for (uint32_t i=0;i<r->count;i++) {
        if (r->modules[i].kind==KWIN_DLL_PRIVATE) pending|=UINT32_C(1)<<i;
    }
    const uint32_t all=pending;
    while (pending) {
        uint32_t previous=pending;
        for (uint32_t i=0;i<r->count;i++) {
            uint32_t bit=UINT32_C(1)<<i;
            if (!(pending&bit)) continue;
            uint32_t edges=r->modules[i].dependencies;
            if (edges&~all) { r->order_count=0; return false; }
            if (edges&pending) continue;
            r->order[r->order_count++]=(uint8_t)i;
            pending&=~bit;
        }
        if (previous==pending) { r->order_count=0; return false; }
    }
    return true;
}

enum kwin_dll_status kwin_dll_link(struct kwin_dll_registry *r, struct kwin_link_workspace *w) {
    if (!active(r) || r->linked) return KWIN_DLL_STATE;
    if (!w) return KWIN_DLL_ARGUMENT;
    for (uint32_t i=1;i<r->count;i++) {
        struct kwin_dll_module *m=&r->modules[i];
        if (m->kind!=KWIN_DLL_PRIVATE) continue;
        struct resolving worker={r,0};
        if (kwin_link_bind(m->plan,m->image,m->image_size,lookup_record,&worker,w)) {
            r->failed=true;
            return KWIN_DLL_IMPORTS;
        }
        m->dependencies=worker.edges;
    }
    if (!kwin_dll_order(r)) {
        r->failed=true;
        return KWIN_DLL_CYCLE;
    }
    r->linked=true;
    return KWIN_DLL_OK;
}

const char *kwin_dll_error(enum kwin_dll_status status) {
    static const char *const msg[]={
        "ok","bad DLL staging arguments","module count exceeded","invalid module path",
        "duplicate module basename","invalid or overlapping guest image","invalid PE or relocation",
        "unsupported DLL startup requirements","invalid or unsupported DLL exports",
        "DLL imports failed","invalid registry state","unsupported dependency cycle"
    };
    return (unsigned)status<sizeof(msg)/sizeof(*msg)?msg[status]:"unknown DLL error";
}
