/* Directory 13 for Firefox 157.0 x64 en-US. Real, authenticated compiler
 * helpers perform every delay load, resolve and store. No PE writes are
 * performed here. Register only process-local services with real backends.
 * This module can narrow an authorization but cannot grant PE entry. */
#include "kwin_ff_late.h"
#include "kwin_ff_winmm.h"
#include "../delay/kwin_delay.h"
#include "../dll/kwin_bytes.h"
#include <bearssl_hash.h>
#ifdef KWIN_FF_GUI_ENABLED
#include "kwin_ff_ui.h"
#endif
#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
#define REGISTRY_EXTRA 2u
#else
#define REGISTRY_EXTRA 0u
#endif
#define LATE_RO KWIN_VM_R
#define LATE_RW (KWIN_VM_R|KWIN_VM_W)
#define LATE_RX (KWIN_VM_R|KWIN_VM_X)
#define SYS "C:\\Windows\\System32\\"
enum { WINMM=0,ADVAPI,USER,OLE,SHELL,UNAVAILABLE,START=7,END=START+UNAVAILABLE };
enum { NONE=0,TIMER,TOKEN,KEYS,OBJECTS,COM,FOLDERS,GUI };
enum { MAX_SLOTS=105,MAX_TABLES=13,EXE=0,MOZ=1 };
struct module { const char *name,*path; u64 base; };
#define ENTRY(n,v) {n,SYS n,UINT64_C(v)}
static const struct module vault[]={
    ENTRY("winmm.dll",0x4e130000),
    ENTRY("advapi32.dll",0x4e134000),
    ENTRY("user32.dll",0x4e135000),
    ENTRY("ole32.dll",0x4e136000),
    ENTRY("shell32.dll",0x4e137000)
};
#undef ENTRY
struct image {
    u64 base;
    u32 raw,size,entry,index,first,tables,slots,ordinals;
    /* Initialized metadata (RO), compiled helpers (RX), handles/IAT (RW). */
    u32 metadata,meta_end,helpers,code_end,data,data_end;
    const char *file,*stage;
};
static const struct image images[]={
    {UINT64_C(0x140000000),1081984,0x10a000,0x3aeb0,0,0,7,78,5,
     0x6da70,0x6e489,0x62166,0x6284f,0x75238,0x75518,
     "6a6175344a8cb4215d3c5202f718531adc0c13828e36f47a13a934cee61c0c7b",
     "2fbcd0b4501ccc48d8aa255cf6178ecf2d360fc26effaafb4d825778bf2081c3"},
    {UINT64_C(0x180000000),736384,0xb9000,0x53640,5,7,6,27,1,
     0xa2528,0xa2962,0x92d26,0x93134,0xae300,0xae438,
     "b70e0997bd8e7ea3e5caf90c84e33c07272e1ee11dba21ab16b596111019b2c4",
     "3f3b8f05c88c7ca0daf3feab953266ac9309ccdc7d982792d82875e97ec7418b"}
};
struct group {
    const char *dll;
    u32 source,host,handle,iat,first,n;
};
static const struct group groups[]={
    {"ADVAPI32.dll",EXE,ADVAPI,0x75238,0x75270,0,54},
    {"OLEAUT32.dll",EXE,UNAVAILABLE,0x75240,0x75428,54,5},
    {"ole32.dll",EXE,OLE,0x75248,0x75458,59,6},
    {"USERENV.dll",EXE,UNAVAILABLE,0x75250,0x75490,65,1},
    {"SHELL32.dll",EXE,SHELL,0x75258,0x754a0,66,2},
    {"WINMM.dll",EXE,WINMM,0x75260,0x754b8,68,1},
    {"USER32.dll",EXE,USER,0x75268,0x754c8,69,9},
    {"dbghelp.dll",MOZ,UNAVAILABLE,0xae300,0xae330,78,7},
    {"OLEAUT32.dll",MOZ,UNAVAILABLE,0xae308,0xae370,85,1},
    {"ole32.dll",MOZ,OLE,0xae310,0xae380,86,4},
    {"CRYPT32.dll",MOZ,UNAVAILABLE,0xae318,0xae3a8,90,11},
    {"USER32.dll",MOZ,USER,0xae320,0xae408,101,2},
    {"WINMM.dll",MOZ,WINMM,0xae328,0xae420,103,2}
};
_Static_assert(ARRAY_LEN(groups)==MAX_TABLES && ARRAY_LEN(vault)==UNAVAILABLE,
    "review delay group count or service identities");
struct cell {
    u32 name,helper,op,kind;
    bool pending,used;
};
struct kwin_ff_late_bank {
    struct kwin_ff_late_providers providers;
    struct kwin_ff_delay_clock clock;
    struct kwin_ff_folders folders;
    const u8 *immutable[2];
    struct cell cell[MAX_SLOTS];
};
static bool providers(const struct kwin_ff_late_providers *p,kwin_vm *vm) {
    return p && vm && p->token && p->token->owner==vm && p->keys && p->keys->owner==vm &&
        p->objects && p->objects->owner==vm && p->com && p->com->owner==vm &&
        p->files && p->files->owner==vm && p->files->scratch && p->files->broker &&
        p->token->handles==p->files->broker && p->files->broker->owner==vm;
}
static bool ordinary(const struct kwin_dll_registry *r) {
    static const char *const names[]={"firefox.exe","kernel32.dll","vcruntime140.dll",
        "vcruntime140_1.dll","msvcp140.dll","mozglue.dll","ntdll.dll"};
    if (!r || r->count<START || r->failed || !r->builtin) return false;
    for (u32 j=0;j<START;++j) {
        const struct kwin_dll_module *m=r->modules+j;
        enum kwin_dll_kind kind=j==0?KWIN_DLL_MAIN:
            (j==1 || j==6)?KWIN_DLL_BUILTIN:KWIN_DLL_PRIVATE;
        if (m->kind!=kind || strcmp(m->name,names[j])) return false;
    }
    return r->modules[1].base==KWIN_THUNK_VA && r->modules[1].image_size==8192;
}
static bool digest(const u8 *p,u32 n,const char *want) {
    br_sha256_context h;
    u8 sum[32];
    br_sha256_init(&h);
    br_sha256_update(&h,p,n);
    br_sha256_out(&h,sum);
    const char *hex="0123456789abcdef";
    for (u32 i=0;i<32;++i)
        if (hex[sum[i]>>4]!=want[i*2] || hex[sum[i]&15]!=want[i*2+1]) return false;
    return true;
}
static u64 target(const struct kwin_ff_late_bank *b,u32 host,const char *name,u32 *kind) {
    const struct kwin_ff_late_providers *p=&b->providers;
    const char *dll=vault[host].name;
    u64 dst=0;
    *kind=NONE;
    switch (host) {
    case WINMM:
        dst=kwin_ff_winmm_import(&b->clock,dll,name,0);
        if (dst) *kind=TIMER;
        break;
    case ADVAPI: {
        /* Only these concrete headings ensure exact API-set contracts. */
        const char *sec=!strcmp(name,"OpenProcessToken")?
            "api-ms-win-core-processthreads-l1-1-0.dll":"api-ms-win-security-base-l1-1-0.dll";
        u64 token=kwin_ff_token_import(p->token,sec,name,0);
        u64 key=kwin_ff_registry_import(p->keys,"api-ms-win-core-registry-l1-1-0.dll",name,0);
#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
        u64 extra=kwin_ff_registry_late_import(p->keys,dll,name,0);
        if (extra && key) return 0;
        if (extra) key=extra;
#endif
        if (token && key) return 0;
        dst=token?token:key;
        if (dst) *kind=token?TOKEN:KEYS;
        break;
    }
    case USER:
        dst=kwin_userobjects_import(p->objects,dll,name,0);
        if (dst) *kind=OBJECTS;
#ifdef KWIN_FF_GUI_ENABLED
        if (!dst && p->ui && (!strcmp(name,"DefWindowProcW") || !strcmp(name,"PeekMessageW"))) {
            dst=kwin_ff_ui_startup_import(p->ui,dll,name,0);
            if (dst!=kwin_invoke_address(!strcmp(name,"PeekMessageW")?0x107:0x10a)) return 0;
            *kind=GUI;
        }
#endif
        break;
    case OLE:
        dst=kwin_winrt_import(p->com,dll,name,0);
        if (dst) { *kind=COM; break; }
        /* fall through */
    case SHELL:
        dst=kwin_ff_folders_import(&b->folders,dll,name,0);
        if (dst) *kind=FOLDERS;
        break;
    default: break;
    }
    return dst;
}
static u32 selector(kwin_vm *vm,u64 addr) {
    if (addr<KWIN_THUNK_VA || addr-KWIN_THUNK_VA>=KWIN_THUNK_BYTES ||
        (addr-KWIN_THUNK_VA)%KWIN_THUNK_LEN) return 0;
    u32 op=KWIN_OP_LOW+(u32)((addr-KWIN_THUNK_VA)/KWIN_THUNK_LEN);
    return kcrt_exact(vm,op)?op:0;
}
static bool index_image(struct kwin_ff_late *s,const struct kwin_ff_pair_input *input,
                        u32 source,struct kwin_delay_plan *d) {
    const struct image *im=images+source;
    const struct kwin_dll_module *m=s->graph->modules+im->index;
    struct kwin_pe_plan verify;
    if (!input->image || !input->source || !input->plan || input->bytes!=im->raw ||
        input->length!=im->size || !digest(input->source,im->raw,im->file) ||
        !digest(input->image,im->size,im->stage) ||
        kwin_pe_parse(input->source,input->bytes,&verify)!=KWIN_PE_OK ||
        memcmp(input->plan,&verify,sizeof verify) || verify.image_base!=im->base ||
        verify.image_size!=im->size || verify.entry_rva!=im->entry || m->base!=im->base ||
        m->image_size!=im->size || m->entry_rva!=im->entry ||
        kwin_delay_inspect(&verify,input->image,im->size,im->base,d)!=KWIN_DELAY_OK ||
        d->tables!=im->tables || d->slots!=im->slots || d->ordinals!=im->ordinals) return false;
    struct kwin_ff_late_bank *b=s->bank;
    b->immutable[source]=input->image;
    for (u32 i=0;i<d->tables;++i) {
        const struct kwin_delay_table *t=d->table+i;
        const struct group *g=groups+im->first+i;
        if (g->source!=source || t->handle!=g->handle || t->iat!=g->iat ||
            t->first+(source?78u:0u)!=g->first || g->n!=t->count ||
            strcmp((const char *)input->image+t->dll,g->dll)) return false;
        for (u32 j=0;j<t->count;++j) {
            const struct kwin_delay_slot *a=d->slot+t->first+j;
            struct cell *c=b->cell+g->first+j;
            c->name=a->name;
            c->helper=a->initial;
            if (c->helper<im->helpers || c->helper>=im->code_end ||
                (c->name && (c->name<im->metadata || c->name>=im->meta_end))) return false;
            if (!a->name || a->ordinal || g->host>=UNAVAILABLE) continue;
            const char *name=(const char *)input->image+a->name;
            u64 addr=target(b,g->host,name,&c->kind);
            if (!addr) continue;
            c->op=selector(s->owner,addr);
            if (!c->op || !c->kind) return false;
            ++s->available[source];
        }
    }
    return true;
}
bool kwin_ff_late_prepare(struct kwin_ff_late *s,kwin_vm *vm,
    struct kwin_dll_registry *graph,const struct kwin_ff_pair_input inputs[2],
    const struct kwin_ff_late_providers *p) {
    if (!s || s->owner || s->graph || s->bank || !providers(p,vm) ||
        kwin_vm_cr3(vm) || !ordinary(graph) || graph->count!=START || graph->linked || !inputs)
        return false;
    struct kwin_ff_late_bank *b=kmalloc_try(sizeof *b);
    if (!b) return false;
    memset(b,0,sizeof *b);
    b->providers=*p;
    b->clock.owner=vm;
    b->clock.resolution=KFFD_DEFAULT;
    struct kwin_ff_late c={.owner=vm,.graph=graph,.bank=b};
    struct kwin_delay_plan *d=kmalloc_try(sizeof *d);
    if (!d || !kwin_ff_folders_enable(&b->folders,vm,p->files) ||
        !index_image(&c,inputs,EXE,d) || !index_image(&c,inputs+1,MOZ,d) ||
        c.available[EXE]!=24+REGISTRY_EXTRA || (c.available[MOZ]!=4 && c.available[MOZ]!=6)) goto fail;
    for (u32 j=0;j<UNAVAILABLE;++j) {
        const struct module *m=vault+j;
        if (!kwin_vm_map(vm,m->base,4096,LATE_RO,m->path,strlen(m->path)+1) ||
            kwin_dll_builtin(graph,m->path,m->base,4096)!=KWIN_DLL_OK) goto fail;
    }
    kfree(d);
    *s=c;
    return true;
fail:
    if (d) kfree(d);
    kwin_ff_folders_release(&b->folders);
    kfree(b);
    return false;
}
void kwin_ff_late_release(struct kwin_ff_late *s) {
    if (!s) return;
    if (s->bank) {
        kwin_ff_folders_release(&s->bank->folders);
        kfree(s->bank);
    }
    memset(s,0,sizeof *s);
}
static bool exact(const kwin_vm *vm,u64 va,u32 n,u32 mode) {
    struct kwin_vm_view v;
    return n && kwin_vm_query(vm,va,&v) && !v.section && !v.arena &&
        v.access==mode && va<v.limit && n<=v.limit-va;
}
static bool healthy(const struct kwin_ff_late *s) {
    if (!s || !s->bank || !providers(&s->bank->providers,s->owner) ||
        !kwin_vm_cr3(s->owner) || !ordinary(s->graph) ||
        s->graph->count!=END || !s->graph->linked || s->bank->clock.owner!=s->owner ||
        s->bank->folders.owner!=s->owner || s->bank->folders.volume!=s->bank->providers.files->scratch)
        return false;
    for (u32 j=0;j<UNAVAILABLE;++j) {
        const struct kwin_dll_module *m=s->graph->modules+START+j;
        const struct module *known=vault+j;
        char buf[64];
        size_t bytes=strlen(known->path)+1;
        if (m->kind!=KWIN_DLL_BUILTIN || m->image_size!=4096 || m->base!=known->base ||
            strcmp(known->path,m->path) || strcmp(known->name,m->name) ||
            bytes>sizeof buf || !exact(s->owner,m->base,4096,LATE_RO) ||
            !kwin_vm_read(s->owner,buf,m->base,bytes) || memcmp(buf,known->path,bytes)) return false;
    }
    return true;
}
static bool immutable(const struct kwin_ff_late *s,u32 i,u32 begin,u32 end,u32 mode) {
    const struct image *im=images+i;
    u8 tmp[128];
    if (!s->bank->immutable[i] || begin>=end || end>im->size ||
        !exact(s->owner,im->base+begin,end-begin,mode)) return false;
    for (u32 j=begin;j<end;) {
        u32 n=end-j;
        if (n>sizeof tmp) n=sizeof tmp;
        if (!kwin_vm_read(s->owner,tmp,im->base+j,n) || memcmp(tmp,s->bank->immutable[i]+j,n))
            return false;
        j+=n;
    }
    return true;
}
static u64 address(const struct kwin_ff_late *s,const struct group *g,const struct cell *c) {
    if (!c->op || !c->name || g->host>=UNAVAILABLE) return 0;
    u32 kind=NONE;
    const char *name=(const char *)s->bank->immutable[g->source]+c->name;
    u64 dst=target(s->bank,g->host,name,&kind);
    return dst && kind==c->kind && dst==kwin_invoke_address(c->op) &&
        kcrt_exact(s->owner,c->op) ? dst : 0;
}
static bool validate_image(const struct kwin_ff_late *s,u32 i) {
    const struct image *im=images+i;
    const struct kwin_dll_module *m=s->graph->modules+im->index;
    u8 tmp[0x2e0];
    const u32 n=im->data_end-im->data;
    if (m->base!=im->base || m->image_size!=im->size || m->entry_rva!=im->entry ||
        !immutable(s,i,im->metadata,im->meta_end,LATE_RO) ||
        !immutable(s,i,im->helpers,im->code_end,LATE_RX) || n>sizeof tmp ||
        !exact(s->owner,im->base+im->data,n,LATE_RW) ||
        !kwin_vm_read(s->owner,tmp,im->base+im->data,n)) return false;
    for (u32 t=0;t<im->tables;++t) {
        const struct group *g=groups+im->first+t;
        u64 h=kd64(tmp+(g->handle-im->data));
        if (h && (g->host>=UNAVAILABLE || vault[g->host].base!=h ||
            !s->graph->modules[START+g->host].refs)) return false;
        const u8 *iat=tmp+(g->iat-im->data);
        if (kd64(iat+8*g->n)) return false;
        for (u32 j=0;j<g->n;++j) {
            const struct cell *c=s->bank->cell+g->first+j;
            u64 got=kd64(iat+8*j);
            if ((c->pending || c->used) && !h) return false;
            if (got==im->base+c->helper && !c->used) continue;
            if (!h || !c->pending || !got || got!=address(s,g,c)) return false;
        }
    }
    return true;
}
bool kwin_ff_late_validate(const struct kwin_ff_late *s) {
    return healthy(s) && validate_image(s,EXE) && validate_image(s,MOZ);
}
u64 kwin_ff_late_service(void *ctx,const char *dll,const char *name,u16 ordinal) {
    const struct kwin_ff_late *s=ctx;
    if (!dll || !name || ordinal || !healthy(s)) return 0;
    u64 found=0;
    for (u32 i=0;i<MAX_TABLES;++i) {
        const struct group *g=groups+i;
        if (g->host>=UNAVAILABLE || strcmp(dll,vault[g->host].name) ||
            !s->graph->modules[START+g->host].refs) continue;
        for (u32 j=0;j<g->n;++j) {
            const struct cell *c=s->bank->cell+g->first+j;
            if (!c->name || !c->op ||
                strcmp(name,(const char *)s->bank->immutable[g->source]+c->name)) continue;
            u64 dst=address(s,g,c);
            if (!dst || (found && found!=dst)) return 0;
            found=dst;
        }
    }
    return found;
}
static bool match(const struct kwin_ff_late *s,u64 at,u64 want) {
    u64 v;
    return kwin_vm_read(s->owner,&v,at,sizeof v) && v==want;
}
static bool origin(const struct kwin_ff_late *s,u32 i,u64 pc) {
    const struct image *im=images+i;
    return pc>=im->base && pc-im->base<im->size && exact(s->owner,pc,1,LATE_RX);
}
static bool trap(const struct kwin_ff_late *s,const struct regs *r,u64 *ret) {
    u64 args[12];
    return r && r->cs==0x23 && r->ss==0x1b && r->vec==0x80 && !r->err &&
        r->rax>=KWIN_OP_LOW && r->rax<KWIN_OP_END && kcrt_exact(s->owner,(u32)r->rax) &&
        kwin_invoke_args(s->owner,r,2,args) && kwin_vm_read(s->owner,ret,r->rsp,8);
}
bool kwin_ff_late_observe(struct kwin_ff_late *s,const struct regs *r,u64 result) {
    if (!s || !s->bank || !r) return false;
    if (r->rax!=0x242 || !result) return true;
    u32 id=0;
    while (id<UNAVAILABLE && r->rcx!=vault[id].base) ++id;
    if (id==UNAVAILABLE) return true; /* unrelated successful ordinary lookup */
    u64 ret;
    if (!kwin_ff_late_validate(s) || !trap(s,r,&ret)) return false;
    for (u32 t=0;t<MAX_TABLES;++t) {
        const struct group *g=groups+t;
        if (g->host!=id || !origin(s,g->source,ret)) continue;
        u64 base=images[g->source].base;
        if (!match(s,base+g->handle,r->rcx)) return false;
        for (u32 j=0;j<g->n;++j) {
            struct cell *c=s->bank->cell+g->first+j;
            if (!c->op || !c->name || base+c->name!=r->rdx) continue;
            if (c->used || !match(s,base+g->iat+8*j,base+c->helper) ||
                result!=address(s,g,c)) return false;
            if (!c->pending) ++s->granted[g->source];
            c->pending=true;
            return true;
        }
    }
    return false;
}
static struct cell *admitted(const struct kwin_ff_late *s,u64 op,u64 pc,u32 *source) {
    if (!s || !s->bank || op<KWIN_OP_LOW || op>=KWIN_OP_END) return NULL;
    for (u32 i=0;i<MAX_TABLES;++i) {
        const struct group *g=groups+i;
        for (u32 j=0;j<g->n;++j) {
            struct cell *c=s->bank->cell+g->first+j;
            if (c->op!=op || !c->pending || !origin(s,g->source,pc)) continue;
            if (!kwin_ff_late_validate(s) ||
                !match(s,images[g->source].base+g->iat+8*j,kwin_invoke_address(c->op))) return NULL;
            *source=g->source;
            return c;
        }
    }
    return NULL;
}
bool kwin_ff_late_permits(const struct kwin_ff_late *s,u64 op,u64 caller) {
    u32 i;
    return admitted(s,op,caller,&i)!=NULL;
}
bool kwin_ff_late_call(struct kwin_ff_late *s,struct kwin_process *p,
                       struct kwin_profile *profile,struct regs *r) {
    u64 ret;
    if (!s || !s->owner || !p || p->vm!=s->owner || p->image_base!=images[EXE].base ||
        !kwin_process_ready(p) || !trap(s,r,&ret)) return false;
    const u64 low=p->active?p->active->stack_limit:p->stack_limit;
    const u64 top=p->active?p->active->stack_top:p->stack_top;
    if (r->rsp<low || top<40 || r->rsp>top-40) return false;
    u32 i;
    struct cell *c=admitted(s,r->rax,ret,&i);
    if (!c) return false;
    struct kwin_ff_late_bank *b=s->bank;
    const struct kwin_ff_late_providers *v=&b->providers;
    bool ok=false;
    switch (c->kind) {
    case TIMER: ok=kwin_ff_winmm_call(&b->clock,p,r); break;
    case TOKEN: ok=kwin_ff_token_call(v->token,p,r); break;
    case KEYS:
#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
        if (!kwin_ff_registry_op(r->rax)) {
            ok=profile && kwin_ff_registry_late_call(v->keys,p,r);
            break;
        }
#endif
        ok=profile && kwin_ff_registry_call(v->keys,p,profile,r);
        break;
    case OBJECTS: ok=kwin_userobjects_call(v->objects,p,r); break;
    case COM: ok=kwin_winrt_call(v->com,p,r); break;
    case FOLDERS: ok=kwin_ff_folders_call(&b->folders,p,r); break;
#ifdef KWIN_FF_GUI_ENABLED
    case GUI: ok=v->ui && kwin_ff_ui_startup_call(v->ui,p,r); break;
#endif
    default: return false;
    }
    if (!ok) return false;
    c->used=true;
    if (s->calls[i]!=UINT32_MAX) ++s->calls[i];
    return true;
}
