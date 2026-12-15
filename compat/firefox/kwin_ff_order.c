/* This path never switches CR3. In particular, the presence of a GFID,
 * DLL entry, TEB, TLS callback, or W^X page is not permission to enter it. */
#include "kwin_ff_order.h"
#include "kwin_ff_personality.h"
#include "kwin_ff_live.h"
#include "../dll/kwin_bytes.h"

#define STACK_TOP UINT64_C(0x70000000)
#define STACK_BYTES UINT64_C(0x800000)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RO KWIN_VM_R
#define KFF_N 5
#define KFF_BIT(i) (UINT32_C(1) << (i))

static const struct expected {
    const char *path;
    u64 base;
    u32 bytes,entry,slot,cookie,edges;
} image[KFF_N]={
    {"C:\\Mozilla\\firefox.exe",0x140000000,0x10a000,0x3aeb0,0x6d9b0,0x75040,0x1e},
    {"C:\\Mozilla\\mozglue.dll",0x180000000,0xb9000,0x53640,0xa2458,0xae040,0x1c},
    {"C:\\Mozilla\\msvcp140.dll",0x181000000,0x9d000,0x60710,0x63638,0x927c0,0x18},
    {"C:\\Mozilla\\vcruntime140.dll",0x182000000,0x2c000,0x1ba60,0x20148,0x26040,0},
    {"C:\\Mozilla\\vcruntime140_1.dll",0x183000000,0xc000,0x44a0,0x5100,0x8040,8}
};
static const u32 init_order[4]={3,4,2,1};
static const char *const env[]={
    "KAMENOS=1","PROCESSOR_ARCHITECTURE=AMD64","SystemRoot=C:\\Windows",
    "TEMP=C:\\KamenOS\\Temp","TMP=C:\\KamenOS\\Temp","USERPROFILE=C:\\KamenOS"
};
/* The import walk, not module registration order, determines initialization.
 * Require the graph of this exact signed release, including EXE dependencies.
 * Keep it separate from the provider router, which is not yet linked. */
static bool graph(struct kwin_ff_order *s,const struct kwin_guard_input *in,
                  const struct kwin_guard_copy *copies,const u32 *edges) {
    struct kwin_dll_registry *r=&s->graph;
    r->count=KFF_N;
    for (u32 j=0;j<KFF_N;++j) {
        const struct expected *e=image+j;
        const struct kwin_pe_plan *p=in[j].plan;
        if (!p || !in[j].image || !copies[j].image || !kdvalid(p,in[j].bytes) ||
            in[j].base!=e->base || in[j].bytes!=e->bytes || copies[j].bytes!=e->bytes ||
            p->image_size!=e->bytes || p->entry_rva!=e->entry ||
            !!(p->characteristics&0x2000)!=!!j || edges[j]!=e->edges ||
            !kdrun(p,e->entry,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W)) return false;
        struct kwin_dll_module *m=r->modules+j;
        *m=(struct kwin_dll_module){.base=e->base,.image_size=e->bytes,.entry_rva=e->entry,
           .kind=j?KWIN_DLL_PRIVATE:KWIN_DLL_MAIN,.refs=1,.dependencies=edges[j],
           .pinned=true,.plan=p,.image=copies[j].image};
        strlcpy(m->path,e->path,sizeof m->path);
        strlcpy(m->name,e->path+sizeof("C:\\Mozilla\\")-1,sizeof m->name);
        for (u32 k=1;k<KFF_N;++k) if (edges[j]&KFF_BIT(k)) ++s->edges;
    }
    if (s->edges!=10 || !kwin_dll_order(r) || r->order_count!=4) return false;
    for (u32 j=0;j<4;++j) if (r->order[j]!=init_order[j]) return false;
    return !r->linked && !r->lifecycle_used;
}

static u32 mode(u32 f) {
    switch(f) {
    case KWIN_PE_R: return RO;
    case KWIN_PE_R|KWIN_PE_W: return RW;
    case KWIN_PE_R|KWIN_PE_X: return RX;
    default: return 0;
    }
}
/* Compare the full image with its authenticated parent before slot install.
 * A freshly seeded stack cookie must be the sole difference at this point.
 * No normal/delay import pointer is patched while providers are incomplete. */
static bool stage(kwin_vm *vm,const struct kwin_guard_input *src,u8 *dst,
                  const struct kwin_five_guard *g,u32 i) {
    const struct expected *e=image+i;
    const struct kwin_pe_plan *p=src->plan;
    const u32 c=e->cookie,sl=e->slot;
    u32 cfg=i<2?g->pair.config[i].directory_rva:g->crt[i-2].directory_rva;
    u64 cookie=kd64(dst+c);
    if (!cookie || cookie>=UINT64_C(0xffffffffffff) || cookie==kd64(src->image+c) ||
        memcmp(src->image,dst,c) || memcmp(src->image+c+8,dst+c+8,e->bytes-c-8) ||
        !kdspan(cfg,128,p->image_size) || kd64(dst+cfg+88)!=src->base+c ||
        kd64(dst+cfg+112)!=src->base+sl || kd64(dst+cfg+120)!=src->base+sl+16 ||
        kdrun(p,sl,KWIN_PE_R,KWIN_PE_W|KWIN_PE_X)<24 ||
        !p->iat_size || kdrun(p,p->iat_rva,KWIN_PE_R,KWIN_PE_W|KWIN_PE_X)<p->iat_size ||
        kdintersects(sl,24,p->iat_rva,p->iat_size)) return false;
    kdput64(dst+sl,KFF_CHECK_VA);
    kdput64(dst+sl+16,KFF_DISPATCH_VA);
    if (!kwin_vm_map(vm,e->base,p->headers_size,RO,dst,p->headers_size)) return false;
    for (u32 j=0;j<p->section_count;++j) {
        const struct kwin_pe_section *a=p->sections+j;
        u32 permissions=mode(a->flags);
        if (!a->size || !permissions || !kdspan(a->rva,a->size,e->bytes) ||
            !kwin_vm_map(vm,e->base+a->rva,a->size,permissions,dst+a->rva,a->size))
            return false;
    }
    return true;
}
static bool ro(const kwin_vm *vm,u64 pos,u32 n) {
    struct kwin_vm_view view;
    return n && kwin_vm_query(vm,pos,&view) && !view.section && !view.arena &&
        view.access==RO && view.limit>=pos && n<=view.limit-pos &&
        kwin_vm_check(vm,pos,n,RO);
}
static bool u64eq(const kwin_vm *vm,u64 at,u64 want) {
    u64 got=0;
    return kwin_vm_read(vm,&got,at,8) && got==want;
}
static bool verify(struct kwin_ff_order *s) {
    const struct kwin_process *p=&s->process;
    const kwin_vm *vm=p->vm;
    if (!kwin_process_ready(p) || p->layout.module_count!=KFF_N ||
        !u64eq(vm,p->layout.teb+0x30,p->layout.teb) ||
        !u64eq(vm,p->layout.teb+0x58,KWIN_TLS_BASE) ||
        !u64eq(vm,p->layout.teb+0x60,p->layout.peb) ||
        !u64eq(vm,p->layout.peb+0x10,image[0].base) ||
        !u64eq(vm,p->layout.peb+0x18,p->layout.ldr) ||
        !u64eq(vm,p->layout.peb+0x30,KWIN_HEAP_VA) ||
        kwin_vm_check(vm,p->stack_limit-1,1,RO) || kwin_vm_check(vm,p->stack_top,1,RO) ||
        kwin_vm_check(vm,p->stack_limit,1,KWIN_VM_X) ||
        !kwin_memory_owned_by(s->memory,p)) return false;
    for (u32 j=0;j<KFF_N;++j) {
        const struct expected *e=image+j;
        const struct kwin_pe_plan *plan=s->graph.modules[j].plan;
        u64 slot=e->base+e->slot;
        if (!ro(vm,e->base+plan->iat_rva,plan->iat_size) || !ro(vm,slot,24) ||
            !u64eq(vm,slot,KFF_CHECK_VA) || !u64eq(vm,slot+16,KFF_DISPATCH_VA) ||
            !kwin_vm_check(vm,e->base+e->entry,1,RX) ||
            kwin_vm_check(vm,e->base+e->entry,1,KWIN_VM_W)) return false;
        ++s->readonly_iats;
    }
    /* Walk the actual PEB.Ldr.InInitializationOrderModuleList, not a local
     * reconstruction. The EXE must be absent and each DLL must be unique. */
    u64 head=p->layout.ldr+0x30,node=head,prev=head;
    for (u32 j=0;j<4;++j) {
        u32 id=s->graph.order[j];
        if (!kwin_vm_read(vm,&node,prev,8) || node==head || node<p->layout.ldr ||
            !u64eq(vm,node+8,prev) || !u64eq(vm,node+0x10,image[id].base) ||
            !u64eq(vm,node+0x18,image[id].base+image[id].entry)) return false;
        prev=node;
    }
    return u64eq(vm,node,head) && u64eq(vm,head+8,prev);
}
static bool snapshot(struct kwin_ff_order *s,const struct kwin_guard_input *in) {
    static const u32 tls_slot[2]={0x755a0,0xae49c};
    static const u32 tls_raw[2]={0x7a000,0xb6000},tls_bytes[2]={33,48};
    static const u64 tls_calls[3]={0x140034a80,0x140038120,0x180052090};
    kwin_vm *vm=s->process.vm;
    u64 data=0,prior=0;
    if (s->tls.count!=3) return false;
    for (u32 i=0;i<2;++i) {
        u32 slot;
        u8 check[48];
        if (!kwin_vm_read(vm,&slot,image[i].base+tls_slot[i],4) || slot!=i ||
            !kwin_vm_read(vm,&data,KWIN_TLS_BASE+8*i,8) || (data&7u) ||
            data<KWIN_TLS_BASE+8*KWIN_TLS_MAX_MODULES || data<prior ||
            data>KWIN_TLS_BASE+KWIN_TLS_MAX_BYTES-tls_bytes[i] ||
            !kwin_vm_check(vm,data,tls_bytes[i],RW) ||
            !kwin_vm_read(vm,check,data,tls_bytes[i]) ||
            memcmp(check,in[i].image+tls_raw[i],tls_bytes[i])) return false;
        prior=data+tls_bytes[i];
        ++s->tls_modules;
    }
    for (u32 j=0;j<=4;++j) {
        u32 i=j<4?s->graph.order[j]:0;
        const struct expected *e=image+i;
        for (u32 t=0;t<s->tls.count;++t) {
            const struct kwin_tls_callback *c=s->tls.entries+t;
            if (c->image_base!=e->base) continue;
            if (c->callback!=tls_calls[t] || s->nsteps>=ARRAY_LEN(s->steps) ||
                !kwin_vm_check(vm,c->callback,1,RX)) return false;
            s->steps[s->nsteps++]=(struct kwin_ff_step){KFF_TLS_ATTACH,i,c->callback};
        }
        if (s->nsteps>=ARRAY_LEN(s->steps)) return false;
        s->steps[s->nsteps++]=(struct kwin_ff_step){i?KFF_DLL_ATTACH:KFF_EXE_START,i,e->base+e->entry};
    }
    return s->nsteps==8 && s->steps[3].kind==KFF_TLS_ATTACH && s->steps[3].index==1 &&
        s->steps[5].kind==KFF_TLS_ATTACH && !s->steps[5].index &&
        s->steps[6].kind==KFF_TLS_ATTACH && !s->steps[6].index;
}

enum kwin_ff_setup kwin_ff_order_prepare(struct kwin_ff_order *s,kwin_vm *vm,
         const struct kwin_guard_input in[5],const struct kwin_guard_copy copies[5],
         const struct kwin_five_guard *g,const u32 dependencies[5]) {
    if (!s || s->graph.count || !vm || kwin_vm_cr3(vm) || !in || !copies ||
        !g || !g->indexed || !g->seeded || !g->pair.seeded || !dependencies)
        return KFF_SETUP_ARGUMENT;
    if (!graph(s,in,copies,dependencies)) return KFF_SETUP_GRAPH;
    if (!kwin_ff_live_map(vm)) return KFF_SETUP_STAGE;
    struct kwin_startup_module modules[KFF_N];
    struct kwin_tls_module tls[KFF_N];
    for (u32 j=0;j<KFF_N;++j) {
        if (!stage(vm,in+j,copies[j].image,g,j)) return KFF_SETUP_STAGE;
        tls[j]=(struct kwin_tls_module){image[j].base,in[j].plan};
        u32 idx=j?init_order[j-1]:0;
        const struct expected *e=image+idx;
        modules[j]=(struct kwin_startup_module){e->path,e->base,e->bytes,e->entry};
    }
    u32 nt=kd32(in[0].image+60);
    if (!kdspan(nt,112,in[0].plan->headers_size) ||
        kd64(in[0].image+nt+24+72)!=STACK_BYTES ||
        !kwin_vm_map(vm,STACK_TOP-STACK_BYTES,STACK_BYTES,RW,NULL,0)) return KFF_SETUP_STACK;
    const struct kwin_startup_request request={
        .base=KWIN_PROCESS_BASE,.image_base=image[0].base,.image_bytes=image[0].bytes,
        .stack_limit=STACK_TOP-STACK_BYTES,.stack_top=STACK_TOP,.pid=1001,.tid=2002,
        .image_path=image[0].path,.directory="C:\\Mozilla",.env=env,.env_count=ARRAY_LEN(env),
        .modules=modules,.module_count=KFF_N
    };
    if (!kwin_process_map(&s->process,vm,&request) ||
        !kwin_ff_personality_peb(&s->process,true)) return KFF_SETUP_PROCESS;
    if (!kwin_tls_install(&s->process,tls,KFF_N,&s->tls)) return KFF_SETUP_TLS;
    s->profile=kwin_profile_open(&s->process,&request);
    s->memory=kwin_memory_open(&s->process,image[0].bytes);
    if (!s->profile || !s->memory) return KFF_SETUP_MEMORY;
    if (!kwin_vm_seal(vm)) return KFF_SETUP_SEAL;
    if (!verify(s) || !kwin_ff_personality_peb(&s->process,false)) return KFF_SETUP_VERIFY;
    if (!snapshot(s,in) || !kwin_ff_live_bind(&s->callbacks,s,g)) return KFF_SETUP_PLAN;
    return KFF_SETUP_OK;
}
void kwin_ff_order_close(struct kwin_ff_order *s) {
    if (!s) return;
    if (s->memory) kwin_memory_close(s->memory);
    if (s->profile) kwin_profile_close(s->profile);
    kwin_process_release(&s->process);
    memset(s,0,sizeof *s);
}
