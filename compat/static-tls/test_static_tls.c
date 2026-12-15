/* Host mode: real staged PE files, private VM and process adapter; no guest
 * execution here. The lifecycle lab separately exercises callbacks in CPL3. */
#include "kwin_tls_seed.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned checks, allocations;
static int fail_after = -1;
#define CHECK(e) do { ++checks; if (!(e)) { \
    fprintf(stderr, "TLS failure: %s (%s:%d)\n", #e, __FILE__, __LINE__); \
    exit(1); } } while (0)
#define ID(name, id) S_##name = id,
enum ids { KWIN_PROCESS_APIS(ID) };
#undef ID

u64 kwin_vm_test_cr3, kwin_vm_test_cr4, kwin_vm_test_efer;
bool kwin_vm_test_nx = true;
static _Alignas(4096) u64 root[512];
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void klog(const char *fmt, ...) { (void)fmt; CHECK(false); }
void *kmalloc_try(size_t n) {
    if (!fail_after) return NULL;
    if (fail_after>0) --fail_after;
    void *p=malloc(n);
    CHECK(p);
    ++allocations;
    return p;
}
void kfree(void *p) { CHECK(p && allocations); --allocations; free(p); }

#define EXE UINT64_C(0x500000)
#define DLL UINT64_C(0x181000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * KWIN_VM_PAGE_SIZE)
#define RW (KWIN_VM_R | KWIN_VM_W)
#define RX (KWIN_VM_R | KWIN_VM_X)
#define VECTOR (KWIN_PROCESS_BASE + 0x58)
#define APP "C:\\KamenOS\\thread_store.exe"
enum variant {
    OK, REJECT_DLL, NO_TLS, EMPTY_LIST, EMPTY_TLS, MAX_ALIGN, DEFAULT_ALIGN,
    MAX_CALLS, BAD_DOS, BAD_NT, BAD_OPTIONAL, BAD_MASK, BAD_DIR, BAD_SIZE,
    RAW_HEADER, RAW_BACKWARD, RAW_UNMAPPED, RAW_EXCEEDS, RAW_FOREIGN, RAW_ONE_NULL,
    INDEX_RO, INDEX_FOREIGN, INDEX_ALIAS, INDEX_IAT, INDEX_ALIGN, INDEX_UNMAPPED,
    LIST_ALIGN, LIST_FOREIGN, LIST_SHORT, LIST_ALIAS, TARGET_FOREIGN, TARGET_RW,
    TARGET_GAP, TARGET_PADDING, TARGET_HEADER, TARGET_UNMAPPED, CALL_OVERFLOW,
    BAD_ALIGN, BAD_ATTR, ZERO_OVERFLOW, TOTAL_OVERFLOW, HIDDEN_RW, HIDDEN_NX,
    ARENA_COLLISION, BAD_STACK, BAD_TEB, ALREADY_SEALED, BAD_COUNT
};
static const char *dir;
struct staged { u64 base; u8 *bytes; u32 tls, directory; struct kwin_pe_plan plan; };
struct test_vm { struct kwin_process p; struct staged dll, exe; struct kwin_tls_module mods[2]; };

static u32 g32(const u8 *b) { u32 q; memcpy(&q,b,4); return q; }
static u64 g64(const u8 *b) { u64 q; memcpy(&q,b,8); return q; }
static void w32(u8 *b, u32 x) { memcpy(b,&x,4); }
static void w64(u8 *b, u64 x) { memcpy(b,&x,8); }

static void load(struct staged *s, const char *name, u64 base) {
    char path[512];
    int n=snprintf(path,sizeof(path),"%s/%s",dir,name);
    CHECK(n>0 && (size_t)n<sizeof(path));
    FILE *f=fopen(path,"rb");
    CHECK(f);
    u8 bytes[16384];
    size_t len=fread(bytes,1,sizeof(bytes),f);
    CHECK(len>0 && len<sizeof(bytes) && feof(f) && !ferror(f));
    CHECK(!fclose(f));
    s->base=base;
    CHECK(!kwin_pe_parse(bytes,len,&s->plan));
    CHECK(kwin_pe_check_start(&s->plan,true)==KWIN_PE_UNSUPPORTED);
    CHECK(s->plan.image_base!=s->base && (s->plan.directory_mask & (1u<<9)));
    s->bytes=malloc(s->plan.image_size);
    CHECK(s->bytes && !kwin_pe_stage(bytes,len,&s->plan,base,s->bytes,s->plan.image_size));
    s->directory=g32(s->bytes+60)+24+112+9*8;
    s->tls=g32(s->bytes+s->directory);
    CHECK(s->tls==0x3020 && g32(s->bytes+s->directory+4)==40);
}
static void map(kwin_vm *vm, const struct staged *s, enum variant test) {
    CHECK(kwin_vm_map(vm,s->base,s->plan.headers_size,KWIN_VM_R,s->bytes,s->plan.headers_size));
    for (u32 i=0; i<s->plan.section_count; ++i) {
        const struct kwin_pe_section *sec=s->plan.sections+i;
        u32 mode=(sec->flags & KWIN_PE_X) ? RX : (sec->flags & KWIN_PE_W) ? RW : KWIN_VM_R;
        if (s->base==EXE && ((mode==RW && test==HIDDEN_RW) || (mode==RX && test==HIDDEN_NX)))
            mode=KWIN_VM_R;
        CHECK(kwin_vm_map(vm,s->base+sec->rva,sec->size,mode,s->bytes+sec->rva,sec->size));
    }
}
static void mutate(struct staged *s, struct staged *d, enum variant test) {
    u8 *b=s->bytes, *t=b+s->tls, *list=b+(g64(t+24)-EXE);
    u64 raw=g64(t);
    switch (test) {
    case NO_TLS:
        w64(b+s->directory,0); s->plan.directory_mask &= ~(1u<<9);
        w64(d->bytes+d->directory,0); d->plan.directory_mask &= ~(1u<<9);
        break;
    case EMPTY_LIST: w64(t+24,0); w64(d->bytes+d->tls+24,0); break;
    case EMPTY_TLS: w64(t,0); w64(t+8,0); w32(t+32,0); break;
    case MAX_ALIGN: w32(t+36,14u<<20); break;
    case DEFAULT_ALIGN: w32(t+36,0); break;
    case MAX_CALLS: case CALL_OVERFLOW: {
        u32 n=test==MAX_CALLS ? 127u : 128u;
        u64 target=g64(d->bytes+0x3000);
        w64(d->bytes+d->tls+24,DLL+0x1000);
        for (u32 i=0;i<n;++i) w64(d->bytes+0x1000+8*i,target);
        w64(d->bytes+0x1000+8*n,0);
        break;
    }
    case BAD_DOS: b[0]=0; break;
    case BAD_NT: w32(b+60,UINT32_MAX); break;
    case BAD_OPTIONAL: w32(b+g32(b+60)+24+108,17); break;
    case BAD_MASK: s->plan.directory_mask &= ~(1u<<9); break;
    case BAD_DIR: w32(b+s->directory,0x3ffc); break;
    case BAD_SIZE: w32(b+s->directory+4,39); break;
    case RAW_HEADER: w64(t,EXE); w64(t+8,EXE+1); break;
    case RAW_BACKWARD: w64(t+8,raw-1); break;
    case RAW_UNMAPPED: w64(t,EXE+0xb000); w64(t+8,EXE+0xb008); break;
    case RAW_EXCEEDS: w64(t+8,raw+0x201); break;
    case RAW_FOREIGN: w64(t,DLL+0x8000); w64(t+8,DLL+0x8010); break;
    case RAW_ONE_NULL: w64(t,0); break;
    case INDEX_RO: w64(t+16,EXE+0x3000); break;
    case INDEX_FOREIGN: w64(t+16,DLL+0x2004); break;
    case INDEX_ALIAS: w64(t+16,raw+4); break;
    case INDEX_IAT: w64(t+16,EXE+s->plan.iat_rva); break;
    case INDEX_ALIGN: w64(t+16,EXE+0x2001); break;
    case INDEX_UNMAPPED: w64(t+16,UINT64_MAX-3); break;
    case LIST_ALIGN: w64(t+24,EXE+0x3001); break;
    case LIST_FOREIGN: w64(t+24,DLL+0x3000); break;
    case LIST_SHORT: w64(b+0x31f8,g64(list)); w64(t+24,EXE+0x31f8); break;
    case LIST_ALIAS: w64(t+24,EXE+0x2000); break;
    case TARGET_FOREIGN: w64(list,DLL+0x1000); break;
    case TARGET_RW: w64(list,EXE+0x2000); break;
    case TARGET_GAP: w64(list,EXE+0x1fff); break;
    case TARGET_PADDING: w64(list,EXE+0x1000+s->plan.sections[0].file_size-1); break;
    case TARGET_HEADER: w64(list,EXE+4); break;
    case TARGET_UNMAPPED: w64(list,UINT64_MAX); break;
    case BAD_ALIGN: w32(t+36,15u<<20); break;
    case BAD_ATTR: w32(t+36,1u); break;
    case ZERO_OVERFLOW: w32(t+32,UINT32_MAX); break;
    case TOTAL_OVERFLOW: w32(t+32,KWIN_TLS_MAX_BYTES-16); break;
    default: break;
    }
}
static void init(struct test_vm *f, enum variant which) {
    memset(f,0,sizeof(*f));
    load(&f->dll,which==REJECT_DLL ? "reject/store.dll" : "store.dll",DLL);
    load(&f->exe,"thread_store.exe",EXE);
    mutate(&f->exe,&f->dll,which);
    kwin_vm *vm=kwin_vm_create();
    CHECK(vm);
    map(vm,&f->dll,which);
    map(vm,&f->exe,which);
    CHECK(kwin_vm_map(vm,LOW,TOP-LOW,RW,NULL,0));
    CHECK(kwin_process_fixture(&f->p,vm,APP,EXE,f->exe.plan.image_size,0,LOW,TOP));
    f->mods[0]=(struct kwin_tls_module){DLL,&f->dll.plan};
    f->mods[1]=(struct kwin_tls_module){EXE,&f->exe.plan};
    if (which==ARENA_COLLISION) CHECK(kwin_vm_map(vm,KWIN_TLS_BASE,4096,KWIN_VM_R,NULL,0));
    if (which==BAD_STACK) f->p.stack_limit=KWIN_TLS_BASE+4096;
    if (which==BAD_TEB) { u64 sentinel=1; CHECK(kwin_vm_write(vm,VECTOR,&sentinel,8)); }
    if (which==ALREADY_SEALED) CHECK(kwin_vm_seal(vm));
}
static void release(struct test_vm *f) {
    kwin_vm *vm=f->p.vm;
    kwin_process_release(&f->p);
    kwin_vm_destroy(vm);
    free(f->dll.bytes); free(f->exe.bytes);
}
static u64 value(kwin_vm *v,u64 at,u32 n) {
    u64 val=0;
    CHECK(n<=8 && kwin_vm_read(v,&val,at,n));
    return val;
}
static void good(enum variant test) {
    struct test_vm f;
    init(&f,test);
    kwin_vm *vm=f.p.vm;
    struct kwin_tls_callbacks out;
    CHECK(kwin_tls_install(&f.p,f.mods,2,&out));
    if (test==NO_TLS) {
        CHECK(!out.count && !value(vm,VECTOR,8) && !kwin_vm_check(vm,KWIN_TLS_BASE,1,KWIN_VM_R));
        release(&f); CHECK(!allocations); return;
    }
    u32 expected=test==EMPTY_LIST ? 0u : test==MAX_CALLS ? 128u : 3u;
    CHECK(out.count==expected);
    for (u32 i=0;i<out.count;++i) {
        const struct staged *s=(i+1==out.count) ? &f.exe : &f.dll;
        u64 list=g64(s->bytes+s->tls+24);
        CHECK(out.entries[i].image_base==s->base);
        CHECK(out.entries[i].callback==value(vm,list+(s==&f.dll?8*i:0),8));
        CHECK(kwin_vm_check(vm,out.entries[i].callback,1,RX));
    }
    CHECK(value(vm,VECTOR,8)==KWIN_TLS_BASE && value(vm,KWIN_TLS_BASE+16,8)==0);
    for (u32 i=0;i<2;++i) {
        const struct staged *s=i?&f.exe:&f.dll;
        u64 raw=g64(s->bytes+s->tls),index=g64(s->bytes+s->tls+16);
        CHECK(value(vm,index,4)==i);
        u64 slot=value(vm,KWIN_TLS_BASE+i*8,8);
        u32 align=(i && test==MAX_ALIGN) ? 8192u : (i && test==DEFAULT_ALIGN) ? 16u : 64u;
        CHECK(slot && slot!=raw && !(slot%align));
        CHECK(kwin_vm_check(vm,slot,1,RW) && !kwin_vm_check(vm,slot,1,KWIN_VM_X));
        if (i && test==EMPTY_TLS) { CHECK(!value(vm,slot,1)); continue; }
        CHECK(value(vm,slot,8)==s->base && value(vm,slot+8,4)==(i?1u:37u));
        CHECK(!value(vm,slot+12,4) && !value(vm,slot+16,8) && !value(vm,slot+24,8));
        u64 changed=44;
        CHECK(kwin_vm_write(vm,slot+16,&changed,8));
        CHECK(value(vm,slot+16,8)==changed && !value(vm,raw+16,8));
    }
    CHECK(!kwin_tls_install(&f.p,f.mods,2,&out) && out.count==0);
    CHECK(kwin_vm_seal(vm) && kwin_process_ready(&f.p));
    struct regs r={.rax=S_TlsAlloc};
    CHECK(kwin_process_call(&f.p,&r) && !r.rax);
    r=(struct regs){.rax=S_TlsSetValue,.rdx=99};
    CHECK(kwin_process_call(&f.p,&r) && r.rax==1);
    CHECK(value(vm,VECTOR,8)==KWIN_TLS_BASE && value(vm,KWIN_PROCESS_BASE+0x1480,8)==99);
    release(&f); CHECK(!allocations);
}
static void reject(enum variant test, int fail) {
    struct test_vm f;
    init(&f,test);
    struct kwin_tls_callbacks out;
    memset(&out,0xaa,sizeof(out));
    unsigned saved=allocations;
    fail_after=fail;
    bool ok=kwin_tls_install(&f.p,f.mods,2,&out);
    fail_after=-1;
    if (ok) fprintf(stderr,"unexpected acceptance of variant %d, fail=%d\n",test,fail);
    CHECK(!ok && !out.count && !out.entries[0].callback && allocations==saved);
    CHECK(value(f.p.vm,DLL+0x2004,4)==UINT32_MAX);
    CHECK(value(f.p.vm,VECTOR,8)==(test==BAD_TEB?1u:0u));
    CHECK(!kwin_vm_check(f.p.vm,KWIN_TLS_BASE,1,KWIN_VM_W));
    release(&f); CHECK(!allocations);
}
static void isolation(void) {
    struct test_vm a,b;
    init(&a,OK); init(&b,OK);
    struct kwin_tls_callbacks out;
    CHECK(!kwin_tls_install(NULL,a.mods,2,&out));
    CHECK(!kwin_tls_install(&a.p,a.mods,2,NULL));
    CHECK(!kwin_tls_install(&a.p,NULL,2,&out));
    CHECK(!kwin_tls_install(&a.p,a.mods,0,&out));
    CHECK(!kwin_tls_install(&a.p,a.mods,129,&out));
    struct kwin_tls_module mods[]={a.mods[0],a.mods[0]};
    CHECK(!kwin_tls_install(&a.p,mods,2,&out));
    mods[1].plan=NULL;
    CHECK(!kwin_tls_install(&a.p,mods,2,&out));
    CHECK(kwin_tls_install(&a.p,a.mods,2,&out) && kwin_tls_install(&b.p,b.mods,2,&out));
    CHECK(kwin_vm_seal(a.p.vm) && kwin_vm_seal(b.p.vm));
    u64 slot=value(a.p.vm,KWIN_TLS_BASE,8), changed=123;
    CHECK(slot==value(b.p.vm,KWIN_TLS_BASE,8));
    CHECK(kwin_vm_write(a.p.vm,slot+8,&changed,8));
    CHECK(value(a.p.vm,slot+8,8)==123 && value(b.p.vm,slot+8,8)==37);
    release(&a); CHECK(value(b.p.vm,slot+8,8)==37);
    release(&b); CHECK(!allocations);
}
/* A worker starts from a kernel snapshot, not mutable .tls bytes, primary
 * TLS, nor untrusted preallocated worker bytes. Both test modules come from
 * the lifecycle fixtures, with callbacks explicitly removed for these cases. */
#define CHILD_TEB UINT64_C(0x4a000000)
#define CHILD_TOP UINT64_C(0x6f000000)
#define CHILD_LOW (CHILD_TOP-65536)
static void initialize_child(struct test_vm *f) {
    CHECK(kwin_vm_map(f->p.vm,CHILD_TEB,8192,RW,NULL,0));
    CHECK(kwin_vm_map(f->p.vm,CHILD_LOW,65536,RW,NULL,0));
}
static struct kwin_tls_seed *prepare(struct test_vm *f) {
    return kwin_tls_seed_open(&f->p,f->mods,2,CHILD_TEB,CHILD_LOW,CHILD_TOP);
}
static void secondary(void) {
    struct test_vm f;
    struct kwin_tls_callbacks out;
    init(&f,OK); initialize_child(&f);
    CHECK(kwin_tls_install(&f.p,f.mods,2,&out) && out.count==3);
    CHECK(!prepare(&f)); /* no callback orchestration in the thread fixture */
    release(&f); CHECK(!allocations);
    init(&f,EMPTY_LIST); initialize_child(&f);
    CHECK(!prepare(&f));
    CHECK(kwin_tls_install(&f.p,f.mods,2,&out) && !out.count);
    CHECK(!kwin_tls_seed_open(&f.p,f.mods,2,CHILD_TEB,LOW,TOP));
    CHECK(!kwin_tls_seed_open(&f.p,f.mods,2,LOW,CHILD_LOW,CHILD_TOP));
    CHECK(!kwin_tls_seed_open(&f.p,f.mods,2,KWIN_PROCESS_BASE,CHILD_LOW,CHILD_TOP));
    CHECK(!kwin_tls_seed_open(&f.p,f.mods,2,CHILD_TEB+1,CHILD_LOW,CHILD_TOP));
    CHECK(!kwin_tls_seed_open(&f.p,f.mods,2,CHILD_TEB,CHILD_LOW,CHILD_TOP+4096));
    CHECK(!kwin_tls_seed_open(&f.p,f.mods,2,CHILD_TEB,CHILD_LOW+4096,CHILD_TOP));
    struct kwin_tls_module reversed[]={f.mods[1],f.mods[0]};
    CHECK(!kwin_tls_seed_open(&f.p,reversed,2,CHILD_TEB,CHILD_LOW,CHILD_TOP));
    unsigned baseline=allocations;
    for (int i=0;i<3;++i) {
        fail_after=i;
        CHECK(!prepare(&f));
        CHECK(allocations==baseline);
        fail_after=-1;
    }
    struct kwin_tls_seed *s=prepare(&f);
    CHECK(s && !prepare(&f));
    CHECK(!kwin_tls_seed_start(s,&f.p,CHILD_TEB));
    CHECK(kwin_vm_seal(f.p.vm));
    CHECK(!prepare(&f));
    u64 poison=UINT64_MAX, clear=0;
    for (u32 i=0;i<2;++i) {
        struct staged *mod=i?&f.exe:&f.dll;
        u64 raw=g64(mod->bytes+mod->tls);
        u64 main_slot=value(f.p.vm,KWIN_TLS_BASE+i*8,8);
        CHECK(kwin_vm_write(f.p.vm,raw+8,&poison,8));
        CHECK(kwin_vm_write(f.p.vm,main_slot+8,&poison,8));
        CHECK(kwin_vm_write(f.p.vm,KWIN_TLS_WORKER_BASE+i*8,&poison,8));
    }
    CHECK(kwin_vm_write(f.p.vm,KWIN_TLS_WORKER_BASE+4088,&poison,8));
    CHECK(kwin_vm_write(f.p.vm,CHILD_TEB+0x58,&poison,8));
    CHECK(!kwin_tls_seed_start(s,&f.p,CHILD_TEB));
    CHECK(kwin_vm_write(f.p.vm,CHILD_TEB+0x58,&clear,8));
    CHECK(!kwin_tls_seed_start(s,&f.p,KWIN_PROCESS_BASE));
    struct kwin_process other=f.p;
    CHECK(!kwin_tls_seed_start(s,&other,CHILD_TEB));
    fail_after=0; /* no memory allocations while in the live scheduler */
    CHECK(kwin_tls_seed_start(s,&f.p,CHILD_TEB));
    fail_after=-1;
    CHECK(!kwin_tls_seed_start(s,&f.p,CHILD_TEB));
    CHECK(value(f.p.vm,CHILD_TEB+0x58,8)==KWIN_TLS_WORKER_BASE);
    CHECK(!value(f.p.vm,KWIN_TLS_WORKER_BASE+4088,8));
    for (u32 i=0;i<2;++i) {
        u64 a=value(f.p.vm,KWIN_TLS_BASE+i*8,8),b=value(f.p.vm,KWIN_TLS_WORKER_BASE+i*8,8);
        CHECK(a!=b && b-a==KWIN_TLS_WORKER_BASE-KWIN_TLS_BASE && !(b&63));
        CHECK(value(f.p.vm,a+8,8)==poison);
        CHECK(value(f.p.vm,b,8)==(i?EXE:DLL));
        CHECK(value(f.p.vm,b+8,8)==(i?1u:37u));
        CHECK(!value(f.p.vm,b+16,8) && !value(f.p.vm,b+24,8));
        CHECK(!kwin_vm_check(f.p.vm,b,1,KWIN_VM_X));
    }
    kwin_tls_seed_close(s); kwin_tls_seed_close(NULL);
    release(&f); CHECK(!allocations);
}

int main(int argc, char **argv) {
    CHECK(argc==2); dir=argv[1];
    kwin_vm_test_cr3=virt_to_phys(root);
    for (enum variant test=OK;test<=MAX_CALLS;++test) good(test);
    for (enum variant test=BAD_DOS;test<BAD_COUNT;++test) reject(test,-1);
    for (int i=0;i<3;++i) reject(OK,i);
    isolation();
    secondary();
    printf("PE static TLS: %u checks, rebased EXE + DLL, %d invalid layouts, 6 OOM paths, primary + secondary, no leaked VM allocations\n",checks,BAD_COUNT-BAD_DOS);
    return 0;
}
