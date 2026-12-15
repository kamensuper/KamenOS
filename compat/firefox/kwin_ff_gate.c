/* Closed guard handoff on the exact five staged Firefox 157.0 images.
 *
 * No calls into any image, no activation of this isolated address space,
 * no persistence of any guest mapping or register frame. Real KamenOS VM
 * checks, but the post-INT frames below are constructed by the supervisor.
 * Never wire this routine to an interrupt or treat a dry run as permission
 * to run an unbound image. A future live path needs its own process,
 * active-CR3, call-site, thread, teardown and all-graph admission checks. */
#include "kwin_ff_gate.h"
#include "kwin_vm.h"

#define GATE_BASE UINT64_C(0x60006000)
#define STEP 32u
#define STACK_TOP UINT64_C(0x70000000)
#define STACK_BEGIN (STACK_TOP-65536)
#define STACK_RSP (STACK_TOP-56)
#define RO KWIN_VM_R
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
enum { CHECK_OP=0x3e0, DISPATCH_OP=0x3e1, CHECK=0, DISPATCH=1 };

/* The check path must preserve the original RAX as well as RCX. Use the
 * stack rather than changing any other register. The dispatch path owns
 * volatile R11 and relies on a validated direct tail transfer in the
 * supervisor: resuming at the instruction after the INT must fault.
 * Both templates are fixed, kernel-authored and mapped RX from birth. */
static const u8 check_gate[]={
    0x50,                       /* push rax */
    0xb8,0xe0,0x03,0x00,0x00,  /* mov eax,CHECK_OP */
    0xcd,0x80,                  /* int 0x80 */
    0x58,0xc3                   /* pop rax; ret */
};
static const u8 dispatch_gate[]={
    0x49,0x89,0xc3,             /* mov r11,rax */
    0xb8,0xe1,0x03,0x00,0x00,  /* mov eax,DISPATCH_OP */
    0xcd,0x80,                  /* int 0x80 */
    0x0f,0x0b                   /* ud2 */
};
struct spec {
    u64 base;
    u32 bytes,slot,rows;
    const char *sha;
};
/* SHA-256 covers the entire independently staged buffer after zero fill
 * and DIR64 relocation, including all code, all data, all headers and all
 * padding, not the binary file on disk. A different layout is not silently
 * admitted. This is a fixed diagnostic layout, NOT process ASLR. */
static const struct spec pinned[5]={
    {UINT64_C(0x140000000),0x10a000,0x6d9b0,303,
     "2fbcd0b4501ccc48d8aa255cf6178ecf2d360fc26effaafb4d825778bf2081c3"},
    {UINT64_C(0x180000000),0xb9000,0xa2458,553,
     "3f3b8f05c88c7ca0daf3feab953266ac9309ccdc7d982792d82875e97ec7418b"},
    {UINT64_C(0x181000000),0x9d000,0x63638,1209,
     "cb25ee72f09f74e15540ce20d5682f6333cf2e302afd229d7daa04c0b2332d5d"},
    {UINT64_C(0x182000000),0x2c000,0x20148,107,
     "4eb525ab3b32ef20ccc775656cb976c32c91a3551e17d936895ab55ac33f4fa3"},
    {UINT64_C(0x183000000),0xc000,0x5100,14,
     "ec8fa0c1caaf0f8dc84ccc906c6a8dcc3401a86376765e0b0529563171de9fb3"}
};
struct closed {
    struct kwin_five_guard g;
    struct kwin_guard_copy copy[5];
    struct kwin_gate_proof result;
    kwin_vm *vm;
    u64 root,continuation;
    u8 page[KWIN_PE_PAGE],scratch[KWIN_PE_PAGE];
};

static u32 get32(const u8 *p) {
    return p[0]|((u32)p[1]<<8)|((u32)p[2]<<16)|((u32)p[3]<<24);
}
static u64 get64(const u8 *p) {
    return get32(p)|((u64)get32(p+4)<<32);
}
static void put64(u8 *p,u64 x) {
    for (unsigned j=0;j<8;++j) p[j]=(u8)(x>>(8*j));
}
static bool overlaps(const void *p,size_t n,const void *q,size_t m) {
    uintptr_t a=(uintptr_t)p,b=(uintptr_t)q;
    return n && m && (a<b?b-a<n:a-b<m);
}
static bool hash_ok(const u8 *data,const char *hex) {
    static const char digits[]="0123456789abcdef";
    for (unsigned j=0;j<32;++j)
        if (digits[data[j]>>4]!=hex[2*j] || digits[data[j]&15]!=hex[2*j+1]) return false;
    return true;
}
static void wipe(void *ptr,size_t bytes) {
    volatile u8 *p=ptr;
    while (bytes--) *p++=0;
}
static void destroy(struct closed *s) {
    kwin_vm_destroy(s->vm);
    for (unsigned i=0;i<5;++i) {
        if (s->copy[i].image) {
            wipe(s->copy[i].image,s->copy[i].bytes);
            kfree(s->copy[i].image);
        }
    }
    wipe(s,sizeof *s);
    kfree(s);
}
static bool pinned_policy(struct closed *s,const struct kwin_guard_input *in) {
    for (unsigned i=0;i<5;++i)
        if (!in[i].plan || !in[i].image || in[i].bytes!=pinned[i].bytes ||
            in[i].base!=pinned[i].base || !in[i].plan->section_count ||
            in[i].plan->section_count>KWIN_PE_MAX_SECTIONS) return false;
    if (!kwin_five_index(&s->g,in)) return false;
    for (unsigned i=0;i<5;++i) {
        if (!hash_ok(s->g.digest[i],pinned[i].sha)) return false;
        const struct kwin_lcfg *a=i<2?s->g.pair.config+i:NULL;
        const struct kwin_crt_guard *b=i>=2?s->g.crt+i-2:NULL;
        u32 cfg=a?a->directory_rva:b->directory_rva;
        if ((a?a->gfids_count:b->gfids_count)!=pinned[i].rows ||
            cfg>in[i].bytes-320) return false;
        for (u32 j=0;j<2;++j) {
            /* The dispatch pointer is NOT the adjacent slot. An extended
             * check slot lies between the two and must remain unchanged. */
            u32 off=pinned[i].slot+16*j;
            if (off>in[i].bytes-8 ||
                get64(in[i].image+cfg+112+8*j)!=in[i].base+off ||
                (a && a->slot_rva[j]!=off)) return false;
        }
    }
    return true;
}
static enum kwin_gate_status seed(struct closed *s,const struct kwin_guard_input *in) {
    if (!kwin_guard_entropy_available()) return KWIN_GATE_NO_ENTROPY;
    for (unsigned i=0;i<5;++i) {
        u8 *p=kmalloc_try(in[i].bytes);
        if (!p) return KWIN_GATE_MEMORY;
        memcpy(p,in[i].image,in[i].bytes);
        s->copy[i]=(struct kwin_guard_copy){p,in[i].bytes};
    }
    enum kwin_guard_status status=kwin_five_seed(&s->g,in,s->copy);
    if (status==KWIN_GUARD_NO_ENTROPY) return KWIN_GATE_NO_ENTROPY;
    if (status!=KWIN_GUARD_SEEDED || !s->g.seeded || !s->g.pair.seeded)
        return KWIN_GATE_INTEGRITY;
    /* Only these two private pointer slots per image change after seeding.
     * No loader flags, signed code, import, CFG metadata or XFG edits. */
    for (unsigned i=0;i<5;++i) {
        put64(s->copy[i].image+pinned[i].slot,GATE_BASE);
        put64(s->copy[i].image+pinned[i].slot+16,GATE_BASE+STEP);
    }
    return 0;
}
static u32 permissions(u32 flags) {
    if (flags==KWIN_PE_R) return RO;
    if (flags==(KWIN_PE_R|KWIN_PE_X)) return RX;
    if (flags==(KWIN_PE_R|KWIN_PE_W)) return RW;
    return 0;
}
static bool map_all(struct closed *s,const struct kwin_guard_input *in) {
    s->vm=kwin_vm_create();
    if (!s->vm) return false;
    memset(s->page,0xcc,sizeof s->page);
    memcpy(s->page,check_gate,sizeof check_gate);
    memcpy(s->page+STEP,dispatch_gate,sizeof dispatch_gate);
    if (!kwin_vm_map(s->vm,GATE_BASE,sizeof s->page,RX,s->page,sizeof s->page) ||
        !kwin_vm_map(s->vm,STACK_BEGIN,STACK_TOP-STACK_BEGIN,RW,NULL,0)) return false;
    for (unsigned i=0;i<5;++i) {
        const struct kwin_pe_plan *p=in[i].plan;
        const u8 *data=s->copy[i].image;
        u64 base=in[i].base;
        if (!kwin_vm_map(s->vm,base,p->headers_size,RO,data,p->headers_size)) return false;
        for (unsigned j=0;j<p->section_count;++j) {
            const struct kwin_pe_section *a=p->sections+j;
            u32 mode=permissions(a->flags);
            if (!mode || !a->size || a->rva>in[i].bytes || a->size>in[i].bytes-a->rva ||
                !kwin_vm_map(s->vm,base+a->rva,a->size,mode,data+a->rva,a->size)) return false;
        }
    }
    if (!kwin_vm_seal(s->vm) || !(s->root=kwin_vm_cr3(s->vm))) return false;
    /* Model a return to the exact pinned RX entry, NOT evidence of a CALL
     * from this address. There is deliberately no dynamic call site here. */
    s->continuation=in[0].base+in[0].plan->entry_rva;
    return kwin_vm_check(s->vm,s->continuation,1,RX);
}
static bool exact_view(const kwin_vm *vm,u64 addr,u64 len,u32 access) {
    struct kwin_vm_view m;
    u64 rounded=(len+KWIN_PE_PAGE-1)&~(u64)(KWIN_PE_PAGE-1);
    return kwin_vm_query(vm,addr,&m) && m.base==addr && m.allocation==addr &&
        m.limit==addr+rounded && m.access==access && !m.arena;
}
static bool verify_bytes(struct closed *s,u64 addr,u64 len,u32 access,const u8 *data) {
    if (!exact_view(s->vm,addr,len,access)) return false;
    for (u64 k=0;k<len;k+=KWIN_PE_PAGE) {
        if (!kwin_vm_read(s->vm,s->scratch,addr+k,KWIN_PE_PAGE)) return false;
        size_t n=(size_t)MIN(len-k,KWIN_PE_PAGE);
        if (memcmp(s->scratch,data+k,n)) return false;
        for (size_t j=n;j<KWIN_PE_PAGE;++j) if (s->scratch[j]) return false;
    }
    return true;
}
static bool verify(struct closed *s,const struct kwin_guard_input *in) {
    const u64 zero=0;
    if (!verify_bytes(s,GATE_BASE,sizeof s->page,RX,s->page) ||
        kwin_vm_write(s->vm,GATE_BASE,&zero,8) ||
        !exact_view(s->vm,STACK_BEGIN,STACK_TOP-STACK_BEGIN,RW) ||
        kwin_vm_check(s->vm,STACK_BEGIN-1,1,RO) || kwin_vm_check(s->vm,STACK_TOP,1,RO))
        return false;
    for (unsigned i=0;i<5;++i) {
        const struct kwin_pe_plan *p=in[i].plan;
        const u8 *data=s->copy[i].image;
        u64 base=in[i].base;
        if (!verify_bytes(s,base,p->headers_size,RO,data)) return false;
        for (unsigned j=0;j<p->section_count;++j) {
            const struct kwin_pe_section *a=p->sections+j;
            if (!verify_bytes(s,base+a->rva,a->size,permissions(a->flags),data+a->rva))
                return false;
        }
        for (u32 j=0;j<2;++j) {
            u64 addr=base+pinned[i].slot+16*j,dest=0;
            if (!kwin_vm_read(s->vm,&dest,addr,8) || dest!=GATE_BASE+j*STEP ||
                kwin_vm_check(s->vm,addr,1,KWIN_VM_X) ||
                kwin_vm_write(s->vm,addr,&zero,8)) return false;
        }
    }
    return true;
}
/* Only accepts the synthetic closed process and only the exact INT
 * continuations on the immutable gate page. The caller treats any failure
 * as terminal. On failure no register or stack byte may be changed. */
static bool handle(const struct closed *s,const kwin_vm *owner,u64 root,struct regs *r) {
    if (!owner || s->vm!=owner || !root || s->root!=root || kwin_vm_cr3(owner)!=root ||
        !s->g.seeded || !s->g.pair.seeded || r->vec!=0x80 || r->err ||
        r->cs!=0x23 || r->ss!=0x1b || (r->rflags&~UINT64_C(0x8d5))!=0x202 ||
        (r->rax!=CHECK_OP && r->rax!=DISPATCH_OP)) return false;
    bool check=r->rax==CHECK_OP;
    u64 gate=check?GATE_BASE:GATE_BASE+STEP;
    size_t n=check?sizeof check_gate:sizeof dispatch_gate;
    u8 bytes[sizeof dispatch_gate];
    if (r->rip!=gate+n-2 || !kwin_vm_check(owner,gate,n,RX) ||
        !kwin_vm_read(owner,bytes,gate,n) ||
        memcmp(bytes,check?check_gate:dispatch_gate,n)) return false;
    /* Check has already pushed RAX. For both functions the caller supplied
     * an eight-byte return and 32-byte Win64 home area on a real RW/NX page. */
    u64 pushed=check?8u:0u;
    if (r->rsp<STACK_BEGIN || r->rsp>STACK_TOP-40-pushed ||
        ((r->rsp+pushed)&15)!=8 || !kwin_vm_check(owner,r->rsp,40+pushed,RW)) return false;
    u64 ret=0;
    if (!kwin_vm_read(owner,&ret,r->rsp+pushed,8) || ret!=s->continuation ||
        !kwin_vm_check(owner,ret,1,RX)) return false;
    u64 target=check?r->rcx:r->r11;
    if (kwin_five_classify(&s->g,target)!=KWIN_FIVE_CANDIDATE ||
        !kwin_vm_check(owner,target,1,RX)) return false;
    if (!check) {
        /* RSP and the arguments, including the original shadow area, are
         * untouched. The tail branch is represented in the frame only. */
        r->rip=target;
        r->rax=target;
    }
    return true;
}
static struct regs make_frame(unsigned action,u64 target) {
    bool check=action==CHECK;
    return (struct regs){
        .r15=15,.r14=14,.r13=13,.r12=12,.r11=check?11u:target,.r10=10,.r9=9,.r8=8,
        .rbp=7,.rdi=6,.rsi=5,.rdx=4,.rcx=check?target:3u,.rbx=2,
        .rax=check?CHECK_OP:DISPATCH_OP,.vec=0x80,.cs=0x23,.ss=0x1b,
        .rip=check?GATE_BASE+8:GATE_BASE+STEP+10,.rflags=0x246,
        .rsp=check?STACK_RSP-8:STACK_RSP
    };
}
static bool reject(struct closed *s,const kwin_vm *owner,u64 root,struct regs frame) {
    struct regs before=frame;
    if (handle(s,owner,root,&frame) || memcmp(&before,&frame,sizeof frame)) return false;
    ++s->result.negative;
    return true;
}
static bool exercise(struct closed *s,unsigned action,u64 dest,bool allowed) {
    struct regs frame=make_frame(action,dest),expected=frame;
    if (allowed && action==DISPATCH) expected.rip=expected.rax=dest;
    if (handle(s,s->vm,s->root,&frame)!=allowed ||
        memcmp(&frame,&expected,sizeof frame)) return false;
    if (!allowed) ++s->result.denied;
    else if (action==CHECK) ++s->result.checked;
    else ++s->result.dispatched;
    return reject(s,s->vm,s->root,make_frame(action,dest+1));
}
static bool negative(struct closed *s,unsigned action,u64 good) {
    struct regs r=make_frame(action,good);
    if (!reject(s,NULL,s->root,r) || !reject(s,s->vm,s->root^4096,r)) return false;
#define ALTER(field,value) do { struct regs bad=r; bad.field=(value);     if (!reject(s,s->vm,s->root,bad)) return false; } while (0)
    ALTER(rip,r.rip-1);
    ALTER(rip,s->continuation);
    ALTER(rax,action==CHECK?DISPATCH_OP:CHECK_OP);
    ALTER(rax,r.rax|UINT64_C(0x100000000));
    ALTER(vec,0x81);
    ALTER(err,1);
    ALTER(cs,8);
    ALTER(ss,16);
    ALTER(rflags,2);
    ALTER(rflags,r.rflags|0x3000);
    ALTER(rflags,r.rflags|0x100);
    ALTER(rsp,r.rsp+1);
    ALTER(rsp,STACK_BEGIN-8);
    ALTER(rsp,r.rsp+32);
    ALTER(rsp,UINT64_MAX-7);
    ALTER(rsp,GATE_BASE+8);
#undef ALTER
    static const u64 absent[]={0,UINT64_MAX,UINT64_C(1)<<47,0x60000000,GATE_BASE,
                               GATE_BASE+STEP,STACK_BEGIN,STACK_RSP};
    for (unsigned j=0;j<sizeof absent/sizeof *absent;++j)
        if (!reject(s,s->vm,s->root,make_frame(action,absent[j]))) return false;
    for (unsigned i=0;i<5;++i) {
        u64 data=pinned[i].base+pinned[i].slot;
        if (!reject(s,s->vm,s->root,make_frame(action,data)) ||
            !reject(s,s->vm,s->root,make_frame(action,pinned[i].base))) return false;
    }
    /* Force a forbidden return into a bridge, NX stack or data. Also reject
     * another RX target: this closed rehearsal did not issue that call. */
    u64 returns[]={GATE_BASE,STACK_RSP,pinned[0].base+pinned[0].slot,s->continuation+1};
    for (unsigned j=0;j<sizeof returns/sizeof *returns;++j)
        if (!kwin_vm_write(s->vm,STACK_RSP,returns+j,8) ||
            !reject(s,s->vm,s->root,r)) return false;
    return kwin_vm_write(s->vm,STACK_RSP,&s->continuation,8);
}
static bool rehearsal(struct closed *s,const struct kwin_guard_input *in) {
    const u64 stack[]={UINT64_C(0xabc1234567899876),s->continuation,1,2,3,4,5,6};
    u64 after[sizeof stack/sizeof *stack];
    if (!kwin_vm_write(s->vm,STACK_RSP-8,stack,sizeof stack)) return false;
    for (unsigned i=0;i<5;++i) {
        u32 gfids=i<2?s->g.pair.config[i].gfids_rva:s->g.crt[i-2].gfids_rva;
        u32 stride=i<2?4u:5u;
        for (u32 j=0;j<pinned[i].rows;++j) {
            const u8 *row=in[i].image+gfids+stride*j;
            u32 rva=get32(row);
            u64 dest=in[i].base+rva;
            bool pending=i==3 && (rva==0x1e3b0 || rva==0x1f010 ||
                                  rva==0x1f020 || rva==0x1f030);
            bool allowed=i<2 || (!row[4] && !pending);
            for (unsigned action=CHECK;action<=DISPATCH;++action)
                if (!exercise(s,action,dest,allowed)) return false;
        }
    }
    u64 good=in[0].base+s->g.pair.targets[0];
    if (!negative(s,CHECK,good) || !negative(s,DISPATCH,good) ||
        !kwin_vm_read(s->vm,after,STACK_RSP-8,sizeof after) ||
        memcmp(stack,after,sizeof stack)) return false;
    return s->result.checked==1311 && s->result.dispatched==1311 &&
           s->result.denied==1750 && s->result.negative==4452;
}
enum kwin_gate_status kwin_ff_gate_probe(const struct kwin_guard_input in[5],
                                         struct kwin_gate_proof *proof) {
    if (!in || !proof || overlaps(in,5*sizeof *in,proof,sizeof *proof)) return KWIN_GATE_ARGUMENT;
    for (unsigned i=0;i<5;++i)
        if (overlaps(in[i].image,in[i].bytes,proof,sizeof *proof) ||
            overlaps(in[i].plan,sizeof *in[i].plan,proof,sizeof *proof)) return KWIN_GATE_ARGUMENT;
    *proof=(struct kwin_gate_proof){0};
    struct closed *s=kmalloc_try(sizeof *s);
    if (!s) return KWIN_GATE_MEMORY;
    memset(s,0,sizeof *s);
    enum kwin_gate_status result=KWIN_GATE_POLICY;
    if (!pinned_policy(s,in)) goto out;
    result=seed(s,in);
    if (result) goto out;
    result=KWIN_GATE_MAP;
    if (!map_all(s,in)) goto out;
    result=KWIN_GATE_INTEGRITY;
    if (!verify(s,in)) goto out;
    result=KWIN_GATE_FRAME;
    if (!rehearsal(s,in)) goto out;
    result=KWIN_GATE_INTEGRITY;
    if (!verify(s,in)) goto out;
    s->result.images=5;
    s->result.slots=10;
    *proof=s->result;
    result=KWIN_GATE_REHEARSED;
out:
    destroy(s);
    return result;
}
