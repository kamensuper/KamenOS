/* Host ABI regression using actual five authenticated PE images as data.
 * No x64 PE code/thunk enters the host. Retain the genuine KamenOS VM. */
#include "compat/firefox/kwin_ff_unwind.h"
#include "compat/dll/kwin_bytes.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define TOP UINT64_C(0x70000000)
#define OUT (TOP-8196)
#define CACHE (TOP-16388)
#define REG UINT64_C(0x51000000)
#define APP UINT64_C(0x140000000)
static unsigned tests,live;
static _Alignas(4096) u64 root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); C(p); ++live; return p; }
void kfree(void *p) { C(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; C(false); }
size_t strlcpy(char *d,const char *s,size_t cap) {
    size_t n=strlen(s);
    C(n<cap);
    memcpy(d,s,n+1);
    return n;
}
static struct kwin_ff_order order;
static struct kwin_five_guard guard;
static struct kwin_ff_unwind state;
static struct kwin_process *const process=&order.process;
static struct kwin_pe_plan plan[5];
static struct kwin_guard_input in[5];
static struct kwin_guard_copy copies[5];
static kwin_vm *vm;
static struct regs args(u64 op,u64 x,u64 y,u64 z) {
    return (struct regs){.rax=op,.rcx=x,.rdx=y,.r8=z,.cs=0x23,
        .rip=kwin_invoke_address((u32)op)+7,.rsp=TOP-104};
}
static u64 call(u64 op,u64 x,u64 y,u64 z) {
    struct regs r=args(op,x,y,z);
    C(kwin_ff_unwind_call(&state,process,&r));
    return r.rax;
}
static u64 fetch(u64 va) {
    u64 v;
    C(kwin_vm_read(vm,&v,va,8));
    return v;
}
static void setup(char **files) {
    static const u32 lengths[]={1081984,736384,643512,178616,50112};
    static const u32 edges[5]={30,28,24,0,8};
    for (unsigned i=0;i<5;++i) {
        FILE *f=fopen(files[i],"rb");
        u8 *raw=malloc(lengths[i]);
        C(raw && f && fread(raw,1,lengths[i],f)==lengths[i] && fgetc(f)==EOF && !fclose(f));
        C(!kwin_pe_parse(raw,lengths[i],plan+i));
        u32 n=plan[i].image_size;
        u64 base=plan[i].image_base+(i>1?(i-1)*0x1000000u:0);
        u8 *stage=malloc(n),*copy=malloc(n);
        C(stage && copy && !kwin_pe_stage(raw,lengths[i],plan+i,base,stage,n));
        memcpy(copy,stage,n);
        in[i]=(struct kwin_guard_input){plan+i,stage,n,base};
        copies[i]=(struct kwin_guard_copy){copy,n};
        free(raw);
    }
    C(kwin_five_index(&guard,in));
    C(kwin_guard_entropy_available());
    C(kwin_five_seed(&guard,in,copies)==KWIN_GUARD_SEEDED);
    kwin_vm_test_cr3=(u64)(uintptr_t)root;
    vm=kwin_vm_create();
    C(vm && !kwin_ff_unwind_open(&state,vm));
    C(kwin_invoke_map(vm));
    C(kwin_ff_unwind_open(&state,vm));
    C(!kwin_ff_unwind_open(&state,vm));
    C(!kwin_ff_unwind_bind(&state,&order));
    C(!kwin_ff_unwind_import(&state,"kernel32.dll","RtlAddFunctionTable",0));
    C(!kwin_ff_unwind_import(&state,"ntdll.dll","RtlAddFunctionTable",2));
    C(!kwin_ff_unwind_import(&state,"other.dll","RtlLookupFunctionEntry",0));
    C(!kwin_ff_unwind_import(&state,"ntdll.dll","RtlDeleteFunctionTable",0));
    C(kwin_ff_unwind_import(&state,"KERNEL32.dll","RtlLookupFunctionEntry",0)==kwin_invoke_address(KU_LOOKUP));
    C(kwin_ff_unwind_import(&state,"ntdll.dll","RtlAddFunctionTable",0)==kwin_invoke_address(KU_ADD));
    static const struct ku_function extra[]={
        {0x1120,0x1125,0x72dd8}, /* actual immutable GFID leaf without pdata */
        {0x1000,0x1004,0x72dd8}, /* static overlap */
        {0x1120,0x1125,0x72f00}, /* arbitrary unwind code */
        {0x1077,0x1080,0x72dd8}, /* padding, not a GFID */
        {0x1120,0x1125,0x73001}, /* unaligned metadata */
        {0x1120,0xffffffff,0x72dd8},
        {0x1120,0x1120,0x72dd8},
        {0x1120,0x1125,0x72dd8},
    };
    C(kwin_vm_map(vm,REG,PG,KWIN_VM_R,extra,sizeof extra));
    C(kwin_vm_sections_reserve(vm));
    C(kwin_ff_order_prepare(&order,vm,in,copies,&guard,edges)==KFF_SETUP_OK);
    C(!order.graph.linked && !order.graph.lifecycle_used);
    C(kwin_ff_unwind_bind(&state,&order));
    C(!kwin_ff_unwind_bind(&state,&order));
    C(state.rows==3954 && state.chained==412 && state.handlers==682);
}
static void rows(void) {
    for (u32 j=0;j<KU_IMAGES;++j) {
        const struct ku_module *m=state.image+j;
        for (u32 i=0;i<m->count;++i) {
            u64 addr=m->base+m->pdata+12*i;
            const u8 *source=in[j].image+m->pdata+12*i;
            u64 base=m->base,lo=base+kd32(source),hi=base+kd32(source+4);
            C(call(KU_LOOKUP,lo,OUT,CACHE)==addr && fetch(OUT)==base);
            C(fetch(CACHE)==1 && fetch(CACHE+8)==lo && fetch(CACHE+16)==hi &&
              fetch(CACHE+24)==base && fetch(CACHE+32)==addr && !fetch(CACHE+208));
            C(call(KU_LOOKUP,hi-1,OUT,0)==addr && fetch(OUT)==base);
            bool neighbor=i+1<m->count && kd32(source+12)==hi-base;
            C(call(KU_LOOKUP,hi,OUT,0)==(neighbor?addr+12:0));
        }
    }
    C(!call(KU_LOOKUP,APP+0x1120,OUT,CACHE) && fetch(OUT)==APP && !fetch(CACHE));
    C(!call(KU_LOOKUP,UINT64_MAX,OUT,CACHE) && !fetch(OUT) && !fetch(CACHE+8));
    C(!call(KU_LOOKUP,0,OUT,0) && !fetch(OUT));
}
static void negative(void) {
    struct regs r=args(KU_LOOKUP,APP+0x1000,OUT,CACHE);
    struct kwin_process foreign=*process;
    C(!kwin_ff_unwind_call(&state,&foreign,&r));
    r.rip--;
    C(!kwin_ff_unwind_call(&state,process,&r));
    r.rip++;r.cs=8;
    C(!kwin_ff_unwind_call(&state,process,&r));
    r.cs=0x23;r.rsp++;
    C(!kwin_ff_unwind_call(&state,process,&r));
    r=args(KU_LOOKUP,APP+0x1000,OUT,OUT-8);
    C(!kwin_ff_unwind_call(&state,process,&r));
    r=args(KU_LOOKUP,APP+0x1000,OUT,TOP-215);
    C(!kwin_ff_unwind_call(&state,process,&r) && !fetch(OUT));
    r=args(KU_LOOKUP,APP+0x1000,APP+0x76000,0);
    C(!kwin_ff_unwind_call(&state,process,&r));
    C(kwin_vm_section_init(vm,0,1,true));
    C(kwin_vm_section_bind(vm,0,0,0,1,KWIN_VM_R|KWIN_VM_W));
    C(kwin_vm_section_bind(vm,1,0,0,1,KWIN_VM_R|KWIN_VM_W));
    r=args(KU_LOOKUP,APP+0x1000,KWIN_VM_SEC_BASE+40,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES);
    C(!kwin_ff_unwind_call(&state,process,&r));
    C(kwin_vm_section_unbind(vm,1) && kwin_vm_section_unbind(vm,0));
    for (u32 j=1;j<=6;++j) C(!call(KU_ADD,REG+j*12,1,APP));
    C(!call(KU_ADD,REG,2,APP) && !state.tables);
    C(!call(KU_ADD,REG,1,0));
    C(!call(KU_ADD,REG,1,APP+0x1000));
    C(!call(KU_ADD,REG,0,APP));
    C(!call(KU_ADD,REG,KU_ROWS+1,APP));
    C(!call(KU_ADD,REG+1,1,APP));
    C(!call(KU_ADD,OUT,1,APP));
    C(!call(KU_ADD,UINT64_MAX-3,1,APP));
    C(!call(KU_ADD,APP+0x1000,1,APP));
    C(!state.tables && call(KU_ADD,REG,1,APP)==1 && state.tables==1);
    C(!call(KU_ADD,REG,1,APP));
    C(!call(KU_ADD,REG+7*12,1,APP));
    C(call(KU_LOOKUP,APP+0x1120,OUT,CACHE)==REG && fetch(CACHE+32)==REG);
    C(call(KU_LOOKUP,APP+0x1124,OUT,0)==REG);
    C(!call(KU_LOOKUP,APP+0x1125,OUT,0));
    C(!kwin_vm_write(vm,REG,&r,1));
}
#define CTX (TOP-24576)
#define PTR (TOP-32768)
#define BASE (TOP-1048576)
#define WORD(x) (UINT64_C(0x7111000000000000)+(x))
struct vcase { struct regs r; u64 extra[4]; u8 ctx[1232]; };
static struct vcase example(u32 module,u32 i,u32 off,u32 type) {
    const struct ku_module *m=state.image+module;
    const u8 *record=m->stage+m->pdata+12*i;
    u64 pc=m->base+kd32(record)+off;
    C(pc<m->base+kd32(record+4));
    struct vcase v={.r=args(KU_VIRTUAL,type,m->base,pc),.extra={CTX,OUT,CACHE,PTR}};
    v.r.r9=m->base+m->pdata+12*i;
    kdput64(v.ctx+0x98,BASE);
    kdput64(v.ctx+0xa0,BASE+0x80);
    kdput64(v.ctx+0xf8,pc);
    return v;
}
static bool run_virtual(struct vcase *v) {
    u64 zero[32]={0};
    C(kwin_vm_write(vm,v->r.rsp+40,v->extra,32));
    C(kwin_vm_write(vm,CTX,v->ctx,sizeof v->ctx));
    C(kwin_vm_write(vm,PTR,zero,sizeof zero));
    return kwin_ff_unwind_call(&state,process,&v->r);
}
static void check_case(u32 module,u32 i,u32 off,u32 type,u64 ret,u32 handler,u32 data) {
    struct vcase v=example(module,i,off,type);
    u64 base=v.r.rdx;
    C(run_virtual(&v));
    if (v.r.rax!=(handler?base+handler:0) || fetch(OUT)!=(data?base+data:0))
        fprintf(stderr,"i=%u off=%x actor=%llx data=%llx\n",i,off,(unsigned long long)(v.r.rax-base),(unsigned long long)(fetch(OUT)-base));
    C(v.r.rax==(handler?base+handler:0) && fetch(OUT)==(data?base+data:0));
    C(fetch(CACHE)==BASE && fetch(CTX+0xf8)==WORD(ret) && fetch(CTX+0x98)==BASE+ret+8);
}
static void virtual_cases(void) {
    static const char rt[]="api-ms-win-core-rtlsupport-l1-1-0.dll";
    C(kwin_ff_unwind_import(&state,rt,"RtlVirtualUnwind",0)==kwin_invoke_address(KU_VIRTUAL));
    C(!kwin_ff_unwind_import(&state,"kernel32.dll","RtlVirtualUnwind",0));
    u64 words[256];
    for (u32 j=0;j<256;++j) words[j]=WORD(8*j);
    C(kwin_vm_write(vm,BASE,words,sizeof words));
    /* Real VCRUNTIME140 .pdata rows. A partial prologue, full function,
     * type mismatch, add/pop/ret epilogue and V2 rep-movsb epilogue. */
    check_case(3,0,0,1,0,0,0);
    check_case(3,0,12,1,0,0,0);
    check_case(3,0,13,1,72,0x1a920,0x22c18);
    check_case(3,0,13,2,72,0,0);
    check_case(3,0,0x68,1,72,0,0);
    check_case(3,0,0x6c,1,0,0,0);
    check_case(3,1,2,0,8,0,0);
    C(fetch(CTX+0x90)==WORD(0) && fetch(PTR+128+24)==BASE);
    check_case(3,1,6,0,40,0,0);
    C(fetch(CTX+0x90)==WORD(32) && fetch(PTR+128+24)==BASE+32);
    check_case(3,1,0x32,0,40,0,0);
    check_case(3,1,0x36,0,8,0,0);
    check_case(3,1,0x37,0,0,0,0);
    check_case(3,2,10,0,40,0,0);
    C(fetch(CTX+0x90)==WORD(48) && fetch(CTX+0xb0)==WORD(32));
    check_case(3,9,10,0,40,0,0); /* chained save + parent allocation */
    C(fetch(CTX+0x90)==WORD(48) && fetch(CTX+0xb0)==WORD(32));
    check_case(3,216,126,0,72,0,0);
    C(fetch(CTX+0x200)==WORD(32) && fetch(CTX+0x208)==WORD(40) && fetch(PTR+48)==BASE+32);
    check_case(3,334,13,0,16,0,0);
    C(fetch(CTX+0xa8)==WORD(0) && fetch(CTX+0xb0)==WORD(8));
    check_case(3,334,14,0,8,0,0);
    check_case(3,334,15,0,0,0,0);
    /* Actual Firefox frame-pointer, nonvolatile XMM and chain tuples. */
    check_case(0,4,0x1b,1,328,0x61f20,0x74704);
    check_case(0,26,0x22,2,568,0x61f20,0x745bc);
    C(fetch(CTX+0x200)==WORD(480) && fetch(PTR+48)==BASE+480);
    check_case(0,306,8,1,344,0x3aa10,0x72b38);
    C(fetch(CTX+0xe8)==WORD(304));
    for (u32 j=0;j<11;++j) {
        struct vcase v=example(3,1,6,0);
        switch (j) {
        case 0: v.r.rdx++; break;
        case 1: v.r.r9+=12; break;
        case 2: v.r.r8=APP+0x1000; break;
        case 3: v.r.rcx=5; break;
        case 4: v.extra[0]++; break;
        case 5: v.extra[1]=CTX+100; break;
        case 6: v.extra[3]=TOP-100; break;
        case 7: v.extra[2]=v.r.rsp; break;
        case 8: kdput64(v.ctx+0x98,TOP-40); break;
        case 9: kdput64(v.ctx+0x98,process->stack_limit-8); break;
        case 10: kdput64(v.ctx+0x98,UINT64_MAX-7); break;
        }
        u64 data=fetch(OUT),est=fetch(CACHE);
        C(!run_virtual(&v));
        u8 check[1232];
        C(kwin_vm_read(vm,check,CTX,sizeof check) && !memcmp(v.ctx,check,sizeof check));
        C(fetch(OUT)==data && fetch(CACHE)==est && v.r.rax==KU_VIRTUAL);
    }
    struct vcase v=example(3,1,6,0);
    v.extra[3]=0; C(run_virtual(&v) && fetch(CTX+0x98)==BASE+48);
}

/* Explicitly simulated saved SIMD registers for host-only ABI tests. The
 * firmware uses the real single-CPU interrupt gate in kernel/kwin_enter.c. */
static const struct regs *interrupted;
bool kwin_enter_snapshot_fx(const struct regs *r,u8 out[512]) {
    if (r!=interrupted) return false;
    memset(out,0,512);
    kdput64(out+24,0x1f80);
    kdput64(out+160+15*16,0x1571);
    return true;
}
static struct regs live_args(u64 op,u64 x,u64 y,u64 z) {
    struct regs r=args(op,x,y,z);
    r.rsp=BASE-8; r.ss=0x1b; r.vec=0x80; r.rflags=0x246;
    r.rbx=0x171; r.r15=0x271; r.r11=0x551;
    return r;
}
static void capture_cases(void) {
    struct regs r=live_args(KU_CAPTURE,CTX,0x241,0x351);
    u64 pc=APP+0x1000;
    C(kwin_vm_write(vm,r.rsp,&pc,8));
    C(!kwin_ff_unwind_call(&state,process,&r));
    interrupted=&r;
    C(kwin_ff_unwind_call(&state,process,&r));
    C(fetch(CTX+0x30)==UINT64_C(0x00001f800010000f));
    C(fetch(CTX+0x40)==UINT64_C(0x00000246001b001b));
    C(fetch(CTX+0x80)==CTX && fetch(CTX+0x88)==0x241 && fetch(CTX+0x90)==0x171);
    C(fetch(CTX+0x98)==BASE && fetch(CTX+0xb8)==0x351 && fetch(CTX+0xd0)==0x551);
    C(fetch(CTX+0xf0)==0x271 && fetch(CTX+0xf8)==pc && fetch(CTX+0x290)==0x1571);
    C(!fetch(CTX+0x108) && !fetch(CTX+0x110) && !fetch(CTX+0x48) && !fetch(CTX+1224));
    r.rcx=CTX+1; C(!kwin_ff_unwind_call(&state,process,&r));
    r.rcx=BASE; C(!kwin_ff_unwind_call(&state,process,&r));
    r.rcx=CTX; r.rflags|=0x3000; C(!kwin_ff_unwind_call(&state,process,&r));
    r.rflags=0x202; r.vec=0x81; C(!kwin_ff_unwind_call(&state,process,&r));
    r.vec=0x80; pc=BASE; C(kwin_vm_write(vm,r.rsp,&pc,8));
    C(!kwin_ff_unwind_call(&state,process,&r));
    interrupted=NULL;
}

/* Host-only: exercise the actual service state machines as data; no
 * register frame constructed here is ever entered. A firmware activation
 * must instead use a real live-process proof and actual CPU context. */
#define ABI_BASE UINT64_C(0x182000000)
#define ABI_RETURN UINT64_C(0x4e2f0000)
#define ABI_END UINT64_C(0x6000a040)
static unsigned copies_xmm;
static bool admitted_leaf;
bool kwin_enter_restore_xmm(const struct regs *r,const u8 xmm[256]) {
    if (r!=interrupted || kd64(xmm+15*16)!=0x1571) return false;
    ++copies_xmm;
    return true;
}
static bool active_leaf(void *ctx,const kwin_vm *owner,u64 module) {
    return admitted_leaf && ctx==owner && module==ABI_BASE;
}
static u64 read_word(const kwin_vm *owner,u64 va) {
    u64 v;
    C(kwin_vm_read(owner,&v,va,8));
    return v;
}
static void write_word(kwin_vm *owner,u64 va,u64 value) {
    C(kwin_vm_write(owner,va,&value,8));
}
static void callback_return(struct regs *r,u32 value) {
    r->rsp+=8;
    r->rax=KU_RESUME;
    r->rcx=value;
    r->rip=ABI_RETURN+9;
}
static void exception_cases(struct kwin_ff_unwind *s,struct kwin_process *p,u32 finish) {
    kwin_vm *owner=p->vm;
    C(kwin_ff_unwind_import(s,"kernel32.dll","RtlUnwindEx",0)==kwin_invoke_address(KU_UNWIND_EX));
    C(kwin_ff_unwind_import(s,"kernel32.dll","RtlUnwind",0)==kwin_invoke_address(KU_UNWIND));
    C(kwin_ff_unwind_import(s,"kernel32.dll","RaiseException",0)==kwin_invoke_address(KU_RAISE));
    C(kwin_ff_unwind_import(s,"api-ms-win-core-errorhandling-l1-1-0.dll","RaiseException",0)==
        kwin_invoke_address(KU_RAISE));
    C(!kwin_ff_unwind_import(s,"ntdll.dll","RaiseException",0));
    C(!kwin_ff_unwind_import(s,"kernel32.dll","RtlRestoreContext",0));
    C(!kwin_ff_unwind_import(s,"kernel32.dll","RtlUnwindEx",1));
    struct regs r=live_args(KU_UNWIND_EX,BASE+144,ABI_BASE+0x1048,0);
    interrupted=&r;
    r.r9=0x5166;
    write_word(owner,r.rsp,ABI_BASE+0x1aa36);
    write_word(owner,r.rsp+40,CTX);
    write_word(owner,r.rsp+48,PTR);
    write_word(owner,BASE+136,ABI_BASE+0x100d);
    write_word(owner,BASE+216,ABI_END);
    C(!kwin_ff_unwind_call(s,p,&r));
    C(!kwin_ff_unwind_arm(s,owner,NULL));
    C(kwin_ff_unwind_arm(s,owner,active_leaf));
    C(!kwin_ff_unwind_arm(s,owner,active_leaf));
    admitted_leaf=false;
    C(!kwin_ff_unwind_call(s,p,&r));
    admitted_leaf=true;
    /* Invalid context, non-continuation, valid continuation in wrong
     * function, non-frame and incorrect service callsite all fail closed. */
    write_word(owner,r.rsp+48,CTX+4);
    C(!kwin_ff_unwind_call(s,p,&r));
    write_word(owner,r.rsp+48,PTR);
    r.rdx=ABI_BASE+0x1047; C(!kwin_ff_unwind_call(s,p,&r));
    r.rdx=ABI_BASE+0x14e9; C(!kwin_ff_unwind_call(s,p,&r));
    r.rdx=ABI_BASE+0x1048; r.rcx-=8; C(!kwin_ff_unwind_call(s,p,&r));
    r.rcx+=8;
    write_word(owner,r.rsp,ABI_BASE+0x341e); C(!kwin_ff_unwind_call(s,p,&r));
    write_word(owner,r.rsp,ABI_BASE+0x1aa36);
    unsigned start=copies_xmm;
    C(kwin_ff_unwind_call(s,p,&r));
    C(r.rip==ABI_BASE+0x1048 && r.rsp==BASE+144 && r.rax==0x5166 && copies_xmm==start+1);
    C(read_word(owner,CTX+0x98)==BASE+144 && read_word(owner,CTX+0xf8)==ABI_BASE+0x1048);
    C(read_word(owner,PTR)==1 && read_word(owner,PTR+32)==ABI_BASE+0x27000);
    r=live_args(KU_UNWIND,BASE+48,ABI_BASE+0x1048,0);
    r.r9=0x8831;
    write_word(owner,r.rsp,ABI_BASE+0x19ba4);
    write_word(owner,BASE+40,ABI_BASE+0x100d);
    C(kwin_ff_unwind_call(s,p,&r) && r.rax==0x8831 && r.rip==ABI_BASE+0x1048 && r.rsp==BASE+48);

    /* A real .xdata language handler is available only in the SEH role.
     * Its FID_SUPPRESSED class never becomes a normal CFG target. */
    C(kwin_five_classify(&guard,ABI_BASE+0x1a920)==KWIN_FIVE_FID_SUPPRESSED);
    r=live_args(KU_RAISE,0xace0,0,16);r.r9=CTX;
    write_word(owner,r.rsp,ABI_BASE+0x341e);
    write_word(owner,BASE+200,ABI_END);
    C(!kwin_ff_unwind_call(s,p,&r));
    r.r8=2; r.r9=TOP-8; C(!kwin_ff_unwind_call(s,p,&r));
    r.r9=CTX;
    write_word(owner,CTX,0x271);write_word(owner,CTX+8,0x273);
    C(kwin_ff_unwind_call(s,p,&r));
    C(s->event.awaiting && r.rip==ABI_BASE+0x1a920 && r.rdx==BASE &&
        (r.rsp&15)==8 && !(r.r8&15) && read_word(owner,r.rsp)==ABI_RETURN);
    C(read_word(owner,r.rcx)==0xace0 && read_word(owner,r.rcx+16)==ABI_BASE+0x341e &&
        read_word(owner,r.rcx+24)==2 && read_word(owner,r.rcx+40)==0x273);
    C(read_word(owner,r.r9+16)==ABI_BASE+0x27000+12*40 && read_word(owner,r.r9+24)==BASE &&
        read_word(owner,r.r9+48)==ABI_BASE+0x1a920);
    u64 original=r.r8;
    callback_return(&r,2); C(!kwin_ff_unwind_call(s,p,&r));
    r.rcx=0; r.rsp+=16; C(!kwin_ff_unwind_call(s,p,&r));
    r.rsp-=16; r.rip--; C(!kwin_ff_unwind_call(s,p,&r));
    r.rip++; admitted_leaf=false; C(!kwin_ff_unwind_call(s,p,&r));
    admitted_leaf=true;
    write_word(owner,original+0xf8,ABI_BASE+0x1048);
    C(!kwin_ff_unwind_call(s,p,&r));
    write_word(owner,original+0xf8,ABI_BASE+0x341e);
    C(kwin_ff_unwind_call(s,p,&r) && !s->event.awaiting && r.rsp==BASE && r.rip==ABI_BASE+0x341e);
    C(!kwin_ff_unwind_exited(s,owner,ABI_RETURN+23,0xace0));
    /* Search -> standard C-specific handler -> target unwind -> checked
     * frame cleanup -> signed continuation. All CPU events are simulated. */
    r=live_args(KU_RAISE,0xace1,0,0);
    C(kwin_ff_unwind_call(s,p,&r) && s->event.awaiting);
    u64 callback=r.rsp,record=r.rcx,current=read_word(owner,r.r9+40),history=read_word(owner,r.r9+64);
    r=live_args(KU_UNWIND_EX,BASE,ABI_BASE+0x33d6,record);
    r.rsp=callback-144;
    r.r9=0x9141;
    write_word(owner,r.rsp,ABI_BASE+0x1aa36);
    write_word(owner,r.rsp+40,current);
    write_word(owner,r.rsp+48,history);
    C(kwin_ff_unwind_call(s,p,&r));
    C(s->event.awaiting && !s->event.raising && s->event.target && r.rip==ABI_BASE+0x1a920 &&
       read_word(owner,r.rcx)==UINT64_C(0x000000220000ace1));
    callback_return(&r,1);
    C(kwin_ff_unwind_call(s,p,&r) && !s->event.awaiting && r.rip==ABI_BASE+0x33d6 &&
        r.rax==0x9141 && r.rsp==BASE && !s->terminal);
    if (!finish || finish==1) {
        r=live_args(KU_RAISE,0xace2,finish,0);
        C(kwin_ff_unwind_call(s,p,&r) && s->event.awaiting);
        callback_return(&r,finish?0:1);
    } else {
        r=live_args(KU_UNWIND,0,0,0);
        write_word(owner,r.rsp,ABI_BASE+0x19ba4);
        write_word(owner,BASE+40,ABI_END);
    }
    C(kwin_ff_unwind_call(s,p,&r) && s->terminal && r.rip==ABI_RETURN+16);
    u32 status=finish==0?0xace2u:finish==1?0xc0000025u:0xc0000027u;
    C(r.rbx==status && kwin_ff_unwind_exited(s,owner,ABI_RETURN+23,status));
    C(!kwin_ff_unwind_exited(s,owner,ABI_RETURN+24,status));
    C(!kwin_ff_unwind_exited(s,owner,ABI_RETURN+23,status+1));
    C(!kwin_ff_unwind_exited(s,vm,ABI_RETURN+23,status));
    C(!kwin_ff_unwind_call(s,p,&r));
    C(kwin_five_classify(&guard,ABI_BASE+0x1a920)==KWIN_FIVE_FID_SUPPRESSED);
    interrupted=NULL;
}

static void leaf_case(u32 finish) {
    kwin_vm *isolated=kwin_vm_create();
    struct kwin_ff_unwind leaf={0};
    struct kwin_process p={0};
    const struct kwin_pe_plan *v=plan+3;
    u8 *src=malloc(v->image_size);
    C(src);
    memcpy(src,copies[3].image,v->image_size);
    /* Stage three normal immutable IAT entries in this data-only test
     * copy. This VM is deliberately never entered. */
    kdput64(src+0x20030,kwin_invoke_address(KU_UNWIND_EX));
    kdput64(src+0x20038,kwin_invoke_address(KU_UNWIND));
    kdput64(src+0x20080,kwin_invoke_address(KU_RAISE));
    u64 base=in[3].base;
    C(isolated && kwin_invoke_map(isolated) && kwin_ff_unwind_open(&leaf,isolated));
    C(kwin_vm_map(isolated,base,v->headers_size,KWIN_VM_R,src,v->headers_size));
    for (u32 i=0;i<v->section_count;++i) {
        const struct kwin_pe_section *d=v->sections+i;
        u32 perms=KWIN_VM_R|((d->flags&KWIN_PE_X)?KWIN_VM_X:0)|
            ((d->flags&KWIN_PE_W)?KWIN_VM_W:0);
        C(kwin_vm_map(isolated,base+d->rva,d->size,perms,src+d->rva,d->size));
    }
    C(kwin_vm_map(isolated,TOP-0x200000,0x200000,KWIN_VM_R|KWIN_VM_W,NULL,0));
    u8 driver[72]={0};
    const u8 call[]={0xff,0x15,0xc0,0x0f,0,0};
    memcpy(driver+0x3a,call,6);
    u64 entry=base+v->entry_rva;
    C(kwin_vm_map(isolated,0x6000a000,4096,KWIN_VM_R|KWIN_VM_X,driver,sizeof driver));
    C(kwin_vm_map(isolated,0x6000b000,4096,KWIN_VM_R,&entry,8));
    C(kwin_process_fixture(&p,isolated,"C:\\KamenOS\\runtime.exe",0x6000a000,
                          4096,0,TOP-0x200000,TOP));
    C(!kwin_ff_unwind_bind_leaf(&leaf,&p,v,src,&guard));
    C(kwin_vm_seal(isolated));
    C(!kwin_ff_unwind_bind_leaf(&leaf,process,v,src,&guard));
    C(!kwin_ff_unwind_bind_leaf(&leaf,&p,v,src,NULL));
    C(!kwin_ff_unwind_bind_leaf(&leaf,&p,plan+4,src,&guard));
    C(kwin_ff_unwind_bind_leaf(&leaf,&p,v,src,&guard));
    C(leaf.leaf && leaf.rows==384 && leaf.handlers==29 && leaf.chained==144);
    C(!kwin_ff_unwind_bind_leaf(&leaf,&p,v,src,&guard));
    for (u32 i=0;i<384;++i) {
        u32 off=0x27000+12*i;
        struct regs r=args(KU_LOOKUP,base+kd32(src+off),OUT,CACHE);
        C(kwin_ff_unwind_call(&leaf,&p,&r) && r.rax==base+off);
    }
    struct regs r=args(KU_LOOKUP,APP+0x1000,OUT,CACHE);
    C(kwin_ff_unwind_call(&leaf,&p,&r) && !r.rax);
    r=args(KU_ADD,REG,1,APP);
    C(kwin_ff_unwind_call(&leaf,&p,&r) && !r.rax);
    exception_cases(&leaf,&p,finish);
    kwin_process_release(&p);
    kwin_vm_destroy(isolated);
    free(src);
}

/* The host never executes these five files. In an independent data-only
 * clone install normal imports just for the call-origin checks below. No
 * instruction or metadata bytes are synthesized or altered. */
static struct kwin_ff_order mirror;
static struct kwin_ff_unwind observed;
static u8 *mapped[KU_IMAGES];
static bool observer_active;
static bool observed_module(void *ctx,const kwin_vm *owner,u64 module) {
    if (!observer_active || ctx!=&observed || owner!=mirror.process.vm) return false;
    for (u32 j=0;j<KU_IMAGES;++j) if (in[j].base==module) return true;
    return false;
}
static void open_mirror(void) {
    kwin_vm *image_vm=kwin_vm_create();
    C(image_vm && kwin_invoke_map(image_vm) && kwin_ff_unwind_open(&observed,image_vm));
    mirror.graph=order.graph;
    mirror.callbacks.guard=&guard;
    mirror.callbacks.order=&mirror;
    mirror.nsteps=order.nsteps;
    for (u32 j=0;j<KU_IMAGES;++j) {
        const struct kwin_pe_plan *v=plan+j;
        u64 base=in[j].base;
        u8 *src=mapped[j]=malloc(v->image_size);
        C(src);
        memcpy(src,copies[j].image,v->image_size);
        static const u32 iat[3]={0x6fbf8,0xaa930,0x63188};
        if (j<3) kdput64(src+iat[j],kwin_invoke_address(KU_BACKTRACE));
        if (!j) {
            kdput64(src+0x70150,kwin_invoke_address(KU_FILTER));
            kdput64(src+0x6fe58,kwin_invoke_address(KU_BREAK));
        }
        if (j==1) {
            kdput64(src+0xaa6b8,kwin_invoke_address(KU_ADD_VEH));
            kdput64(src+0xaa6c0,kwin_invoke_address(KU_REMOVE_VEH));
            kdput64(src+0xaab38,kwin_invoke_address(KU_WER_ADD));
            kdput64(src+0xaab40,kwin_invoke_address(KU_WER_REMOVE));
        }
        if (j==3) kdput64(src+0x20080,kwin_invoke_address(KU_RAISE));
        mirror.graph.modules[j].image=src;
        C(kwin_vm_map(image_vm,base,v->headers_size,KWIN_VM_R,src,v->headers_size));
        for (u32 i=0;i<v->section_count;++i) {
            const struct kwin_pe_section *d=v->sections+i;
            u32 perms=KWIN_VM_R|((d->flags&KWIN_PE_X)?KWIN_VM_X:0)|
                ((d->flags&KWIN_PE_W)?KWIN_VM_W:0);
            C(kwin_vm_map(image_vm,base+d->rva,d->size,perms,src+d->rva,d->size));
        }
    }
    u8 page[80]={0};
    const u8 primary[]={0xff,0x15,0xc0,0x0f,0,0};
    memcpy(page+0x3a,primary,sizeof primary);
    const u64 entry=APP+plan[0].entry_rva;
    C(kwin_vm_map(image_vm,0x60012000,4096,KWIN_VM_R|KWIN_VM_X,page,sizeof page));
    C(kwin_vm_map(image_vm,0x60013000,4096,KWIN_VM_R,&entry,sizeof entry));
    C(kwin_vm_map(image_vm,TOP-0x200000,0x200000,KWIN_VM_R|KWIN_VM_W,NULL,0));
    C(kwin_process_fixture(&mirror.process,image_vm,"C:\\Mozilla\\firefox.exe",APP,
                          plan->image_size,0,TOP-0x200000,TOP));
    C(kwin_vm_seal(image_vm));
    C(kwin_ff_unwind_bind(&observed,&mirror));
    C(kwin_ff_unwind_arm(&observed,&observed,observed_module));
    observer_active=true;
}
static void close_mirror(void) {
    kwin_vm *image_vm=mirror.process.vm;
    kwin_process_release(&mirror.process);
    kwin_vm_destroy(image_vm);
    for (u32 j=0;j<KU_IMAGES;++j) free(mapped[j]);
}
static void backtrace_cases(void) {
    kwin_vm *v=mirror.process.vm;
    struct kwin_process *p=&mirror.process;
    struct regs r;
    const u64 trace=TOP-0x8000,hash=trace-8;
    const u64 pcs[4]={in[0].base+0x303fe,in[1].base+0x917ef,in[2].base+0x1809c,
                       in[0].base+0x1120};
    /* Signed prologues: push 8 and sub 0x38, push 6 and sub 0x28,
     * sub 0x28. Last address is a leaf with no pdata entry. */
    const u32 frame[4]={128,96,48,8};
    const char *names[]={"ntdll.dll","api-ms-win-core-rtlsupport-l1-1-0.dll","kernel32.dll"};
    for (u32 i=0;i<3;++i) {
        C(kwin_ff_unwind_import(&observed,names[i],"RtlCaptureStackBackTrace",0)
            ==kwin_invoke_address(KU_BACKTRACE));
        C(!kwin_ff_unwind_import(&observed,names[i],"RtlCaptureStackBackTrace",1));
        C(!kwin_ff_unwind_import(&observed,names[i],"RtlCaptureStackBacktrace",0));
    }
    C(!kwin_ff_unwind_import(&observed,"user32.dll","RtlCaptureStackBackTrace",0));
    C(kwin_ff_unwind_op(KU_BACKTRACE) && !kwin_ff_unwind_op(KU_BACKTRACE-1));
    for (u32 start=0;start<3;++start) {
        u64 addr=BASE-8;
        for (u32 i=start;i<4;++i) { write_word(v,addr,pcs[i]); addr+=frame[i]; }
        write_word(v,addr,UINT64_C(0xffff800000001234));
        for (u32 skip=0;skip<=6;++skip) {
            r=live_args(KU_BACKTRACE,skip,512,trace);
            interrupted=&r;
            r.r9=hash;
            write_word(v,hash,UINT64_MAX);
            u32 n=start+skip>=4?0:4-start-skip;
            write_word(v,trace+n*8,0xabc);
            C(kwin_ff_unwind_call(&observed,p,&r) && r.rax==n);
            u32 sum=0;
            for (u32 k=0;k<n;++k) {
                C(read_word(v,trace+8*k)==pcs[start+skip+k]);
                sum+=(u32)pcs[start+skip+k];
            }
            C(read_word(v,trace+n*8)==0xabc);
            C(read_word(v,hash)==(UINT64_C(0xffffffff00000000)|sum));
        }
    }
    r=live_args(KU_BACKTRACE,0,1,trace); interrupted=&r;
    C(kwin_ff_unwind_call(&observed,p,&r) && r.rax==1 && read_word(v,trace)==pcs[2]);
    r=live_args(KU_BACKTRACE,0,0,0); r.r9=hash;
    C(kwin_ff_unwind_call(&observed,p,&r) && !r.rax && !(u32)read_word(v,hash));
    r=live_args(KU_BACKTRACE,0,2,trace); r.r9=trace+8;
    C(!kwin_ff_unwind_call(&observed,p,&r));
    r.r9=APP; C(!kwin_ff_unwind_call(&observed,p,&r));
    r.r9=0; r.r8=APP;
    C(!kwin_ff_unwind_call(&observed,p,&r));
    r.r8=r.rsp; C(!kwin_ff_unwind_call(&observed,p,&r));
    r.r8=trace; observer_active=false;
    C(!kwin_ff_unwind_call(&observed,p,&r));
    observer_active=true;
    write_word(v,r.rsp,pcs[0]+1);
    C(!kwin_ff_unwind_call(&observed,p,&r));
    write_word(v,r.rsp,pcs[0]);
    /* 511 in-image leaf frames after Firefox's direct return. */
    for (u32 i=0;i<512;++i) write_word(v,BASE+120u+8*i,pcs[3]);
    r=live_args(KU_BACKTRACE,0,512,trace);
    C(kwin_ff_unwind_call(&observed,p,&r) && r.rax==512 && read_word(v,trace+511*8)==pcs[3]);
    r=live_args(KU_BACKTRACE,UINT32_MAX,512,trace);
    C(kwin_ff_unwind_call(&observed,p,&r) && !r.rax);
    interrupted=NULL;
}

/* Registration contract fixture only. It models the already-linked
 * supervisor records for the unwind registrar; no host test authorizes
 * execution, and the firmware binder must verify every normal IAT entry. */
static bool trio_module(void *ctx,const kwin_vm *owner,u64 module) {
    return ctx==owner && (module==in[3].base || module==in[4].base || module==in[2].base);
}
static bool quad_module(void *ctx,const kwin_vm *owner,u64 module) {
    return trio_module(ctx,owner,module) || (ctx==owner && module==in[1].base);
}
static bool exe_module(void *ctx,const kwin_vm *owner,u64 module) {
    return quad_module(ctx,owner,module) || (ctx==owner && module==APP);
}
static void runtime_cases(bool moz,bool exe) {
    const u64 driver=moz?0x60010000:0x6000e000;
    u8 page[512]={0};
    u64 launch[5]={0};
    bool (*bind)(struct kwin_ff_unwind *,struct kwin_process *,
                 const struct kwin_dll_registry *,const struct kwin_five_guard *)=
        exe?kwin_ff_unwind_bind_exe:moz?kwin_ff_unwind_bind_moz:kwin_ff_unwind_bind_trio;
    struct kwin_ff_unwind s={0};
    struct kwin_process p={0};
    static struct kwin_dll_registry reg;
    kwin_vm *v=kwin_vm_create();
    C(v && kwin_invoke_map(v) && kwin_ff_unwind_open(&s,v));
    reg.modules[0]=(struct kwin_dll_module){.base=driver,.image_size=8192,.kind=KWIN_DLL_MAIN};
    reg.modules[1]=(struct kwin_dll_module){.base=KWIN_THUNK_VA,.image_size=8192,.kind=KWIN_DLL_BUILTIN};
    reg.count=exe?12:moz?8:5;reg.order_count=moz?4:3;
    reg.linked=false;
    if (moz) {
        reg.modules[6]=(struct kwin_dll_module){.base=0x60014000,.image_size=4096,.kind=KWIN_DLL_BUILTIN};
        reg.modules[7]=(struct kwin_dll_module){.base=0x4e130000,.image_size=4096,.kind=KWIN_DLL_BUILTIN};
        C(kwin_vm_map(v,0x60014000,4096,KWIN_VM_R,NULL,0));
        C(kwin_vm_map(v,0x4e130000,4096,KWIN_VM_R,NULL,0));
    }
    if (exe) {
        for (u32 j=8;j<12;++j) {
            u64 addr=0x4e134000+(j-8)*4096;
            reg.modules[j]=(struct kwin_dll_module){.base=addr,.image_size=4096,.kind=KWIN_DLL_BUILTIN};
            C(kwin_vm_map(v,addr,4096,KWIN_VM_R,NULL,0));
        }
        u8 stub[512]={0};
        const u64 entries[]={APP+0x3aeb0,APP+0x34a80,APP+0x38120};
        const u32 ends[]={0x40,0x140,0x190};
        for (u32 j=0;j<3;++j) {
            u32 ret=ends[j],disp=4096+8*j-ret;
            stub[ret-6]=0xff;stub[ret-5]=0x15;
            memcpy(stub+ret-4,&disp,4);
        }
        C(kwin_vm_map(v,0x60012000,4096,KWIN_VM_R|KWIN_VM_X,stub,sizeof stub));
        C(kwin_vm_map(v,0x60013000,4096,KWIN_VM_R,entries,sizeof entries));
    }
    for (u32 j=0;j<reg.order_count+(exe?1u:0u);++j) {
        u32 i=j==4?0:j==3?1:j==2?2:3+j;
        const struct kwin_pe_plan *pl=plan+i;
        struct kwin_dll_module *m=reg.modules+(j==4?0:j+2);
        *m=order.graph.modules[i];
        m->dependencies=j==4?0x3cu:j==3?28u:j==2?12u:j==1?4u:0u;
        if (j<4) reg.order[j]=2+j;
        u8 *src=m->image=malloc(pl->image_size);
        C(src);
        memcpy(src,copies[i].image,pl->image_size);
        if (!i) {
            kdput64(src+0x70208,in[3].base+0x1a920);
            kdput64(src+0x70248,in[4].base+0x4350);
        } else if (i==1) {
            kdput64(src+0xaab50,in[3].base+0x1a920);
            kdput64(src+0xaaba8,in[4].base+0x4350);
        } else if (i==2) {
            kdput64(src+0x63268,in[3].base+0x1a920);
            kdput64(src+0x632f0,in[4].base+0x4350);
            kdput64(src+0x63188,kwin_invoke_address(KU_BACKTRACE));
        } else if (i==4) kdput64(src+0x5098,in[3].base+0x1a920);
        else kdput64(src+0x20038,kwin_invoke_address(KU_UNWIND));
        C(kwin_vm_map(v,m->base,pl->headers_size,KWIN_VM_R,src,pl->headers_size));
        for (u32 k=0;k<pl->section_count;++k) {
            const struct kwin_pe_section *d=pl->sections+k;
            u32 perms=KWIN_VM_R|((d->flags&KWIN_PE_X)?KWIN_VM_X:0)|
                ((d->flags&KWIN_PE_W)?KWIN_VM_W:0);
            C(kwin_vm_map(v,m->base+d->rva,d->size,perms,src+d->rva,d->size));
        }
        if (j==4) continue;
        u32 ret=0x40+0x50*j;
        page[ret-6]=0xff;page[ret-5]=0x15;
        u32 disp=4096+j*8-ret;
        memcpy(page+ret-4,&disp,4);
        launch[j]=m->base+m->entry_rva;
    }
    if (moz) {
        launch[4]=launch[3];
        launch[3]=in[1].base+0x52090;
        page[0x17a]=0xff;page[0x17b]=0x15;
        u32 disp=4096+32-0x180; memcpy(page+0x17c,&disp,4);
    }
    C(kwin_vm_map(v,driver,4096,KWIN_VM_R|KWIN_VM_X,page,sizeof page));
    C(kwin_vm_map(v,driver+4096,4096,KWIN_VM_R,launch,sizeof launch));
    C(kwin_vm_map(v,TOP-0x200000,0x200000,KWIN_VM_R|KWIN_VM_W,NULL,0));
    C(kwin_process_fixture(&p,v,"C:\\KamenOS\\trio.exe",reg.modules[0].base,reg.modules[0].image_size,0,TOP-0x200000,TOP));
    C(kwin_vm_seal(v));
    C(!bind(&s,&p,&reg,&guard));
    reg.linked=true;
    reg.order[0]=4;
    C(!bind(&s,&p,&reg,&guard));
    reg.order[0]=2;
    reg.modules[1].image_size=0;
    C(!bind(&s,&p,&reg,&guard));
    reg.modules[1].image_size=8192;
    if (moz) {
        reg.count=7;
        C(!bind(&s,&p,&reg,&guard));
        reg.count=exe?12:8;
        C(!kwin_ff_unwind_bind_trio(&s,&p,&reg,&guard));
    } else C(!kwin_ff_unwind_bind_moz(&s,&p,&reg,&guard));
    if (exe) C(!kwin_ff_unwind_bind_moz(&s,&p,&reg,&guard));
    else C(!kwin_ff_unwind_bind_exe(&s,&p,&reg,&guard));
    C(bind(&s,&p,&reg,&guard));
    if (exe) C(s.exe && !s.moz && !s.trio && !s.duo && !s.leaf && s.rows==3954 &&
               s.handlers==682 && s.chained==412);
    else if (moz) C(s.moz && !s.trio && !s.duo && !s.leaf && s.rows==2943 &&
               s.handlers==628 && s.chained==395);
    else C(!s.moz && s.trio && !s.duo && !s.leaf && s.rows==1858 && s.handlers==617 && s.chained==390);
    C(!bind(&s,&p,&reg,&guard));
    C(kwin_ff_unwind_arm(&s,v,exe?exe_module:moz?quad_module:trio_module));
    if (exe) {
        C(!kwin_ff_unwind_boundary(&s,0x60012140,BASE+248));
        C(!kwin_ff_unwind_boundary(&s,0x60012190,BASE+248));
        C(kwin_ff_unwind_boundary(&s,0x60012040,BASE+248));
        C(!kwin_ff_unwind_boundary(&s,0x60012040,BASE+248));
    }
    struct regs r=live_args(KU_BACKTRACE,0,4,OUT);
    interrupted=&r;
    write_word(v,r.rsp,in[2].base+0x1809c);
    write_word(v,BASE+40,driver+0xe0);
    C(kwin_ff_unwind_call(&s,&p,&r) && r.rax==1 && read_word(v,OUT)==in[2].base+0x1809c);
    r=live_args(KU_UNWIND,0,0,0);
    write_word(v,r.rsp,in[3].base+0x19ba4);
    write_word(v,BASE+40,driver+0xe1);
    C(!kwin_ff_unwind_call(&s,&p,&r) && !s.terminal);
    if (exe) {
        write_word(v,BASE+40,0x60012191);
        C(!kwin_ff_unwind_call(&s,&p,&r) && !s.terminal);
        write_word(v,BASE+40,0x60012040);
        C(!kwin_ff_unwind_call(&s,&p,&r) && !s.terminal);
        write_word(v,BASE+40,0x60012190);
    } else if (moz) {
        write_word(v,BASE+40,driver+0x131);
        C(!kwin_ff_unwind_call(&s,&p,&r) && !s.terminal);
        write_word(v,BASE+40,driver+0x181);
        C(!kwin_ff_unwind_call(&s,&p,&r) && !s.terminal);
        write_word(v,BASE+40,driver+0x180);
    } else write_word(v,BASE+40,driver+0xe0);
    C(kwin_ff_unwind_call(&s,&p,&r) && s.terminal && r.rip==ABI_RETURN+16);
    interrupted=NULL;
    kwin_process_release(&p);
    kwin_vm_destroy(v);
    if (exe) free(reg.modules[0].image);
    for (u32 j=0;j<reg.order_count;++j) free(reg.modules[2+j].image);
}

static bool subscribe(u32 op,u64 a,u64 b,int shift,u64 *result) {
    const struct regs *saved=interrupted;
    struct regs r=live_args(op,a,b,0);
    r.rsp=BASE-0x8008;
    interrupted=&r;
    u64 pc=op==KU_FILTER?APP+0x3ad19:in[1].base+(op==KU_ADD_VEH?0x27cff:0x27d5d);
    write_word(mirror.process.vm,r.rsp,pc+shift);
    bool ok=kwin_ff_unwind_call(&observed,&mirror.process,&r);
    if (ok) *result=r.rax;
    interrupted=saved;
    return ok;
}
static void registration_cases(void) {
    struct kwin_ff_unwind *s=&observed;
    struct kwin_process *p=&mirror.process;
    kwin_vm *v=p->vm;
    const char *dll="api-ms-win-core-errorhandling-l1-1-1.dll";
    const u64 handler=in[1].base+0x880d0,filter=APP+0x3a7c0;
    const u64 boundary=UINT64_C(0x60012040),root_sp=BASE+248;
    u64 a,b,c,d,e;
    C(kwin_ff_unwind_import(s,dll,"AddVectoredExceptionHandler",0)==kwin_invoke_address(KU_ADD_VEH));
    C(kwin_ff_unwind_import(s,dll,"RemoveVectoredExceptionHandler",0)==kwin_invoke_address(KU_REMOVE_VEH));
    C(kwin_ff_unwind_import(s,"kernel32.dll","SetUnhandledExceptionFilter",0)==kwin_invoke_address(KU_FILTER));
    C(!kwin_ff_unwind_import(s,dll,"SetUnhandledExceptionFilter",0));
    C(!kwin_ff_unwind_import(s,dll,"AddVectoredExceptionHandler",1));
    C(kwin_ff_unwind_import(s,"kernel32.dll","DebugBreak",0)==kwin_invoke_address(KU_BREAK));
    C(!kwin_ff_unwind_import(s,dll,"DebugBreak",0));
    C(!kwin_ff_unwind_op(KU_WER_REMOVE+1));
    C(!kwin_ff_unwind_boundary(s,boundary+1,root_sp));
    C(!kwin_ff_unwind_boundary(s,boundary,root_sp+8));
    C(kwin_ff_unwind_boundary(s,boundary,root_sp));
    C(!kwin_ff_unwind_boundary(s,boundary,root_sp));
    C(kwin_five_classify(&guard,handler)==KWIN_FIVE_CANDIDATE);
    C(kwin_five_classify(&guard,filter)==KWIN_FIVE_CANDIDATE);
    /* Scheduled profile: exact primary only. No guest FX transfer. */
    struct kwin_thread_view primary={.tid=p->tid,.teb=p->layout.teb,
                                    .stack_limit=p->stack_limit,.stack_top=p->stack_top};
    C(!p->active && !s->filter);
    p->active=&primary;
    C(subscribe(KU_FILTER,filter,0,0,&a) && !a && s->filter==filter);
    C(!subscribe(KU_FILTER,filter+1,0,0,&a) && s->filter==filter);
    C(!subscribe(KU_FILTER,0,0,1,&a) && s->filter==filter);
    C(!subscribe(KU_ADD_VEH,1,handler,0,&a) && !s->nvec);
    ++primary.tid;
    C(!subscribe(KU_FILTER,0,0,0,&a) && s->filter==filter);
    --primary.tid;
    ++primary.teb;
    C(!subscribe(KU_FILTER,0,0,0,&a) && s->filter==filter);
    --primary.teb;
    --primary.stack_top;
    C(!subscribe(KU_FILTER,0,0,0,&a) && s->filter==filter);
    ++primary.stack_top;
    ++primary.stack_limit;
    C(!subscribe(KU_FILTER,0,0,0,&a) && s->filter==filter);
    --primary.stack_limit;
    C(subscribe(KU_FILTER,0,0,0,&a) && a==filter && !s->filter);
    p->active=NULL;
    C(!subscribe(KU_ADD_VEH,1,handler,1,&a));
    C(!subscribe(KU_ADD_VEH,1,handler+1,0,&a));
    C(!subscribe(KU_ADD_VEH,1,ABI_BASE+0x1a920,0,&a));
    C(!subscribe(KU_ADD_VEH,1,0,0,&a));
    C(!subscribe(KU_FILTER,filter,0,-1,&a));
    C(!subscribe(KU_FILTER,APP,0,0,&a));
    C(!s->nvec && !s->filter);
    C(subscribe(KU_FILTER,filter,0,0,&d) && !d);
    C(subscribe(KU_FILTER,handler,0,0,&d) && d==filter);
    C(subscribe(KU_FILTER,0,0,0,&d) && d==handler && !s->filter);
    C(subscribe(KU_FILTER,filter,0,0,&d) && !d);
    u64 ids[KU_VECTORS];
    for (u32 i=0;i<KU_VECTORS;++i) C(subscribe(KU_ADD_VEH,0,handler,0,ids+i) && ids[i]);
    C(subscribe(KU_ADD_VEH,0,handler,0,&a) && !a);
    for (u32 i=0;i<KU_VECTORS;++i) {
        C(subscribe(KU_REMOVE_VEH,ids[i],0,0,&d) && d==1);
        C(subscribe(KU_REMOVE_VEH,ids[i],0,0,&d) && !d);
    }
    C(subscribe(KU_ADD_VEH,0,handler,0,&a) && a!=ids[0]);
    C(subscribe(KU_ADD_VEH,0,filter,0,&b) && b!=a);
    C(subscribe(KU_ADD_VEH,1,handler,0,&c) && c!=a && c!=b);
    C(s->nvec==3 && s->vectors[0].token==c && s->vectors[1].token==a && s->vectors[2].token==b);
    struct regs r;
    interrupted=&r;
    static const u32 debug_pc[]={0x4290,0x23834,0x5653e};
    for (u32 i=0;i<ARRAY_LEN(debug_pc);++i) {
        r=live_args(KU_BREAK,0xbaad,0xffff,31);
        write_word(v,r.rsp,APP+debug_pc[i]+1);
        C(!kwin_ff_unwind_call(s,p,&r));
        write_word(v,r.rsp,APP+debug_pc[i]);
        C(kwin_ff_unwind_call(s,p,&r) && r.rip==handler && s->event.breakpoint);
        u64 bp=read_word(v,r.rcx);
        C(read_word(v,bp)==0x80000003u && !read_word(v,bp+24) &&
          read_word(v,bp+16)==kwin_invoke_address(KU_BREAK)+5);
        callback_return(&r,UINT32_MAX);
        C(kwin_ff_unwind_call(s,p,&r) && r.rip==APP+debug_pc[i] && !s->event.awaiting);
    }
    r=live_args(KU_RAISE,0xdead,0,0);
    interrupted=&r;
    write_word(v,r.rsp,ABI_BASE+0x341e);
    write_word(v,BASE+200,APP+0x3aeb9);
    write_word(v,root_sp,boundary);
    C(kwin_ff_unwind_call(s,p,&r) && r.rip==handler && s->event.phase==KU_VECTOR_PHASE);
    C(s->event.awaiting && s->event.cursor==1 && read_word(v,r.rsp)==ABI_RETURN);
    u64 rec=read_word(v,r.rcx),ctx=read_word(v,r.rcx+8);
    C(!(ctx&15) && read_word(v,rec)==0xdead && read_word(v,ctx+0xf8)==ABI_BASE+0x341e);
    struct regs bad=r;
    callback_return(&bad,1);
    C(!kwin_ff_unwind_call(s,p,&bad));
    /* Interim removal skips a pending callback; a fresh installation is
     * only observed when a subsequent exception begins. */
    C(subscribe(KU_REMOVE_VEH,a,0,0,&d) && d==1);
    C(subscribe(KU_ADD_VEH,1,handler,0,&e) && e!=a);
    callback_return(&r,0);
    observer_active=false;
    C(!kwin_ff_unwind_call(s,p,&r));
    observer_active=true;
    C(kwin_ff_unwind_call(s,p,&r) && r.rip==filter && s->event.cursor==3);
    ctx=read_word(v,r.rcx+8);
    callback_return(&r,UINT32_MAX);
    write_word(v,ctx+0xf8,APP+0x3aeb9);
    C(!kwin_ff_unwind_call(s,p,&r));
    write_word(v,ctx+0xf8,ABI_BASE+0x341e);
    C(kwin_ff_unwind_call(s,p,&r) && r.rip==ABI_BASE+0x341e && r.rsp==BASE && !s->event.awaiting);
    C(subscribe(KU_REMOVE_VEH,b,0,0,&d) && d==1);
    C(subscribe(KU_REMOVE_VEH,c,0,0,&d) && d==1);
    C(subscribe(KU_REMOVE_VEH,e,0,0,&d) && d==1 && !s->nvec);
    for (u32 i=0;i<2;++i) {
        r=live_args(KU_RAISE,0xafe1,0,0);
        C(kwin_ff_unwind_call(s,p,&r) && r.rip==ABI_BASE+0x1a920 && s->event.phase==KU_FRAME_PHASE);
        callback_return(&r,1);
        write_word(v,root_sp,boundary+1);
        C(!kwin_ff_unwind_call(s,p,&r));
        write_word(v,root_sp,boundary);
        C(kwin_ff_unwind_call(s,p,&r) && r.rip==filter && s->event.phase==KU_TOP_PHASE);
        C(read_word(v,read_word(v,r.rcx))==0xafe1);
        callback_return(&r,i?1:UINT32_MAX);
        C(kwin_ff_unwind_call(s,p,&r) && !s->event.awaiting);
        if (!i) C(r.rip==ABI_BASE+0x341e && !s->terminal);
        else C(r.rip==ABI_RETURN+16 && s->terminal && s->status==0xafe1);
    }
    interrupted=NULL;
}

static bool report_op(bool add,u64 path,u64 context,int shift,u64 *result) {
    const struct regs *saved=interrupted;
    struct regs r=live_args(add?KU_WER_ADD:KU_WER_REMOVE,path,context,0);
    r.rsp=BASE-0x8008;
    interrupted=&r;
    write_word(mirror.process.vm,r.rsp,in[1].base+(add?0x26145:0x261c1)+shift);
    bool ok=kwin_ff_unwind_call(&observed,&mirror.process,&r);
    if (ok) *result=r.rax;
    interrupted=saved;
    return ok;
}
static void wer_cases(void) {
    struct kwin_ff_unwind *s=&observed;
    const u64 path=in[1].base+0xb1180;
    kwin_vm *v=mirror.process.vm;
    u8 identity[]={
        0xdb,0xe6,0x8a,0xa1,0x3d,0xaa,0xd4,0x72,0xf2,0x94,0x62,0xbb,0x69,0xf3,0x29,0x70,
        0xae,0xbe,0x57,0x13,0xbb,0x83,0x04,0xb7,0x4c,0x5b,0x6e,0x26,0x34,0xa3,0xf3,0xc1
    };
    const char name[]="C:\\Mozilla\\mozwer.dll";
    u16 guest[sizeof name];
    for (u32 j=0;j<sizeof name;++j) guest[j]=(u16)name[j];
    C(kwin_vm_write(v,path,guest,sizeof guest));
    C(kwin_ff_unwind_import(s,"kernel32.dll","WerRegisterRuntimeExceptionModule",0)
        ==kwin_invoke_address(KU_WER_ADD));
    C(kwin_ff_unwind_import(s,"kernel32.dll","WerUnregisterRuntimeExceptionModule",0)
        ==kwin_invoke_address(KU_WER_REMOVE));
    C(!kwin_ff_unwind_import(s,"ntdll.dll","WerRegisterRuntimeExceptionModule",0));
    u64 hr;
    C(!report_op(true,path,0,1,&hr));
    C(report_op(true,path,0,0,&hr) && hr==0x8007139f);
    C(report_op(false,path,0,0,&hr) && hr==0x80070490);
    identity[31]^=1;
    C(!kwin_ff_unwind_wer(s,identity));
    identity[31]^=1;
    C(kwin_ff_unwind_wer(s,identity));
    C(!kwin_ff_unwind_wer(s,identity));
    C(report_op(true,0,0,0,&hr) && hr==0x80070057);
    C(!report_op(true,UINT64_MAX,0,0,&hr));
    C(report_op(true,path+2,0,0,&hr) && hr==0x80070005);
    C(report_op(true,path,0,0,&hr) && !hr && s->wer.count==1);
    C(report_op(true,path,0,0,&hr) && !hr && s->wer.count==1);
    for (u32 j=1;j<KU_WER_LIMIT;++j) C(report_op(true,path,j,0,&hr) && !hr);
    C(report_op(true,path,KU_WER_LIMIT,0,&hr) && hr==0x8007007a);
    C(report_op(false,path,KU_WER_LIMIT,0,&hr) && hr==0x80070490);
    for (u32 j=0;j<KU_WER_LIMIT;++j) C(report_op(false,path,j,0,&hr) && !hr);
    C(!s->wer.count && !s->wer.pending);
    C(report_op(true,path,UINT64_MAX,0,&hr) && !hr);
    C(s->wer.count==1 && s->wer.contexts[0]==UINT64_MAX);
}

int main(int argc,char **argv) {
    if (argc!=6) return 2;
    setup(argv+1);
    rows();
    negative();
    virtual_cases();
    capture_cases();
    for (u32 j=0;j<3;++j) leaf_case(j);
    open_mirror();
    backtrace_cases();
    wer_cases();
    registration_cases();
    C(observed.wer.pending && observed.wer.status==0xafe1);
    close_mirror();
    runtime_cases(false,false);
    runtime_cases(true,false);
    runtime_cases(true,true);
    kwin_ff_order_close(&order);
    kwin_vm_destroy(vm);
    C(!live);
    for (u32 i=0;i<KU_IMAGES;++i) {
        free((void *)in[i].image);
        memset(copies[i].image,0,copies[i].bytes);
        free(copies[i].image);
    }
    printf("firefox unwind: %u checks, 3954 static rows, 412 chains, 682 handlers, 1 leaf table, no PE execution\n",tests);
    return 0;
}
