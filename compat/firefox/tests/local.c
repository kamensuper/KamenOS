/* Win64 ABI tests for two simultaneous unsigned scratch process contexts.
 * Uses real kernel code and VM page ownership; there is no PE execution. */
#include "compat/firefox/kwin_ff_local.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define OUT (LOW+PG-2)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
static unsigned tests,live;
static _Alignas(4096) u64 root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); C(p); ++live; return p; }
void kfree(void *p) { C(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; C(false); }
/* Approved destinations are inert RX mappings; no executable PE was run.
 * Test the actual registered handlers and their Win64 callback continuations. */
#define FN (APP+PG+32)
#define BACK (APP+PG+128)
#define KEY (LOW+512)
#define VALUE (LOW+520)
#define STACK (TOP-104)
#define ONE(id,x) call(KFLO_##id,x,0,0,0,STACK).rax
#define TWO(id,x,y) call(KFLO_##id,x,y,0,0,STACK).rax
static struct kwin_ff_local s;
static struct kwin_process p;
static kwin_vm *vm;
static const struct pair { const char *dll,*name; u32 op,image; } pairs[]={
#include "local_rows.inc"
};
static u64 get(u64 a) { u64 x; C(kwin_vm_read(vm,&x,a,8)); return x; }
static void put(u64 a,u64 x) { C(kwin_vm_write(vm,a,&x,8)); }
static u32 last(void) { u32 v; C(kwin_process_read_error(&p,&v)); return v; }
static bool allow;
static bool guard(void *ctx,const kwin_vm *owner,u64 dest) {
    C(ctx==&p && owner==vm && p.vm==vm);
    return allow && dest==FN;
}
static void setup(bool guarded) {
    C(!live);
    vm=kwin_vm_create();
    C(vm && !kwin_ff_local_enable(&s,vm));
    C(kwin_invoke_map(vm) && kwin_ff_local_enable(&s,vm));
    C(!kwin_ff_local_enable(&s,vm));
    C(kwin_vm_check(vm,KWIN_LOCAL_RETURN,12,RX));
    C(!kwin_vm_check(vm,KWIN_LOCAL_RETURN,1,KWIN_VM_W));
    C(!kwin_ff_local_guard(&s,&p,guard));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    C(kwin_vm_sections_reserve(vm));
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=201,.tid=202,
        .image_path="C:\\Mozilla\\firefox.exe",.directory="C:\\Mozilla"
    };
    C(kwin_process_map(&p,vm,&req));
    C(kwin_vm_seal(vm) && kwin_process_ready(&p));
    C(kwin_ff_local_drained(&s));
    C(!kwin_ff_local_guard(&s,NULL,guard));
    if (guarded) {
        C(kwin_ff_local_guard(&s,&p,guard));
        C(!kwin_ff_local_guard(&s,&p,guard));
    }
    allow=true;
}
static void close_vm(void) {
    kwin_ff_local_release(&s);
    C(!s.owner && !s.bank && !s.policy && !s.approved);
    C(!kwin_ff_local_import(&s,"kernel32.dll","FlsGetValue",0));
    kwin_process_release(&p);
    kwin_vm_destroy(vm);
    C(!live);
}
static struct regs frame(u64 op,u64 a,u64 b,u64 c,u64 d,u64 sp) {
    put(sp,BACK);
    return (struct regs){.rax=op,.rcx=a,.rdx=b,.r8=c,.r9=d,
                         .rbx=64,.rdi=123,.rsi=456,.rbp=7,
                         .r12=8,.r13=9,.r14=10,.r15=11,
                         .rip=kwin_invoke_address((u32)op)+7,.rsp=sp,.cs=0x23};
}
static struct regs call(u64 op,u64 a,u64 b,u64 c,u64 d,u64 sp) {
    struct regs r=frame(op,a,b,c,d,sp);
    C(kwin_ff_local_call(&s,&p,&r));
    return r;
}
static struct regs returned(struct regs r,u32 result) {
    C(r.rip==FN && get(r.rsp)==KWIN_LOCAL_RETURN && (r.rsp&15)==8);
    r.rax=KFLO_RETURN;
    r.rip=KWIN_LOCAL_RETURN+10;
    r.rsp+=8;
    r.r10=result;
    return r;
}
static void names(void) {
    unsigned hits[5]={0};
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair *f=&pairs[i];
        u64 va=kwin_ff_local_import(&s,f->dll,f->name,0);
        C(va==kwin_invoke_address(f->op));
        C(!kwin_ff_local_import(&s,f->dll,f->name,1));
        if (va) { C(kwin_ff_local_op(f->op) && f->op!=KFLO_RETURN); ++hits[f->image]; }
    }
    C(hits[0]==3 && hits[1]==1 && hits[2]==1 && hits[3]==4 && hits[4]==4);
    C(kwin_ff_local_op(KFLO_RETURN) && !kwin_ff_local_op(KFLO_RETURN+1));
    C(!kwin_ff_local_import(&s,"kernel32.dll","RtlRunOnceInitialize",0));
    C(!kwin_ff_local_import(&s,"kernel32.dll","KFLO_RETURN",0));
    C(!kwin_ff_local_import(&s,"ntdll.dll","FlsAlloc",0));
}
static void gates(void) {
    struct regs f=frame(KFLO_FlsAlloc,FN,0,0,0,STACK);
    C(!kwin_ff_local_call(&s,&p,&f)); /* no guard */
    C(!kwin_ff_local_guard(&s,&p,guard)); /* no late authority */
    close_vm(); setup(true);
    struct regs r=f;
    r.rip++; C(!kwin_ff_local_call(&s,&p,&r));
    r=f; r.cs=8; C(!kwin_ff_local_call(&s,&p,&r));
    r=f; r.rax|=UINT64_C(1)<<32; C(!kwin_ff_local_call(&s,&p,&r));
    r=f; r.rsp--; C(!kwin_ff_local_call(&s,&p,&r));
    r=f; r.rcx=LOW; C(!kwin_ff_local_call(&s,&p,&r));
    r=f; r.rcx=APP; C(!kwin_ff_local_call(&s,&p,&r));
    r=f; r.rcx=FN+1; C(!kwin_ff_local_call(&s,&p,&r));
    r=f; r.rcx=KWIN_LOCAL_RETURN; C(!kwin_ff_local_call(&s,&p,&r));
    r=f; r.rcx=kwin_invoke_address(KFLO_FlsFree); C(!kwin_ff_local_call(&s,&p,&r));
    r=f; r.rax=KFLO_RETURN; r.rip=KWIN_LOCAL_RETURN+10; C(!kwin_ff_local_call(&s,&p,&r));
    struct kwin_process foreign=p;
    C(!kwin_ff_local_call(&s,&foreign,&f));
}
static void fibers(void) {
    C(ONE(FlsAlloc,0)==1 && ONE(FlsAlloc,FN)==2);
    C(!ONE(FlsGetValue,0) && last()==87);
    C(!ONE(FlsGetValue,1) && !last());
    C(TWO(FlsSetValue,1,UINT64_MAX) && ONE(FlsGetValue,1)==UINT64_MAX);
    C(TWO(FlsSetValue,2,123) && !kwin_ff_local_drained(&s));
    const struct kwin_thread_view worker={.teb=LOW+4*PG,.tid=203,
                                         .stack_limit=LOW+8*PG,.stack_top=TOP};
    p.active=&worker;
    C(!ONE(FlsGetValue,1) && !ONE(FlsGetValue,2) && !last());
    C(TWO(FlsSetValue,2,456) && ONE(FlsGetValue,2)==456);
    C(!ONE(FlsGetValue,3) && last()==87);
    p.active=NULL;
    C(ONE(FlsGetValue,2)==123 && ONE(FlsGetValue,1)==UINT64_MAX);
    C(ONE(FlsFree,1) && ONE(FlsAlloc,0)==1 && !ONE(FlsGetValue,1));
    struct regs f=call(KFLO_FlsFree,2,0,0,0,STACK);
    C(f.rcx==123 && f.rsp==STACK-48 && kwin_ff_local_pending(&s));
    struct regs r=returned(f,987);
    struct regs bad=r;
    bad.rip++; C(!kwin_ff_local_call(&s,&p,&bad));
    bad=r; bad.rsp-=16; C(!kwin_ff_local_call(&s,&p,&bad));
    bad=r; bad.r15++; C(!kwin_ff_local_call(&s,&p,&bad));
    bad=r; bad.rax=KFLO_RETURN; bad.rip=kwin_invoke_address(KFLO_RETURN)+7;
    C(!kwin_ff_local_call(&s,&p,&bad));
    bad=r; bad.r10=UINT64_MAX; C(!kwin_ff_local_call(&s,&p,&bad));
    put(STACK,0); C(!kwin_ff_local_call(&s,&p,&r)); put(STACK,BACK);
    put(STACK-48,0); C(!kwin_ff_local_call(&s,&p,&r)); put(STACK-48,KWIN_LOCAL_RETURN);
    p.active=&worker; C(!kwin_ff_local_call(&s,&p,&r)); p.active=NULL;
    allow=false; C(!kwin_ff_local_call(&s,&p,&r)); allow=true;
    C(!call(KFLO_FlsFree,2,0,0,0,STACK-128).rax && last()==87);
    C(kwin_ff_local_call(&s,&p,&r) && r.rcx==456 && r.rip==FN);
    r=returned(r,0);
    C(kwin_ff_local_call(&s,&p,&r) && r.rax==1 && r.rsp==STACK &&
      r.rip==kwin_invoke_address(KFLO_FlsFree)+7 && kwin_ff_local_drained(&s));
    C(!ONE(FlsFree,2) && last()==87);
    C(ONE(FlsAlloc,FN)==2 && ONE(FlsFree,2) && !kwin_ff_local_pending(&s));
    for (u32 j=2;j<KWIN_LOCAL_FLS;j++) C(ONE(FlsAlloc,0)==j);
    C(ONE(FlsAlloc,0)==UINT32_MAX && last()==259);
    for (u32 j=1;j<KWIN_LOCAL_FLS;j++) C(ONE(FlsFree,j));
}
static void runonce(void) {
    put(KEY,0xdead);
    C(!ONE(RtlRunOnceInitialize,KEY) && !get(KEY));
    struct regs f=frame(KFLO_InitOnceExecuteOnce,KEY,FN,0x1234,KEY,STACK);
    C(!kwin_ff_local_call(&s,&p,&f)); /* output aliases state */
    f.r9=APP; C(!kwin_ff_local_call(&s,&p,&f));
    f.r9=VALUE; f.rcx=KEY+1; C(!kwin_ff_local_call(&s,&p,&f));
    f.rcx=KEY; f.rdx=FN+1; C(!kwin_ff_local_call(&s,&p,&f));
    C(!get(KEY));
    f=call(KFLO_InitOnceExecuteOnce,KEY,FN,0x1234,VALUE,STACK);
    C(f.rip==FN && f.rcx==KEY && f.rdx==0x1234 && f.r8==VALUE && get(KEY)==1);
    struct regs nested=frame(KFLO_InitOnceExecuteOnce,KEY,FN,0,0,STACK-128);
    C(!kwin_ff_local_call(&s,&p,&nested));
    nested=call(KFLO_RtlRunOnceExecuteOnce,KEY+32,FN,78,0,STACK-128);
    C(nested.rcx==KEY+32 && nested.rdx==78 && !nested.r8);
    struct regs bad=returned(f,1);
    C(!kwin_ff_local_call(&s,&p,&bad));
    nested=returned(nested,1);
    C(kwin_ff_local_call(&s,&p,&nested) && !nested.rax && get(KEY+32)==2);
    C(kwin_process_write_error(&p,334));
    struct regs r=returned(f,0);
    C(kwin_ff_local_call(&s,&p,&r) && !r.rax && !get(KEY) && last()==334);
    f=call(KFLO_RtlRunOnceExecuteOnce,KEY,FN,99,VALUE,STACK);
    C(f.rcx==KEY && f.rdx==99 && f.r8==VALUE && get(KEY)==1);
    put(VALUE,0x4560);
    r=returned(f,1);
    C(kwin_ff_local_call(&s,&p,&r) && !r.rax && get(KEY)==0x4562);
    put(VALUE,0);
    C(call(KFLO_InitOnceExecuteOnce,KEY,FN,0,VALUE,STACK).rax==1 && get(VALUE)==0x4560);
    C(!kwin_ff_local_pending(&s));
    put(KEY,4);
    r=frame(KFLO_InitOnceExecuteOnce,KEY,FN,0,VALUE,STACK);
    C(!kwin_ff_local_call(&s,&p,&r));
    C(!ONE(RtlRunOnceInitialize,KEY) && !get(KEY));
    f=call(KFLO_RtlRunOnceExecuteOnce,KEY,FN,0,0,STACK);
    r=returned(f,0);
    C(kwin_ff_local_call(&s,&p,&r) && r.rax==0xc0000001u && !get(KEY));
    f=call(KFLO_InitOnceExecuteOnce,KEY,FN,0,VALUE,STACK);
    put(VALUE,3); r=returned(f,1);
    C(!kwin_ff_local_call(&s,&p,&r) && kwin_ff_local_pending(&s));
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    setup(false); names(); gates(); fibers(); runonce(); close_vm();
    printf("FLS / InitOnce: %u checks, 13/806 verified slots; inert guarded callback frames, no PE execution.\n",tests);
}
