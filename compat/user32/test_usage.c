/* Gate, clock and allocator are host models. The protected VM, startup, ABI and
 * provider paths are real KamenOS. No browser code is entered here. */
#include "kwin_usage.h"
#include "kwin_time.h"
#include "kwin_enter.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"usage.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define OUT (LOW+PG-7)
#define RET (LOW+PG*3-2)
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
void panic(const char *fmt,...) { (void)fmt; abort(); }
struct scenario { struct kwin_process p; struct kwin_usage s; };
static struct scenario a,b;
static const struct pair { const char *dll,*name; u32 op; } pairs[]={
#include <rows.inc>
};
static void setup(struct scenario *t,u32 pid) {
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_usage_enable(&t->s,vm));
    C(kwin_invoke_map(vm) && kwin_usage_enable(&t->s,vm));
    C(!kwin_usage_enable(&t->s,vm));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path="C:\\KamenOS\\Lifecycle.exe",.directory="C:\\KamenOS"
    };
    C(kwin_process_map(&t->p,vm,&req));
    C(kwin_vm_sections_reserve(vm));
    C(kwin_vm_seal(vm) && kwin_process_ready(&t->p));
    C(!kwin_usage_enable(&(struct kwin_usage){0},vm));
}
static void release(struct scenario *t) {
    kwin_vm *vm=t->p.vm;
    kwin_usage_release(&t->s);
    C(!kwin_usage_import(&t->s,"kernel32.dll","GetProcessTimes",0));
    kwin_process_release(&t->p);
    kwin_vm_destroy(vm);
}
#define OP KUS_GetProcessTimes
#define BIRTH UINT64_C(133726567890123400)
#define SELF UINT64_MAX
static u64 ticks;
static const struct regs *current;
static const struct kwin_usage *owner;
static bool no_clock;
u64 time_us(void) { return ticks; }
bool kwin_time_filetime_utc(u64 *out) { if (no_clock) return false; *out=BIRTH; return true; }
bool kwin_enter_usage_current(const struct regs *r,const struct kwin_usage *s) {
    return current==r && owner==s && r->cs==0x23 && r->ss==0x1b && r->vec==0x80 && !r->err;
}
static struct regs frame(void) {
    u64 d=OUT+24;
    C(kwin_vm_write(a.p.vm,TOP-16,&d,8));
    return (struct regs){.cs=0x23,.ss=0x1b,.vec=0x80,.rax=OP,.rcx=SELF,.rdx=OUT,
        .r8=OUT+8,.r9=OUT+16,.rsp=TOP-56,.rip=kwin_invoke_address(OP)+7};
}
static u64 read64(u64 address) {
    u64 v;
    C(kwin_vm_read(a.p.vm,&v,address,sizeof v));
    return v;
}
static void put64(u64 address,u64 v) {
    C(kwin_vm_write(a.p.vm,address,&v,sizeof v));
}
static void reject(struct regs r) {
    current=&r;
    C(!kwin_usage_call(&a.s,&a.p,&r,0));
    current=NULL;
}
static void issue(struct regs r,u32 auth,u32 error) {
    C(kwin_process_write_error(&a.p,0x776655));
    current=&r;
    C(kwin_usage_call(&a.s,&a.p,&r,auth));
    current=NULL;
    u32 e;
    C(kwin_process_read_error(&a.p,&e) && e==(error?error:0x776655));
    C(r.rax==(error?0:1));
}
static void guards(void) {
    struct regs r=frame();
    current=NULL;
    C(!kwin_usage_call(&a.s,&a.p,&r,0));
    current=&r;
    struct regs duplicate=r;
    C(!kwin_usage_call(&a.s,&a.p,&duplicate,0));
    C(!kwin_usage_call(&a.s,&b.p,&r,0));
    C(!kwin_usage_call(&b.s,&a.p,&r,0));
    owner=&b.s; reject(r); owner=&a.s;
    a.s.teb++; reject(r); a.s.teb--;
    struct kwin_thread_view other={a.p.layout.teb,LOW,TOP,a.p.tid+1};
    a.p.active=&other; reject(r); a.p.active=NULL;
    r=frame(); r.cs=8; reject(r);
    r=frame(); r.ss=0x23; reject(r);
    r=frame(); r.vec=1; reject(r);
    r=frame(); r.err=1; reject(r);
    r=frame(); r.rip++; reject(r);
    r=frame(); r.rax+=UINT64_C(1)<<32; reject(r);
    r=frame(); r.rsp++; reject(r);
    r=frame(); r.rsp=TOP-40; reject(r);
    r=frame(); r.rsp=APP+8; reject(r);
    r=frame(); r.rsp=UINT64_MAX-7; reject(r);
}
static void buffers(void) {
    const u64 tag=UINT64_C(0xff00cc2255324321);
    for (u32 j=0;j<4;j++) put64(OUT+8*j,tag+j);
    struct regs r=frame();
    r.rcx=0; issue(r,6,6);
    r.rcx=0x1234; issue(r,5,5);
    for (u32 j=0;j<4;j++) {
        const u64 bad[]={0,APP,APP+PG,TOP-7,UINT64_MAX-2,LOW-1,KWIN_THUNK_VA};
        for (u32 k=0;k<ARRAY_LEN(bad);k++) {
            r=frame();
            if (!j) r.rdx=bad[k];
            if (j==1) r.r8=bad[k];
            if (j==2) r.r9=bad[k];
            if (j==3) put64(r.rsp+40,bad[k]);
            issue(r,0,998);
        }
    }
    for (u32 j=0;j<24;j++) {
        r=frame(); put64(r.rsp+40,OUT+j); issue(r,0,87);
    }
    for (u32 j=0;j<4;j++) C(read64(OUT+8*j)==tag+j);
    C(kwin_vm_section_init(a.p.vm,1,1,true));
    C(kwin_vm_section_bind(a.p.vm,0,1,0,1,RW) && kwin_vm_section_bind(a.p.vm,1,1,0,1,RW));
    const u64 rootva=KWIN_VM_SEC_BASE,alias=rootva+KWIN_VM_SEC_BYTES;
    put64(rootva,tag);
    r=frame(); r.rdx=rootva; put64(r.rsp+40,alias+1); issue(r,0,87);
    C(read64(rootva)==tag);
    C(kwin_vm_section_unbind(a.p.vm,0) && kwin_vm_section_unbind(a.p.vm,1));
}
static void clocks(void) {
    const u64 bank=kwin_vm_cr3(a.p.vm),teb=a.p.layout.teb;
    C(!kwin_usage_admits(NULL,bank,teb));
    C(!kwin_usage_admits(&a.s,0,teb));
    C(!kwin_usage_admits(&a.s,bank,0));
    C(!kwin_usage_admits(&a.s,kwin_vm_cr3(b.p.vm),teb));
    C(!kwin_usage_admits(&a.s,bank,APP+PG));
    C(kwin_usage_admits(&a.s,bank,teb));
    owner=&a.s; a.s.teb=teb;
    reject(frame());
    ticks=1000; kwin_usage_transition(&a.s,KUS_USER); reject(frame());
    C(!kwin_usage_admits(&a.s,bank,teb));
    ticks=1110; kwin_usage_transition(&a.s,KUS_KERNEL);
    kwin_usage_release(&a.s); C(a.s.owner==a.p.vm);
    guards(); buffers();
    ticks=1119; issue(frame(),0,0);
    C(read64(OUT)==BIRTH && !read64(OUT+8) && read64(OUT+16)==90 && read64(OUT+24)==1100);
    ticks=1120; kwin_usage_transition(&a.s,KUS_WAIT); reject(frame());
    ticks=5001120; kwin_usage_transition(&a.s,KUS_KERNEL);
    ticks=5001123; kwin_usage_transition(&a.s,KUS_USER);
    ticks=5001129; kwin_usage_transition(&a.s,KUS_KERNEL);
    ticks=5001131; kwin_usage_transition(&a.s,KUS_STOPPED);
    C(a.s.user_us==116 && a.s.kernel_us==15 && !a.s.fault);
    C(!kwin_usage_admits(&a.s,bank,LOW) && kwin_usage_admits(&a.s,bank,teb));
    ticks=7000000; kwin_usage_transition(&a.s,KUS_USER);
    ticks+=13; kwin_usage_transition(&a.s,KUS_KERNEL);
    ticks+=6; issue(frame(),0,0);
    C(read64(OUT)==BIRTH && !read64(OUT+8) && read64(OUT+16)==210 && read64(OUT+24)==1290);
    C(!b.s.user_us && !b.s.kernel_us && !b.s.teb);
    const struct kwin_usage saved=a.s;
    a.s.kernel_us=UINT64_MAX/10; ticks++; reject(frame()); C(a.s.fault);
    a.s=saved;
    a.s.kernel_us=UINT64_MAX; reject(frame()); C(a.s.fault);
    a.s=saved; ticks-=2; reject(frame()); C(a.s.fault);
    kwin_usage_transition(&a.s,KUS_STOPPED);
    C(!kwin_usage_admits(&a.s,bank,teb));
    owner=NULL;
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *wrong=kwin_vm_create();
    C(wrong && kwin_vm_map(wrong,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_usage_enable(&a.s,wrong));
    kwin_vm_destroy(wrong);
    wrong=kwin_vm_create();
    C(wrong && kwin_invoke_map(wrong));
    no_clock=true; C(!kwin_usage_enable(&a.s,wrong)); no_clock=false;
    kwin_vm_destroy(wrong);
    setup(&a,100); setup(&b,200);
    u32 matched=0;
    for (u32 j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair x=pairs[j];
        const u64 va=kwin_usage_import(&a.s,x.dll,x.name,0);
        C(va==(x.op?kwin_invoke_address(x.op):0));
        if (va) matched++;
        C(!kwin_usage_import(&a.s,"user32.dll",x.name,0));
        C(!kwin_usage_import(&a.s,x.dll,x.name,1));
    }
    C(matched==1 && !kwin_usage_op(UINT64_C(0x1000002f2)));
    C(kwin_usage_import(&a.s,"kernel32.dll","GetProcessTimes",0)==kwin_invoke_address(OP));
    C(!kwin_usage_import(&a.s,"kernel32.dll","GetThreadTimes",0));
    clocks();
    release(&b); release(&a);
    C(!a.s.owner && !b.s.owner && !live);
    printf("Usage PASS: %u assertions, 1 ordinary match across %zu slots\n",tests,(size_t)ARRAY_LEN(pairs));
    return 0;
}
