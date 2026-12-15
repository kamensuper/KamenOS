/* Allocator is a host model. The protected VM, startup, ABI and
 * provider paths are real KamenOS. No browser code is entered here. */
#include "kwin_diagnostics.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"diagnostics.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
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
struct scenario { struct kwin_process p; struct kwin_diagnostics s; };
static struct scenario a,b;
static const struct pair { const char *dll,*name; u32 op; } pairs[]={
#include <rows.inc>
};
static void setup(struct scenario *t,u32 pid) {
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_diagnostics_enable(&t->s,vm));
    C(kwin_invoke_map(vm) && kwin_diagnostics_enable(&t->s,vm));
    C(!kwin_diagnostics_enable(&t->s,vm));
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
    C(!kwin_diagnostics_enable(&(struct kwin_diagnostics){0},vm));
}
static void release(struct scenario *t) {
    kwin_vm *vm=t->p.vm;
    kwin_diagnostics_release(&t->s);
    C(!kwin_diagnostics_import(&t->s,"kernel32.dll","IsDebuggerPresent",0));
    kwin_process_release(&t->p);
    kwin_vm_destroy(vm);
}
#define QUERY KDIAG_IsDebuggerPresent
#define SEND KDIAG_OutputDebugStringA
static struct regs frame(u32 op,u64 ptr) {
    return (struct regs){.cs=0x23,.ss=0x1b,.vec=0x80,.rax=op,.rcx=ptr,.rsp=TOP-56,
                         .rip=kwin_invoke_address(op)+7};
}
static void reject(struct regs r) {
    C(!kwin_diagnostics_call(&a.s,&a.p,&r));
}
static u64 issue(u32 op,u64 ptr) {
    struct regs r=frame(op,ptr);
    C(kwin_process_write_error(&a.p,0x776655));
    C(kwin_diagnostics_call(&a.s,&a.p,&r));
    u32 e;
    C(kwin_process_read_error(&a.p,&e) && e==0x776655);
    return r.rax;
}
static void guards(void) {
    struct regs r=frame(QUERY,0);
    C(!kwin_diagnostics_call(&a.s,&b.p,&r));
    C(!kwin_diagnostics_call(&b.s,&a.p,&r));
    C(!kwin_diagnostics_call(NULL,&a.p,&r));
    C(!kwin_diagnostics_call(&a.s,NULL,&r));
    C(!kwin_diagnostics_call(&a.s,&a.p,NULL));
    C(!kwin_diagnostics_call(&(struct kwin_diagnostics){0},&a.p,&r));
    r=frame(QUERY,0); r.cs=8; reject(r);
    r=frame(QUERY,0); r.rip++; reject(r);
    r=frame(SEND,OUT); r.rip=kwin_invoke_address(QUERY)+7; reject(r);
    r=frame(QUERY,0); r.rax+=UINT64_C(1)<<32; reject(r);
    r=frame(QUERY,0); r.rsp++; reject(r);
    r=frame(QUERY,0); r.rsp=TOP-24; reject(r);
    r=frame(QUERY,0); r.rsp=APP+8; reject(r);
    r=frame(QUERY,0); r.rsp=UINT64_MAX-7; reject(r);
    reject(frame(0x2f2,0));
    const u64 peb=a.p.layout.peb;
    a.p.layout.peb=a.p.layout.teb-1; reject(frame(QUERY,0));
    a.p.layout.peb=KWIN_VM_END; reject(frame(QUERY,0));
    a.p.layout.peb=a.p.layout.teb+a.p.layout.bytes; reject(frame(QUERY,0));
    a.p.layout.peb=peb;
}
static void strings(void) {
    C(!issue(QUERY,0));
    static const char message[]="local only: %x %s %n\n";
    C(kwin_vm_write(a.p.vm,OUT,message,sizeof message));
    C(!issue(SEND,OUT));
    char got[sizeof message];
    C(kwin_vm_read(a.p.vm,got,OUT,sizeof got) && !memcmp(got,message,sizeof got));
    C(!issue(SEND,OUT+sizeof message-1));
    C(!issue(SEND,APP+PG-1));
    C(!issue(SEND,APP+2*PG-1));
    const u64 bad[]={0,LOW-1,TOP,APP+2*PG,UINT64_MAX,KWIN_VM_END};
    for (u32 j=0;j<ARRAY_LEN(bad);j++) reject(frame(SEND,bad[j]));
    static u8 full[65536];
    memset(full,0xa7,sizeof full);
    full[65535]=0;
    C(kwin_vm_write(a.p.vm,LOW,full,sizeof full));
    reject(frame(SEND,LOW));
    C(!issue(SEND,LOW+1));
    C(!issue(SEND,TOP-1));
    C(kwin_vm_write(a.p.vm,TOP-1,full,1));
    reject(frame(SEND,TOP-1));
    reject(frame(SEND,TOP-128));
    C(!issue(QUERY,0));
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *wrong=kwin_vm_create();
    C(wrong && kwin_vm_map(wrong,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_diagnostics_enable(&a.s,wrong));
    kwin_vm_destroy(wrong);
    setup(&a,100); setup(&b,200);
    u32 matched=0;
    for (u32 j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair x=pairs[j];
        const u64 va=kwin_diagnostics_import(&a.s,x.dll,x.name,0);
        C(va==(x.op?kwin_invoke_address(x.op):0));
        if (va) matched++;
        C(!kwin_diagnostics_import(&a.s,"user32.dll",x.name,0));
        C(!kwin_diagnostics_import(&a.s,x.dll,x.name,1));
    }
    C(matched==3 && !kwin_diagnostics_op(UINT64_C(0x1000002f3)));
    C(!kwin_diagnostics_import(&a.s,"kernel32.dll","OutputDebugStringW",0));
    C(!kwin_diagnostics_import(&a.s,"kernel32.dll","DebugBreak",0));
    C(!kwin_diagnostics_import(&a.s,"kernel32.dll","isdebuggerpresent",0));
    guards(); strings();
    release(&b); release(&a);
    C(!a.s.owner && !b.s.owner && !live);
    printf("Diagnostics PASS: %u assertions, 3 ordinary matches across %zu slots\n",tests,(size_t)ARRAY_LEN(pairs));
    return 0;
}
