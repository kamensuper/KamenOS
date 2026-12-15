/* CPU and allocator are host models. The protected VM, startup, ABI and
 * provider paths are real KamenOS. No browser code is entered here. */
#include "kwin_winrt.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"nls.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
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
struct scenario { struct kwin_process p; struct kwin_winrt s; };
static struct scenario a,b;
static const struct pair { const char *dll,*name; u32 op; } pairs[]={
#include <rows.inc>
};
static void setup(struct scenario *t,u32 pid) {
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_winrt_enable(&t->s,vm));
    C(kwin_invoke_map(vm) && kwin_winrt_enable(&t->s,vm));
    C(!kwin_winrt_enable(&t->s,vm));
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
    C(!kwin_winrt_enable(&(struct kwin_winrt){0},vm));
}
static void release(struct scenario *t) {
    kwin_vm *vm=t->p.vm;
    kwin_winrt_release(&t->s);
    C(!kwin_winrt_import(&t->s,KWIN_WINRT_STRINGS,"WindowsCreateStringReference",0));
    kwin_process_release(&t->p);
    kwin_vm_destroy(vm);
}
#define STR KWR_WindowsCreateStringReference
#define GET KWR_RoGetActivationFactory
#define INIT KWR_CoInitializeEx
#define STA KWR_CoInitialize
#define END KWR_CoUninitialize
#define BAD 0x80070057u
#define PTR 0x80004003u
#define OOM 0x8007000eu
#define MODE 0x80010106u
#define MISSING 0x80040154u
#define NO_COM 0x800401f0u
#define SRC (LOW+5*PG-1)
#define IID (LOW+8*PG-5)
#define FAC (LOW+9*PG)
static u64 run(struct scenario *t,u32 op,u64 x,u64 y,u64 z,u64 w) {
    struct regs r={.cs=0x23,.rax=op,.rcx=x,.rdx=y,.r8=z,.r9=w,
                   .rsp=TOP-56,.rip=kwin_invoke_address(op)+7};
    C(kwin_process_write_error(&t->p,0x234567));
    struct regs bad=r;
    bad.cs=8; C(!kwin_winrt_call(&t->s,&t->p,&bad));
    bad=r; bad.rax|=UINT64_C(1)<<32; C(!kwin_winrt_call(&t->s,&t->p,&bad));
    bad=r; bad.rsp++; C(!kwin_winrt_call(&t->s,&t->p,&bad));
    bad=r; bad.rsp=APP+8; C(!kwin_winrt_call(&t->s,&t->p,&bad));
    bad=r; bad.rip++; C(!kwin_winrt_call(&t->s,&t->p,&bad));
    C(!kwin_winrt_call(t==&a?&b.s:&a.s,&t->p,&r));
    C(kwin_winrt_call(&t->s,&t->p,&r));
    u32 e;
    C(kwin_process_read_error(&t->p,&e) && e==0x234567);
    return r.rax;
}
static u64 call(u32 op,u64 x,u64 y,u64 z,u64 w) { return run(&a,op,x,y,z,w); }
static u64 value(u64 addr) {
    u64 v;
    C(kwin_vm_read(a.p.vm,&v,addr,8));
    return v;
}
static void put(u64 addr,u64 v) { C(kwin_vm_write(a.p.vm,addr,&v,8)); }
static void activation(u64 expected) {
    put(FAC,UINT64_MAX);
    C(call(GET,OUT,IID,FAC,0)==expected && value(FAC)==0);
}
static void references(void) {
    const u16 src[]=u"Class";
    C(kwin_vm_write(a.p.vm,SRC,src,sizeof src));
    put(OUT,0xaaaa); put(RET,0xeeee);
    C(call(STR,0,0,OUT,RET)==0 && !value(RET));
    C(call(STR,SRC+10,0,OUT,RET)==0 && !value(RET));
    C(call(STR,0,1,OUT,RET)==PTR && !value(RET));
    C(call(STR,SRC,0,OUT,RET)==BAD && !value(RET));
    C(call(STR,SRC,4,OUT,RET)==BAD && !value(RET));
    C(call(STR,SRC,5,0,RET)==BAD && !value(RET));
    C(call(STR,SRC,5,OUT,0)==BAD);
    C(call(STR,SRC,5,APP,RET)==PTR && !value(RET));
    C(call(STR,SRC,5,OUT,APP)==PTR);
    C(call(STR,SRC,UINT32_MAX,OUT,RET)==OOM && !value(RET));
    C(call(STR,TOP-1,5,OUT,RET)==PTR && !value(RET));
    C(call(STR,SRC,5,OUT,OUT+3)==BAD);
    C(call(STR,SRC,5,OUT,SRC+1)==BAD);
    C(call(STR,SRC,5,SRC+1,RET)==BAD);
    C(call(STR,SRC,5,OUT,TOP-7)==PTR && value(OUT)==0xaaaa);
    C(call(STR,SRC,5,TOP-23,RET)==PTR && !value(RET));
    C(call(STR,SRC,5,OUT,RET)==0 && value(RET)==OUT);
    C(value(OUT)==UINT64_C(0x500000001) && value(OUT+16)==SRC);
    u16 copy[6];
    C(kwin_vm_read(a.p.vm,copy,SRC,sizeof src) && !memcmp(copy,src,sizeof src));
    activation(NO_COM);
    C(call(GET,OUT,0,FAC,0)==BAD && call(GET,OUT,IID,0,0)==BAD);
    C(call(GET,0,IID,FAC,0)==BAD);
    C(call(GET,OUT,TOP-15,FAC,0)==PTR);
    C(call(GET,OUT,IID,APP,0)==PTR);
    C(call(GET,OUT,IID,OUT,0)==BAD);
    C(call(GET,OUT,IID,IID,0)==BAD);
    C(call(GET,OUT,IID,SRC,0)==BAD);
    activation(NO_COM);
    C(kwin_vm_write(a.p.vm,SRC,u"Crass",sizeof src));
    activation(BAD); /* changed borrowed buffer */
    C(kwin_vm_write(a.p.vm,SRC,src,sizeof src));
    activation(NO_COM);
    put(OUT+8,value(OUT+8)^1);
    activation(BAD); /* changed header */
    put(OUT+16,UINT64_MAX);
    activation(PTR);
    C(kwin_vm_write(a.p.vm,SRC,u"C\0ass",sizeof src));
    C(call(STR,SRC,5,OUT,RET)==0 && value(RET)==OUT);
    activation(BAD); /* allowed HSTRING; cannot be a class name */
    C(call(GET,OUT,IID,SRC,0)==BAD);
    C(kwin_vm_read(a.p.vm,copy,SRC,sizeof src) && !memcmp(copy,u"C\0ass",sizeof src));
    C(kwin_vm_write(a.p.vm,SRC,src,sizeof src));
    C(call(STR,SRC,5,OUT,RET)==0);
    C(kwin_vm_section_init(a.p.vm,1,1,true));
    C(kwin_vm_section_bind(a.p.vm,0,1,0,1,RW) && kwin_vm_section_bind(a.p.vm,1,1,0,1,RW));
    const u64 rootva=KWIN_VM_SEC_BASE,alias=rootva+KWIN_VM_SEC_BYTES;
    C(kwin_vm_write(a.p.vm,rootva,src,sizeof src));
    C(call(STR,rootva,5,OUT,alias)==BAD);
    C(call(STR,rootva,5,alias,RET)==BAD);
    C(call(STR,SRC,5,rootva,alias)==BAD);
    C(call(STR,rootva,5,OUT,RET)==0);
    C(call(GET,OUT,IID,alias,0)==BAD);
    activation(NO_COM);
    C(kwin_vm_section_unbind(a.p.vm,0));
    activation(PTR); /* dangling guest source */
    C(kwin_vm_section_unbind(a.p.vm,1));
    C(call(STR,SRC,5,OUT,RET)==0);
}
static void apartments(void) {
    C(call(INIT,1,0,0,0)==BAD && call(INIT,0,1,0,0)==BAD && !a.s.count);
    C(call(STA,1,0,0,0)==BAD);
    C(call(INIT,0,4|8,0,0)==0 && a.s.count==1 && !a.s.model);
    C(call(INIT,0,0,0,0)==1 && a.s.count==2);
    C(call(STA,0,0,0,0)==MODE && a.s.count==2);
    activation(MISSING);
    C(run(&b,STA,0,0,0,0)==0 && b.s.count==1 && b.s.model==2);
    C(run(&b,INIT,0,0,0,0)==MODE);
    C(call(END,0,0,0,0)==0 && a.s.count==1);
    activation(MISSING);
    C(call(END,0,0,0,0)==0 && !a.s.count && !a.s.process && !a.s.tid);
    C(call(END,0,0,0,0)==0 && !a.s.count);
    activation(NO_COM);
    C(call(STA,0,0,0,0)==0 && a.s.model==2);
    C(call(INIT,0,6,0,0)==1 && a.s.count==2);
    struct regs r={.cs=0x23,.rax=END,.rsp=TOP-56,.rip=kwin_invoke_address(END)+7};
    struct kwin_thread_view other={a.p.layout.teb,LOW,TOP,a.p.tid+1};
    a.p.active=&other;
    C(!kwin_winrt_call(&a.s,&a.p,&r) && a.s.count==2);
    r.ss=0x1b; r.vec=0x80;
    C(!kwin_winrt_call(&a.s,&a.p,&r));
    other.tid=a.p.tid;
    ++other.teb; C(!kwin_winrt_call(&a.s,&a.p,&r)); --other.teb;
    ++other.stack_limit; C(!kwin_winrt_call(&a.s,&a.p,&r)); --other.stack_limit;
    ++other.stack_top; C(!kwin_winrt_call(&a.s,&a.p,&r)); --other.stack_top;
    r.err=1; C(!kwin_winrt_call(&a.s,&a.p,&r)); r.err=0;
    C(kwin_winrt_call(&a.s,&a.p,&r) && a.s.count==1);
    a.p.active=NULL;
    C(b.s.count==1 && b.s.model==2);
    /* Both processes deliberately exit before balancing all references. */
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *wrong=kwin_vm_create();
    C(wrong && kwin_vm_map(wrong,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_winrt_enable(&a.s,wrong));
    kwin_vm_destroy(wrong);
    setup(&a,100); setup(&b,200);
    u32 matched=0;
    for (u32 j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair x=pairs[j];
        const u64 va=kwin_winrt_import(&a.s,x.dll,x.name,0);
        C(va==(x.op?kwin_invoke_address(x.op):0));
        if (va) matched++;
        C(!kwin_winrt_import(&a.s,"kernel32.dll",x.name,0));
        C(!kwin_winrt_import(&a.s,x.dll,x.name,1));
    }
    unsigned enabled=0;
    for (u32 k=KWIN_OP_LOW;k<KWIN_OP_END;k++) if (kwin_winrt_op(k)) ++enabled;
    C(enabled==5 && matched==6 && !kwin_winrt_op(UINT64_C(0x100000179)));
    C(kwin_winrt_import(&a.s,"ole32.dll","CoInitialize",0)==kwin_invoke_address(STA));
    C(!kwin_winrt_import(&a.s,"ole32.dll","CoInitializeSecurity",0));
    C(!kwin_winrt_import(&a.s,KWIN_WINRT_STRINGS,"RoGetActivationFactory",0));
    C(!kwin_winrt_import(&a.s,KWIN_WINRT_RO,"rogetactivationfactory",0));
    references();
    apartments();
    release(&b); release(&a);
    C(!a.s.owner && !a.s.process && !a.s.count && !b.s.count && !live);
    printf("WinRT PASS: %u assertions, 2 ordinary and 4 delayed matches across %zu checked rows; no PE executed.\n",
           tests,(size_t)ARRAY_LEN(pairs));
    return 0;
}
