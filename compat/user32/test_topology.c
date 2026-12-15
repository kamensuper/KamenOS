/* CPU and allocator are host models. The protected VM, startup, ABI and
 * provider paths are real KamenOS. No browser code is entered here. */
#include "kwin_topology.h"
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
struct scenario { struct kwin_process p; struct kwin_topology s; };
static struct scenario a,b;
static const struct pair { const char *dll,*name; u32 op; } pairs[]={
#include <rows.inc>
};
static void setup(struct scenario *t,u32 pid) {
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_topology_enable(&t->s,vm));
    C(kwin_invoke_map(vm) && kwin_topology_enable(&t->s,vm));
    C(!kwin_topology_enable(&t->s,vm));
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
    C(!kwin_topology_enable(&(struct kwin_topology){0},vm));
}
static void release(struct scenario *t) {
    kwin_vm *vm=t->p.vm;
    kwin_topology_release(&t->s);
    C(!kwin_topology_import(&t->s,"kernel32.dll","SetThreadAffinityMask",0));
    kwin_process_release(&t->p);
    kwin_vm_destroy(vm);
}
/* Deterministic hardware inputs: ordinary Intel-compatible descriptor,
 * AMD extended descriptor, legacy AMD, absent and malformed enumerators. */
enum { CPU_STANDARD, CPU_EXTENDED, CPU_LEGACY, CPU_ABSENT, CPU_OVERFLOW,
       CPU_NO_END, CPU_BAD_KIND, CPU_FULLY_ASSOCIATIVE };
static u32 model;
void kwin_topology_test_leaf(u32 id,u32 sub,u32 *eax,u32 *ebx,u32 *ecx,u32 *edx) {
    *eax=*ebx=*ecx=*edx=0;
    const bool amd=model==CPU_EXTENDED || model==CPU_LEGACY;
    if (id==0) {
        *eax=(model==CPU_ABSENT || model==CPU_LEGACY) ? 1u : 4u;
        if (amd) {*ebx=0x68747541; *edx=0x69746e65; *ecx=0x444d4163;}
    } else if (id==0x80000000u && amd) *eax=model==CPU_EXTENDED?0x8000001du:0x80000006u;
    else if (id==0x80000001u && model==CPU_EXTENDED) *ecx=1u<<22;
    else if (id==0x80000005u && model==CPU_LEGACY) {
        *ecx=(32u<<24)|(8u<<16)|64u;
        *edx=(64u<<24)|(4u<<16)|64u;
    } else if (id==0x80000006u && model==CPU_LEGACY) {
        *ecx=(512u<<16)|(6u<<12)|64u;
        *edx=(16u<<18)|(8u<<12)|64u;
    } else if ((id==4 && !amd) || (id==0x8000001du && model==CPU_EXTENDED)) {
        if (!sub || model==CPU_NO_END) {
            *eax=(1u<<5)|(model==CPU_BAD_KIND?9u:1u);
            *ebx=(7u<<22)|63u;
            *ecx=model==CPU_OVERFLOW ? UINT32_MAX : 63u;
            if (model==CPU_FULLY_ASSOCIATIVE) *eax|=1u<<9;
        } else if (sub==1) {
            *eax=(2u<<5)|3u;
            *ebx=(7u<<22)|(1u<<12)|63u;
            *ecx=511u;
        }
    }
}
#define INFO KTO_GetLogicalProcessorInformationEx
#define MASK KTO_SetThreadAffinityMask
#define SELF (UINT64_MAX-1)
static u64 issue(u32 op,u64 x,u64 y,u64 z,u32 err) {
    struct regs r={.cs=0x23,.rax=op,.rcx=x,.rdx=y,.r8=z,
                   .rsp=TOP-56,.rip=kwin_invoke_address(op)+7};
    C(kwin_process_write_error(&a.p,0x234567));
    struct regs bad=r;
    bad.cs=8; C(!kwin_topology_call(&a.s,&a.p,&bad));
    bad=r; bad.rax|=UINT64_C(1)<<32; C(!kwin_topology_call(&a.s,&a.p,&bad));
    bad=r; bad.rsp++; C(!kwin_topology_call(&a.s,&a.p,&bad));
    bad=r; bad.rsp=APP+8; C(!kwin_topology_call(&a.s,&a.p,&bad));
    bad=r; bad.rip++; C(!kwin_topology_call(&a.s,&a.p,&bad));
    C(!kwin_topology_call(&b.s,&a.p,&r));
    C(kwin_topology_call(&a.s,&a.p,&r));
    u32 e;
    C(kwin_process_read_error(&a.p,&e) && e==(err?err:0x234567));
    C((err!=0)==(r.rax==0));
    return r.rax;
}
static u32 read32(u64 addr) {
    u32 d=0;
    C(kwin_vm_read(a.p.vm,&d,addr,4));
    return d;
}
static void put32(u64 addr,u32 d) { C(kwin_vm_write(a.p.vm,addr,&d,4)); }
static void affinity(void) {
    C(issue(MASK,SELF,1,0,0)==1 && a.s.affinity==1);
    C(!issue(MASK,SELF,0,0,87));
    C(!issue(MASK,SELF,2,0,87));
    C(!issue(MASK,SELF,UINT64_C(0x100000001),0,87));
    C(!issue(MASK,UINT64_MAX,1,0,6));
    C(!issue(MASK,0,1,0,6));
    C(issue(MASK,SELF,1,0,0)==1 && a.s.affinity==1);
    struct regs r={.cs=0x23,.rax=MASK,.rcx=SELF,.rdx=1,.rsp=TOP-56,.rip=kwin_invoke_address(MASK)+7};
    struct kwin_thread_view other={a.p.layout.teb,LOW,TOP,a.p.tid+1};
    a.p.active=&other;
    C(!kwin_topology_call(&a.s,&a.p,&r));
    r.ss=0x1b; r.vec=0x80;
    C(!kwin_topology_call(&a.s,&a.p,&r));
    other.tid=a.p.tid;
    ++other.teb; C(!kwin_topology_call(&a.s,&a.p,&r)); --other.teb;
    ++other.stack_limit; C(!kwin_topology_call(&a.s,&a.p,&r)); --other.stack_limit;
    ++other.stack_top; C(!kwin_topology_call(&a.s,&a.p,&r)); --other.stack_top;
    r.err=1; C(!kwin_topology_call(&a.s,&a.p,&r)); r.err=0;
    C(kwin_topology_call(&a.s,&a.p,&r) && r.rax==1);
    a.p.active=NULL;
}
static void topology(void) {
    const u32 filters[]={0,1,2,3,4,6,0xffff};
    const u32 sizes[]={48,48,112,48,80,48,336};
    u8 before[1024],after[1024];
    memset(before,0x55,sizeof before);
    for (u32 j=0;j<ARRAY_LEN(filters);j++) {
        const u32 filter=filters[j],size=sizes[j];
        put32(RET,0);
        C(!issue(INFO,filter,0,RET,122) && read32(RET)==size);
        C(kwin_vm_write(a.p.vm,OUT,before,sizeof before));
        for (u32 n=0;n<size;n++) {
            put32(RET,n);
            C(!issue(INFO,filter,OUT,RET,122) && read32(RET)==size);
        }
        C(kwin_vm_read(a.p.vm,after,OUT,sizeof after) && !memcmp(before,after,sizeof after));
        C(issue(INFO,filter,OUT,RET,0)==1 && read32(RET)==size);
        C(read32(OUT)==(filter==6?1:filter==0xffff?0:filter));
        if (filter==0 || filter==3 || filter==1 || filter==6) {
            C(read32(OUT+4)==48 && read32(OUT+28)==0x10000 && read32(OUT+32)==1);
            C(read32(OUT+36)==0 && read32(OUT+40)==0 && read32(OUT+44)==0);
        }
        if (filter==2) {
            C(read32(OUT+4)==56 && read32(OUT+8)==0x00400801);
            C(read32(OUT+12)==32768 && read32(OUT+16)==2 && read32(OUT+40)==1);
            C(read32(OUT+56+12)==524288 && read32(OUT+56+16)==0);
        }
        if (filter==4) {
            C(read32(OUT+4)==80 && read32(OUT+8)==0x10001 && read32(OUT+32)==0x101);
            C(read32(OUT+72)==1 && read32(OUT+76)==0);
        }
        C(kwin_vm_read(a.p.vm,after,OUT,sizeof after) &&
          !memcmp(after+size,before+size,sizeof after-size));
    }
    put32(RET,1024);
    C(!issue(INFO,7,OUT,RET,87) && read32(RET)==1024);
    C(!issue(INFO,5,OUT,RET,87));
    C(!issue(INFO,0xffff,APP,RET,998));
    C(!issue(INFO,0xffff,TOP-335,RET,998));
    C(!issue(INFO,0xffff,OUT,TOP-3,998));
    C(!issue(INFO,0xffff,OUT,APP,998));
    C(!issue(INFO,0xffff,RET-2,RET,87));
    C(kwin_vm_section_init(a.p.vm,1,1,true));
    C(kwin_vm_section_bind(a.p.vm,0,1,0,1,RW) && kwin_vm_section_bind(a.p.vm,1,1,0,1,RW));
    const u64 rootva=KWIN_VM_SEC_BASE,alias=rootva+KWIN_VM_SEC_BYTES;
    put32(rootva,1024);
    C(!issue(INFO,0xffff,alias,rootva,87) && read32(rootva)==1024);
    C(kwin_vm_section_unbind(a.p.vm,0) && kwin_vm_section_unbind(a.p.vm,1));
}
static void hardware(void) {
    put32(RET,1024);
    model=CPU_EXTENDED;
    C(issue(INFO,2,OUT,RET,0) && read32(RET)==112);
    model=CPU_LEGACY;
    put32(RET,1024);
    C(issue(INFO,2,OUT,RET,0) && read32(RET)==224);
    C(read32(OUT+12)==32768 && read32(OUT+56+12)==65536);
    C(read32(OUT+112+12)==524288 && read32(OUT+168+12)==8388608);
    model=CPU_ABSENT;
    C(!issue(INFO,2,OUT,RET,50));
    C(issue(INFO,0xffff,OUT,RET,0) && read32(RET)==224);
    model=CPU_OVERFLOW;
    C(!issue(INFO,2,OUT,RET,50));
    model=CPU_NO_END;
    C(!issue(INFO,2,OUT,RET,50));
    model=CPU_BAD_KIND;
    C(!issue(INFO,2,OUT,RET,50));
    model=CPU_FULLY_ASSOCIATIVE;
    C(issue(INFO,2,OUT,RET,0) && read32(OUT+8)==0x0040ff01);
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *wrong=kwin_vm_create();
    C(wrong && kwin_vm_map(wrong,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_topology_enable(&a.s,wrong));
    kwin_vm_destroy(wrong);
    setup(&a,100); setup(&b,200);
    u32 matched=0;
    for (u32 j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair x=pairs[j];
        const u64 va=kwin_topology_import(&a.s,x.dll,x.name,0);
        C(va==(x.op?kwin_invoke_address(x.op):0));
        if (va) matched++;
        C(!kwin_topology_import(&a.s,"user32.dll",x.name,0));
        C(!kwin_topology_import(&a.s,x.dll,x.name,1));
    }
    C(matched==2 && !kwin_topology_op(UINT64_C(0x1000002f0)));
    C(!kwin_topology_import(&a.s,"kernel32.dll","GetLogicalProcessorInformation",0));
    affinity(); topology(); hardware();
    release(&b); release(&a);
    C(!a.s.owner && !b.s.owner && !live);
    printf("Topology PASS: %u assertions, 2 ordinary matches across %zu checked rows; no PE executed.\n",
           tests,(size_t)ARRAY_LEN(pairs));
    return 0;
}
