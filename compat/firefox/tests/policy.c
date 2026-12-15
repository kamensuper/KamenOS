/* Win64 ABI tests for two simultaneous unsigned scratch process contexts.
 * Uses real kernel code and VM page ownership; there is no PE execution. */
#include "compat/firefox/kwin_ff_policy.h"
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
struct proc { struct kwin_process p; struct kwin_ff_handles h; struct kwin_ff_policy policy; struct kwin_memory *memory; };
static struct proc a,b;
static void setup(struct proc *s,u32 pid) {
    *s=(struct proc){0};
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_ff_handles_enable(&s->h,vm));
    C(kwin_invoke_map(vm));
    C(kwin_ff_handles_enable(&s->h,vm));
    C(!kwin_ff_handles_enable(&s->h,vm));
    C(kwin_ff_policy_enable(&s->policy,&s->h));
    C(!kwin_ff_policy_enable(&s->policy,&s->h));
    C(kwin_vm_sections_reserve(vm));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path="C:\\Mozilla\\firefox.exe",.directory="C:\\Mozilla"
    };
    C(kwin_process_map(&s->p,vm,&req));
    C(!kwin_vm_code_locked(vm));
    s->memory=kwin_memory_open(&s->p,2*PG);
    C(s->memory);
    C(kwin_vm_seal(vm) && kwin_process_ready(&s->p));
    C(kwin_vm_section_init(vm,0,2,true));
    C(kwin_vm_section_bind(vm,0,0,0,2,RW));
    C(kwin_vm_section_bind(vm,1,0,0,2,RW));
}
static void tear(struct proc *s) {
    kwin_vm *vm=s->p.vm;
    kwin_memory_close(s->memory);
    kwin_ff_handles_release(&s->h);
    C(!kwin_ff_policy_import(&s->policy,"kernel32.dll","HeapSetInformation",0));
    C(!s->h.owner && !s->h.active);
    kwin_process_release(&s->p);
    kwin_vm_destroy(vm);
}
static u32 error(struct proc *s) { u32 v; C(kwin_process_read_error(&s->p,&v)); return v; }
static const struct pair { const char *dll, *name; u32 op; unsigned image; } pairs[]={
#include <policy_rows.inc>
};
static void names(void) {
    unsigned totals[5]={0},hits[5]={0};
    const unsigned counts[]={324,235,185,35,27},admitted[]={4,0,0,0,0};
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair e=pairs[i];
        ++totals[e.image];
        u64 va=kwin_ff_policy_import(&a.policy,e.dll,e.name,0);
        C(va==kwin_invoke_address(e.op));
        C(!kwin_ff_policy_import(&a.policy,e.dll,e.name,1));
        if (va) {
            C(kwin_ff_policy_op(e.op) && !kwin_ff_handles_op(e.op));
            C(kwin_vm_check(a.p.vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(a.p.vm,va,1,KWIN_VM_W));
            ++hits[e.image];
        }
    }
    for (unsigned i=0;i<5;i++) C(totals[i]==counts[i] && hits[i]==admitted[i]);
    C(!kwin_ff_policy_import(&a.policy,"ntdll.dll","GetProcessMitigationPolicy",0));
    C(!kwin_ff_policy_import(&a.policy,"api-ms-win-core-processthreads-l1-1-0.dll","GetProcessMitigationPolicy",0));
    C(!kwin_ff_policy_import(&a.policy,"kernel32.dll","InitializeAcl",0));
}
static struct regs frame(u32 op,u64 x,u64 y,u64 z,u64 w) {
    return (struct regs){.cs=0x23,.ss=0x1b,.vec=0x80,.rflags=0x202,
                         .rax=op,.rip=kwin_invoke_address(op)+7,.rsp=TOP-104,
                         .rcx=x,.rdx=y,.r8=z,.r9=w};
}
static struct regs invoke(u32 id,u64 x,u64 y,u64 z,u64 w,u64 u) {
    struct regs r=frame(id,x,y,z,w);
    C(kwin_vm_write(a.p.vm,r.rsp+40,&u,8));
    C(kwin_ff_policy_call(&a.policy,&a.p,a.memory,&r));
    return r;
}
static void put(u64 at,u64 v) { C(kwin_vm_write(a.p.vm,at,&v,8)); }
static u64 get(u64 at) { u64 v; C(kwin_vm_read(a.p.vm,&v,at,8)); return v; }
#define GET(p,c,size) invoke(KFPL_GetProcessMitigationPolicy,p,c,OUT,size,0).rax
#define SET(c,size) invoke(KFPL_SetProcessMitigationPolicy,c,OUT,size,0,0).rax
#define HARDEN(h,k,v,n) invoke(KFPL_HeapSetInformation,h,k,v,n,0).rax
#define HEAP_OP(name,id) H_##name=id,
enum { KWIN_MEMORY_APIS(HEAP_OP) };
static u64 memory(u32 op,u64 x,u64 y,u64 z,u64 w) {
    struct regs r={.rax=op,.rcx=x,.rdx=y,.r8=z,.r9=w};
    C(kwin_memory_call(a.memory,&r));
    return r.rax;
}
static void thread_policy(void) {
    const u64 self=UINT64_MAX-1;
    const u32 op=KFPL_SetThreadInformation;
    struct regs r=frame(op,self,2,OUT,4);
    C(!kwin_ff_policy_call(&a.policy,&b.p,b.memory,&r));
    C(!kwin_ff_policy_call(&a.policy,&a.p,b.memory,&r));
    r.rip++;
    C(!kwin_ff_policy_call(&a.policy,&a.p,a.memory,&r));
    r.rip--;
    kwin_vm_test_nx=false;
    C(!kwin_ff_policy_call(&a.policy,&a.p,a.memory,&r));
    kwin_vm_test_nx=true;
    C(kwin_vm_code_locked(a.p.vm));
    u64 limited;
    C(!kwin_ffh_thread_open(&a.h,a.p.tid,0x40,&limited));
    put(OUT,UINT64_C(0x5a5a123400000001));
    C(!invoke(op,limited,2,OUT,4,0).rax && error(&a)==5);
    C(!invoke(op,UINT64_MAX,2,OUT,4,0).rax && error(&a)==6);
    C(!invoke(op,0,2,OUT,4,0).rax && error(&a)==6);
    C(!invoke(op,self,0,OUT,4,0).rax && error(&a)==50);
    C(!invoke(op,self,3,OUT,12,0).rax && error(&a)==50);
    C(!invoke(op,self,2,OUT,8,0).rax && error(&a)==87);
    C(!invoke(op,self,2,TOP-3,4,0).rax && error(&a)==998);
    C(!invoke(op,self,2,UINT64_MAX,4,0).rax && error(&a)==998);
    C(!invoke(op,self,2,OUT,4,0).rax && error(&a)==5);
    C(get(OUT)==UINT64_C(0x5a5a123400000001) && kwin_vm_code_locked(a.p.vm));
    C(GET(UINT64_MAX,2,4) && (u32)get(OUT)==1);
    put(OUT,2);
    C(!invoke(op,self,2,OUT,4,0).rax && error(&a)==87);
    put(OUT,UINT64_C(0xffffffff00000000));
    C(invoke(op,self,2,OUT,4,0).rax==1 && error(&a)==87);
    C(GET(UINT64_MAX,2,4) && (u32)get(OUT)==1 && kwin_vm_code_locked(a.p.vm));
    C(kwin_vm_code_locked(b.p.vm));
}
static void policies(void) {
    setup(&a,40); setup(&b,60);
    names();
    thread_policy();
    C(kwin_vm_code_locked(a.p.vm) && kwin_vm_code_locked(b.p.vm));
    struct regs r=frame(KFPL_GetProcessMitigationPolicy,UINT64_MAX,0,OUT,8);
    C(!kwin_ff_policy_call(&a.policy,&a.p,b.memory,&r));
    C(!kwin_ff_policy_call(&a.policy,&b.p,b.memory,&r));
    r.rip++;
    C(!kwin_ff_policy_call(&a.policy,&a.p,a.memory,&r));
    r.rip--;
    kwin_vm_test_nx=false;
    C(!kwin_ff_policy_call(&a.policy,&a.p,a.memory,&r) && !kwin_vm_code_locked(a.p.vm));
    kwin_vm_test_nx=true;
    const u64 efer=kwin_vm_test_efer;
    kwin_vm_test_efer=0;
    C(!kwin_vm_code_locked(a.p.vm));
    kwin_vm_test_efer=efer;
    C(kwin_vm_code_locked(a.p.vm));
    u64 p,limited;
    C(!kwin_ffh_self_open(&a.h,40,0x400,&p));
    C(!kwin_ffh_self_open(&a.h,40,0x1000,&limited));
    C(!GET(0,0,8) && error(&a)==6);
    C(!GET(limited,2,4) && error(&a)==5);
    C(GET(p,0,8) && get(OUT)==UINT64_C(0x100000001));
    C(GET(UINT64_MAX,2,4) && (u32)get(OUT)==1);
    C(GET(p,5,8) && get(OUT)==(UINT64_C(1)|(UINT64_C(1)<<36)));
    put(OUT+8,UINT64_MAX);
    C(GET(p,5,16) && !get(OUT+8));
    C(!GET(p,5,12) && error(&a)==87);
    C(!GET(p,2,8) && error(&a)==87);
    C(!GET(p,7,4) && error(&a)==50);
    C(!invoke(KFPL_GetProcessMitigationPolicy,p,2,APP,4,0).rax && error(&a)==998);
    put(OUT,0);
    C(!SET(0,8) && error(&a)==5);
    C(!SET(2,4) && error(&a)==5);
    put(OUT,3);
    C(!SET(2,4) && error(&a)==5);
    put(OUT,1);
    C(SET(2,4) && SET(0,8));
    put(OUT,UINT64_C(0x100000001));
    C(SET(0,8));
    C(!SET(5,8) && error(&a)==50);
    C(!SET(3,4) && error(&a)==50);
    C(!SET(8,4) && error(&a)==50);
    C(!SET(10,4) && error(&a)==50);
    C(!invoke(KFPL_SetProcessMitigationPolicy,2,TOP,4,0,0).rax && error(&a)==998);
    C(!kwin_vm_map(a.p.vm,APP+2*PG,PG,RX,NULL,0));
    C(!memory(H_VirtualAlloc,0,4096,0x3000,0x20));
    const u64 data=memory(H_VirtualAlloc,0,4096,0x3000,4);
    C(data && !memory(H_VirtualProtect,data,4096,0x20,OUT));
    const u8 mode=RX;
    C(!kwin_vm_arena_set(a.p.vm,data,1,&mode,false));
    C(!kwin_vm_section_bind(a.p.vm,2,0,0,1,RX));
    C(kwin_vm_check(a.p.vm,data,4096,RW) && !kwin_vm_check(a.p.vm,data,1,KWIN_VM_X));
    C(GET(p,2,4) && (u32)get(OUT)==1 && kwin_vm_code_locked(a.p.vm));
    tear(&a); tear(&b); C(!live);
}
static void harden(void) {
    setup(&a,40); setup(&b,60);
    C(!kwin_memory_heap_harden(a.memory,&b.p));
    C(!HARDEN(1,1,0,0) && error(&a)==87);
    C(!HARDEN(0,2,0,0) && error(&a)==50);
    C(!HARDEN(0,1,OUT,0) && error(&a)==87);
    C(!HARDEN(0,1,0,1) && error(&a)==87);
    C(HARDEN(0,1,0,0) && HARDEN(0,1,0,0));
    const u64 heap=memory(H_GetProcessHeap,0,0,0,0);
    u64 x=memory(H_HeapAlloc,heap,0,44,0);
    C(x && memory(H_HeapValidate,heap,0,x,0));
    C(!memory(H_HeapAlloc,heap,0,UINT64_MAX,0) && !kwin_memory_heap_failed(a.memory));
    C(!memory(H_HeapValidate,heap,0,x+1,0) && !kwin_memory_heap_failed(a.memory));
    x=memory(H_HeapReAlloc,heap,0,x,90);
    C(x && memory(H_HeapFree,heap,0,x,0));
    struct regs r={.rax=H_HeapFree,.rcx=heap,.r8=x};
    C(!kwin_memory_call(a.memory,&r) && kwin_memory_heap_failed(a.memory));
    C(!kwin_memory_heap_harden(a.memory,&a.p));
    r=(struct regs){.rax=H_GetProcessHeap};
    C(!kwin_memory_call(a.memory,&r));
    C(!kwin_memory_heap_failed(b.memory) && kwin_memory_call(b.memory,&r) && r.rax);
    tear(&a); tear(&b); C(!live);
    setup(&a,40);
    C(HARDEN(0,1,0,0));
    const u64 other=memory(H_HeapCreate,0,0,0,0);
    C(other);
    x=memory(H_HeapAlloc,other,0,64,0);
    C(x);
    r=(struct regs){.rax=H_HeapReAlloc,.rcx=heap,.r8=x,.r9=96};
    C(!kwin_memory_call(a.memory,&r) && kwin_memory_heap_failed(a.memory));
    tear(&a); C(!live);
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    policies(); harden();
    printf("Policy checks: PASS %u (4 Firefox imports, sealed VM and heap failure latches)\n",tests);
}
