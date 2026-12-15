/* Win64 ABI tests for two simultaneous unsigned scratch process contexts.
 * Uses real kernel code and VM page ownership; there is no PE execution. */
#include "compat/firefox/kwin_ff_sections.h"
#include "kwin_memory.h"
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
struct proc { struct kwin_process p; struct kwin_ff_handles h; struct kwin_ff_sections sec; struct kwin_memory *memory; };
static struct proc a,b;
static void setup(struct proc *s,u32 pid) {
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_ff_handles_enable(&s->h,vm));
    C(kwin_invoke_map(vm));
    C(kwin_ff_handles_enable(&s->h,vm));
    C(!kwin_ff_handles_enable(&s->h,vm));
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
    C(kwin_ff_sections_enable(&s->sec,&s->h));
    C(!kwin_ff_sections_enable(&s->sec,&s->h));
    C(!kwin_vm_sections_reserve(vm));
    C(!kwin_vm_section_init(vm,0,1,true));
    C(!kwin_vm_map(vm,KWIN_VM_SEC_BASE,PG,RW,NULL,0));
    C(!kwin_vm_map(vm,KWIN_VM_SEC_END-PG,2*PG,RX,NULL,0));
    s->memory=kwin_memory_open(&s->p,2*PG);
    C(s->memory && kwin_vm_seal(vm) && kwin_process_ready(&s->p));
    C(!kwin_vm_sections_reserve(vm) && !kwin_vm_section_bind(vm,0,0,0,1,RW));
    C(!kwin_vm_section_init(vm,0,0,false));
    C(!kwin_vm_section_init(vm,0,33,false));
    C(!kwin_vm_section_init(vm,KWIN_VM_SEC_COUNT,1,false));
}
static void tear(struct proc *s) {
    kwin_vm *vm=s->p.vm;
    kwin_memory_close(s->memory);
    kwin_ff_handles_release(&s->h);
    C(!s->h.owner && !s->h.active);
    kwin_process_release(&s->p);
    kwin_vm_destroy(vm);
}
static u64 call(struct proc *s,u32 id,u64 x,u64 y,u64 z,u64 w,u64 u,u64 v,u64 q) {
    u64 extras[]={u,v,q};
    struct regs r={.cs=0x23,.rax=id,.rip=kwin_invoke_address(id)+7,.rsp=TOP-104,
                   .rcx=x,.rdx=y,.r8=z,.r9=w};
    C(kwin_vm_write(s->p.vm,r.rsp+40,extras,sizeof extras));
    C(kwin_ff_handles_call(&s->h,&s->p,&r));
    return r.rax;
}
#define ONE(s,id,h) call((s),KFFH_##id,(h),0,0,0,0,0,0)
#define EVENT(s,m,i) call((s),KFFH_CreateEventW,0,m,i,0,0,0,0)
#define NT(op,h,p,r,f) call(&a,KFFH_##op,UINT64_MAX,h,UINT64_MAX,p,r,0,f)
#define SET(h,m,v) call(&a,KFFH_SetHandleInformation,h,m,v,0,0,0,0)
#define COUNT() call(&a,KFFH_GetProcessHandleCount,UINT64_MAX,OUT,0,0,0,0,0)
static u32 error(struct proc *s) { u32 v; C(kwin_process_read_error(&s->p,&v)); return v; }
static u64 output(void) { u64 v; C(kwin_vm_read(a.p.vm,&v,OUT,8)); return v; }

#define SEC(s,id,...) section((s),KSEC_##id,(u64[10]){__VA_ARGS__})
#define MAKE(s,n,p) SEC(s,CreateFileMappingW,UINT64_MAX,0,(p),0,(n),0)
#define MAP(s,h,m,off,n) SEC(s,MapViewOfFile,(h),(m),0,(off),(n))
#define DROP(s,addr) SEC(s,UnmapViewOfFile,(addr))
#define NT_MAP(s,h,base,offset,n,p) SEC(s,NtMapViewOfSection,(h),UINT64_MAX,(base),0,0,(offset),(n),2,0,(p))
#define NT_DROP(s,where) SEC(s,NtUnmapViewOfSection,UINT64_MAX,(where))
#define WIN KWIN_VM_SEC_BASE
#define CAP KWIN_VM_SEC_BYTES
#define BASE (LOW+3*PG-1)
#define BYTES (LOW+4*PG-1)
#define OFF (LOW+5*PG-1)
#define MBI (LOW+6*PG-1)
#define COOKIE UINT64_C(0xcffeebad5a55cc13)
static u64 section(struct proc *s,u32 op,const u64 aargs[10]) {
    struct regs r={.cs=0x23,.rax=op,.rip=kwin_invoke_address(op)+7,.rsp=TOP-104,
                   .rcx=aargs[0],.rdx=aargs[1],.r8=aargs[2],.r9=aargs[3]};
    C(kwin_vm_write(s->p.vm,r.rsp+40,aargs+4,48));
    C(kwin_ff_sections_call(&s->sec,&s->p,&r));
    return r.rax;
}
static void put(u64 at,u64 value) { C(kwin_vm_write(a.p.vm,at,&value,8)); }
static u64 fetch(struct proc *s,u64 at) { u64 v; C(kwin_vm_read(s->p.vm,&v,at,8)); return v; }
static void query(u64 addr,u64 alloc,u64 span,u32 protect) {
    struct regs r={.rax=0x293,.rcx=addr,.rdx=MBI,.r8=48};
    C(kwin_memory_call(a.memory,&r) && r.rax==48);
    u32 facts[12];
    C(kwin_vm_read(a.p.vm,facts,MBI,sizeof facts));
    C(facts[0]==(addr&~(PG-1)) && !facts[1]);
    C(facts[2]==alloc && !facts[3]);
    C(facts[6]==span && !facts[7]);
    C(facts[8]==(alloc?0x1000u:0x10000u));
    C(facts[9]==protect && facts[10]==(alloc?0x40000u:0u));
}
static u64 leaf(const struct proc *s,u64 va) {
    /* Observe the real KamenOS table planner in host-test mode. No entry. */
    u64 pt=kwin_vm_cr3(s->p.vm);
    for (unsigned shift=39;shift>=12;shift-=9) {
        const u64 e=((const u64 *)phys_to_virt(pt))[(va>>shift)&511u];
        if (shift==12) return e;
        C((e&7)==7);
        pt=e&UINT64_C(0x000ffffffffff000);
    }
    abort();
}
static void aliases(void) {
    C(!kwin_vm_check(a.p.vm,WIN,1,KWIN_VM_R) && !leaf(&a,WIN));
    const u8 mode=RW;
    C(!kwin_vm_arena_set(a.p.vm,WIN,1,&mode,true));
    C(!MAKE(&a,0,4) && error(&a)==87);
    C(!MAKE(&a,CAP+1,4) && error(&a)==8);
    C(!MAKE(&a,PG,0x40) && error(&a)==87);
    C(!SEC(&a,CreateFileMappingW,UINT64_MAX,0,4,0,PG,LOW) && error(&a)==50);
    C(!SEC(&a,CreateFileMappingW,UINT64_MAX,LOW,4,0,PG,0) && error(&a)==50);
    C(!SEC(&a,CreateFileMappingW,0,0,4,0,PG,0) && error(&a)==50);
    u64 h=MAKE(&a,CAP,4|0x08000000),other=MAKE(&b,CAP,4);
    C(h && other && h!=other);
    u16 type,idx,flags;
    u32 rights;
    C(kwin_ffh_describe(&a.h,h,&type,&idx,&rights,&flags));
    C(type==KFFH_SECTION && !idx && !flags && rights==6);
    C(!kwin_ffh_describe(&b.h,h,&type,&idx,&rights,&flags));
    C(!MAP(&a,other,4,0,0) && error(&a)==6);
    C(!MAP(&b,h,4,0,0) && error(&b)==6);
    C(!MAP(&a,h,4,1,1) && error(&a)==1132);
    C(!MAP(&a,h,4,65536,CAP) && error(&a)==87);
    C(!MAP(&a,h,4,0,UINT64_MAX) && error(&a)==87);
    C(!MAP(&a,h,32,0,PG) && error(&a)==50);
    C(!MAP(&a,h,1,0,PG) && error(&a)==50);
    C(!kwin_vm_section_bind(a.p.vm,0,0,0,2,RX));
    C(!kwin_vm_section_bind(a.p.vm,0,0,4096,2,RW));
    C(!kwin_vm_section_bind(a.p.vm,0,0,65536,17,RW));
    C(!kwin_vm_section_bind(a.p.vm,0,0,0,0,RW));
    C(!ONE(&a,SetEvent,h) && error(&a)==6);
    u64 x=MAP(&a,h,2,0,0), y=MAP(&a,h,4,0,0), z=MAP(&a,h,6,65536,PG+1);
    C(x==WIN && y==x+CAP && z==y+CAP);
    C(MAP(&b,other,2,0,0)==x);
    C(!kwin_vm_section_init(a.p.vm,0,1,true));
    C(!kwin_vm_section_bind(a.p.vm,1,0,0,1,RW));
    C(!kwin_vm_arena_set(a.p.vm,y,1,&mode,false));
    C(!kwin_vm_check(a.p.vm,x,1,KWIN_VM_X));
    C(!kwin_vm_check(a.p.vm,y,1,KWIN_VM_W|KWIN_VM_R));
    C(kwin_vm_check(a.p.vm,z,2*PG,RW));
    C(!kwin_vm_check(a.p.vm,z+2*PG,1,KWIN_VM_R));
    u64 p=leaf(&a,x),q=leaf(&a,y);
    C((p>>63) && (q>>63) && (p&7)==7 && (q&7)==5);
    C((p&~UINT64_C(2))==q && leaf(&b,x)!=p);
    C(leaf(&a,z)==leaf(&a,x+65536));
    put(x+65536+PG-3,COOKIE);
    C(fetch(&a,y+65536+PG-3)==COOKIE && fetch(&a,z+PG-3)==COOKIE);
    C(fetch(&b,x+65536+PG-3)==0);
    C(!kwin_vm_write(a.p.vm,y,&p,8));
    C(!kwin_vm_write(a.p.vm,z+2*PG-4,&p,8));
    C(fetch(&a,z+2*PG-8)==0);
    query(x+3,x,CAP,4);query(y+PG,y,CAP-PG,2);query(z,z,2*PG,4);
    C(kwin_vm_overlap(a.p.vm,x+65535,3,z,3));
    C(!kwin_vm_overlap(a.p.vm,x+65533,3,z,3));
    C(kwin_vm_overlap(a.p.vm,x+100,5000,y+PG+5,4));
    C(!kwin_vm_overlap(a.p.vm,x,0,x,8));
    C(kwin_vm_overlap(a.p.vm,UINT64_MAX-2,8,x,8));
    C(!kwin_vm_overlap(a.p.vm,BASE,8,y,8));
    for (u32 j=0;j<8192;j++) {
        u64 first=(j*901u)%65000u, second=(j*901u+(j%19u))%65000u;
        u64 count=(j%27u)+1u;
        bool expect=first<second+5 && second<first+count;
        C(kwin_vm_overlap(a.p.vm,x+first,count,y+second,5)==expect);
    }
    C(!NT(NtDuplicateObject,h,OUT,4,0));
    u64 limited=output();
    C(!MAP(&a,limited,2,0,0) && error(&a)==5);
    C(NT(NtDuplicateObject,limited,OUT,6,0)==0xc0000022);
    C(ONE(&a,CloseHandle,h));
    C(!MAP(&a,h,4,0,0) && error(&a)==6);
    C(!DROP(&a,x+1) && error(&a)==487);
    C(DROP(&a,x) && !leaf(&a,x));
    C(!kwin_vm_check(a.p.vm,x,1,KWIN_VM_R));
    C(fetch(&a,z+PG-3)==COOKIE);
    u64 reopened=MAP(&a,limited,4,65536,0);
    C(reopened==x && fetch(&a,x+PG-3)==COOKIE);
    C(ONE(&a,CloseHandle,limited) && !a.h.active);
    u64 fresh=SEC(&a,CreateFileMappingA,UINT64_MAX,0,4,0,CAP,0);
    C(fresh && fresh!=h);
    u64 w=MAP(&a,fresh,2,65536,2*PG);
    C(w && fetch(&a,w+PG-3)==0 && leaf(&a,w)!=leaf(&a,z));
    put(w+PG-3,123);
    C(fetch(&a,z+PG-3)==COOKIE);
    C(!NT_DROP(&a,z+2*PG-1) && NT_DROP(&a,z)==0xc0000019);
    C(!NT_DROP(&a,x+PG) && !NT_DROP(&a,y));
    C(DROP(&a,w) && ONE(&a,CloseHandle,fresh));
    C(DROP(&b,WIN) && ONE(&b,CloseHandle,other));
    query(WIN,0,KWIN_VM_SEC_END-WIN,1);
    h=MAKE(&a,CAP,2);
    C(h && !MAP(&a,h,2,0,0) && error(&a)==5);
    C(!kwin_vm_section_bind(a.p.vm,0,0,0,1,RW));
    x=MAP(&a,h,4,65536,0);
    C(x==WIN && fetch(&a,x+PG-3)==0);
    C(DROP(&a,x) && ONE(&a,CloseHandle,h));
}

static void native(void) {
    u64 h=MAKE(&a,CAP,4);
    C(h && kwin_process_write_error(&a.p,0x4467));
    put(BASE,0);put(OFF,65536+123);put(BYTES,PG+11);
    C(!NT_MAP(&a,h,BASE,OFF,BYTES,4));
    C(fetch(&a,BASE)==WIN && fetch(&a,OFF)==65536 && fetch(&a,BYTES)==2*PG);
    C(error(&a)==0x4467);
    C(NT_MAP(&a,h,BASE,OFF,BYTES,4)==0xc0000018);
    C(NT_MAP(&a,h,APP,OFF,BYTES,4)==0xc0000005);
    C(NT_MAP(&a,h,BASE,OFF,TOP-1,4)==0xc0000005);
    C(NT_MAP(&a,h,BASE,OFF,BASE+7,4)==0xc000000d);
    C(NT_MAP(&a,h,BASE,BASE+1,BYTES,4)==0xc000000d);
    C(NT_MAP(&a,h,BASE,OFF,BYTES,0x20)==0xc0000045);
    C(NT_MAP(&a,0,BASE,OFF,BYTES,4)==0xc0000008);
    C(SEC(&a,NtMapViewOfSection,h,0,BASE,0,0,OFF,BYTES,2,0,2)==0xc0000008);
    C(SEC(&a,NtMapViewOfSection,h,UINT64_MAX,BASE,1,0,OFF,BYTES,2,0,2)==0xc00000bb);
    C(SEC(&a,NtMapViewOfSection,h,UINT64_MAX,BASE,0,0,OFF,BYTES,1,0,2)==0xc00000bb);
    C(SEC(&a,NtMapViewOfSection,h,UINT64_MAX,BASE,0,0,OFF,BYTES,2,0x2000,2)==0xc00000bb);
    C(SEC(&a,NtUnmapViewOfSection,0,WIN)==0xc0000008);
    C(fetch(&a,BASE)==WIN && fetch(&a,BYTES)==2*PG);
    put(BASE,WIN+CAP+17);
    put(BYTES,0);
    C(!NT_MAP(&a,h,BASE,0,BYTES,4));
    C(fetch(&a,BASE)==WIN+CAP && fetch(&a,BYTES)==CAP);
    put(WIN+PG-4,17);
    C(NT_MAP(&a,h,WIN+PG-4,0,WIN+CAP+65536+PG-4,4)==0xc000000d);
    C(fetch(&a,WIN+PG-4)==17);
    put(BASE,APP);put(BYTES,PG);
    C(NT_MAP(&a,h,BASE,OFF,BYTES,4)==0xc0000018);
    put(BASE,0);put(OFF,UINT64_MAX);
    C(NT_MAP(&a,h,BASE,OFF,BYTES,4)==0xc000001f);
    put(OFF,0);
    C(SEC(&a,NtMapViewOfSection,h,UINT64_MAX,BASE,0,PG+1,OFF,BYTES,2,0,2)==0xc000000d);
    C(!NT_MAP(&a,h,BASE,OFF,BYTES,2));
    C(fetch(&a,BASE)==WIN+2*CAP && fetch(&a,BYTES)==PG);
    C(!kwin_vm_check(a.p.vm,WIN+2*CAP,1,KWIN_VM_W));
    C(error(&a)==0x4467);
    C(!NT_DROP(&a,WIN+17) && !NT_DROP(&a,WIN+CAP) && !NT_DROP(&a,WIN+2*CAP));
    C(!ONE(&a,NtClose,h) && error(&a)==0x4467);
}
static void controls(void) {
    C(kwin_ff_sections_import(&a.sec,"ntdll.dll","NtMapViewOfSection",0)==kwin_invoke_address(KSEC_NtMapViewOfSection));
    C(!kwin_ff_sections_import(&a.sec,"ntdll.dll","NtMapViewOfSection",1));
    C(!kwin_ff_sections_import(&a.sec,"kernel32.dll","NtMapViewOfSection",0));
    C(kwin_ff_sections_import(&a.sec,"kernel32.dll","CreateFileMappingA",0)==kwin_invoke_address(KSEC_CreateFileMappingA));
    C(!kwin_ff_sections_import(&a.sec,"api-ms-win-core-memory-l1-1-0.dll","CreateFileMappingA",0));
    C(kwin_ff_sections_import(&a.sec,"api-ms-win-core-memory-l1-1-0.dll","MapViewOfFile",0)==kwin_invoke_address(KSEC_MapViewOfFile));
    C(!kwin_ff_sections_import(&a.sec,"api-ms-win-core-memory-l1-1-1.dll","MapViewOfFile",0));
    C(!kwin_ff_sections_import(&a.sec,"api-ms-win-core-memory-l1-1-0.dll","MapViewOfFileEx",0));
    C(kwin_ff_sections_op(0x37c) && !kwin_ff_sections_op(0x37e));
    u64 evt=EVENT(&a,0,1),file;
    C(evt && kwin_ffh_file_open(&a.h,1,0,&file));
    C(!MAP(&a,evt,4,0,0) && !MAP(&a,file,2,0,0));
    C(!SEC(&a,CreateFileMappingA,file,0,4,0,PG,0) && error(&a)==50);
    C(ONE(&a,CloseHandle,evt) && ONE(&a,CloseHandle,file));
    struct regs r={.rax=KSEC_NtMapViewOfSection,.cs=0x23,.rsp=TOP-104,
                   .rip=kwin_invoke_address(KSEC_NtMapViewOfSection)+7};
    C(!kwin_ff_sections_call(&a.sec,&b.p,&r));
    r.cs=0; C(!kwin_ff_sections_call(&a.sec,&a.p,&r));
    r.cs=0x23; ++r.rip; C(!kwin_ff_sections_call(&a.sec,&a.p,&r));
    --r.rip; r.rsp=TOP-72; C(!kwin_ff_sections_call(&a.sec,&a.p,&r));
    r.rsp=TOP-104; r.rax=KFFH_NtClose; C(!kwin_ff_sections_call(&a.sec,&a.p,&r));
    for (u32 j=0;j<KWIN_VM_SEC_COUNT;j++) {
        u64 h=MAKE(&a,PG,4);
        C(h && MAP(&a,h,4,0,0)==WIN+j*CAP && ONE(&a,CloseHandle,h));
    }
    C(!a.h.active && !MAKE(&a,PG,4) && error(&a)==8);
    for (u32 j=0;j<KWIN_VM_SEC_COUNT;j++) C(!NT_DROP(&a,WIN+j*CAP));
    for (u32 j=0;j<KWIN_VM_SEC_COUNT;j++) C(MAKE(&a,PG,4));
    C(!MAKE(&a,PG,4) && error(&a)==8);
    u64 h=MAKE(&b,PG,4);
    for (u32 j=0;j<KWIN_VM_SEC_COUNT;j++) C(MAP(&b,h,4,0,0)==WIN+j*CAP);
    C(!MAP(&b,h,4,0,0) && error(&b)==8);
    /* Deliberately tear down with lingering handles and views. */
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    setup(&a,42); setup(&b,72);
    aliases(); native(); controls();
    tear(&a);tear(&b);
    C(!live);
    printf("Section broker: %u checks, 2 isolated VMs, coherent NX aliases, no live allocations.\n",tests);
}
