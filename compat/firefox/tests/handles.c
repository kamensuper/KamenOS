/* Win64 ABI tests for two simultaneous unsigned scratch process contexts.
 * Uses real kernel code and VM page ownership; there is no PE execution. */
#include "compat/firefox/kwin_ff_handles.h"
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
struct proc { struct kwin_process p; struct kwin_ff_handles h; };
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
    C(kwin_vm_seal(vm) && kwin_process_ready(&s->p));
}
static void tear(struct proc *s) {
    kwin_vm *vm=s->p.vm;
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
static void tests_abi(void) {
    u64 x=EVENT(&a,0,1),y=EVENT(&b,1,1);
    C(x && y && x!=y);
    bool state;
    C(kwin_ff_event_try(&a.h,x,&state) && state);
    C(kwin_ff_event_try(&a.h,x,&state) && !state);
    C(kwin_ff_event_try(&b.h,y,&state) && state);
    C(kwin_ff_event_try(&b.h,y,&state) && state);
    C(!kwin_ff_event_try(&a.h,y,&state));
    C(COUNT() && (u32)output()==1);
    C(SET(x,2,2));
    C(kwin_process_write_error(&a.p,0xdead));
    C(ONE(&a,NtClose,x)==0xc0000235 && error(&a)==0xdead && a.h.active==1);
    C(ONE(&a,NtClose,y)==0xc0000008 && error(&a)==0xdead && b.h.active==1);
    C(ONE(&a,NtClose,x|(1ull<<32))==0xc0000008);
    C(ONE(&a,NtClose,UINT64_MAX)==0xc0000008);
    C(ONE(&a,NtClose,0)==0xc0000008);
    C(!ONE(&a,CloseHandle,x) && error(&a)==6);
    C(!SET(x,1,1) && error(&a)==50);
    C(!SET(x,8,8) && error(&a)==87);
    C(SET(x,2,0));
    C(kwin_process_write_error(&a.p,0xabc));
    C(!NT(NtDuplicateObject,x,OUT,0,2) && error(&a)==0xabc);
    u64 dup=output();
    C(dup && dup!=x && a.h.active==2);
    C(ONE(&a,SetEvent,dup) && kwin_ff_event_try(&a.h,x,&state) && state);
    C(kwin_ff_event_try(&a.h,dup,&state) && !state);
    C(!ONE(&a,NtClose,x) && error(&a)==0xabc);
    C(!ONE(&a,CloseHandle,x) && error(&a)==6);
    C(!NT(NtDuplicateObject,dup,OUT,0x100000,0));
    u64 limited=output();
    C(!ONE(&a,SetEvent,limited) && error(&a)==5);
    C(ONE(&a,SetEvent,dup) && kwin_ff_event_try(&a.h,limited,&state) && state);
    C(NT(NtDuplicateObject,limited,OUT,2,0)==0xc0000022 && output()==limited);
    C(NT(NtDuplicateObject,dup,APP,0,2)==0xc0000005 && a.h.active==2);
    C(NT(NtDuplicateObject,dup,TOP-4,0,2)==0xc0000005 && a.h.active==2);
    C(NT(NtDuplicateObject,dup,OUT,0,3)==0xc00000bb);
    C(call(&a,KFFH_NtDuplicateObject,UINT64_MAX,dup,y,OUT,0,0,2)==0xc0000008);
    C(!call(&a,KFFH_DuplicateHandle,UINT64_MAX,dup,UINT64_MAX,OUT,0,1,2) && error(&a)==50);
    C(NT(DuplicateHandle,limited,OUT,0,2));
    u64 third=output();
    C(third && third!=x && third!=limited && third!=dup);
    C(ONE(&a,CloseHandle,dup) && ONE(&a,CloseHandle,limited));
    C(kwin_ff_event_try(&a.h,third,&state) && !state);
    C(!ONE(&a,NtClose,third) && COUNT() && (u32)output()==0);
    C(!call(&a,KFFH_CreateEventW,0,0,0,LOW,0,0,0) && error(&a)==50);
    C(!call(&a,KFFH_GetProcessHandleCount,UINT64_MAX,APP,0,0,0,0,0) && error(&a)==998);
    C(!call(&a,KFFH_GetProcessHandleCount,y,OUT,0,0,0,0,0) && error(&a)==6);
    struct regs trap={.cs=0x23,.rax=KFFH_NtClose,.rcx=y,
                      .rip=kwin_invoke_address(KFFH_NtClose)+7,.rsp=TOP-104};
    C(!kwin_ff_handles_call(&a.h,&b.p,&trap));
    trap.cs=0x8;
    C(!kwin_ff_handles_call(&b.h,&b.p,&trap));
    trap.cs=0x23; ++trap.rip;
    C(!kwin_ff_handles_call(&b.h,&b.p,&trap));
    --trap.rip;trap.rsp=TOP-8;
    C(!kwin_ff_handles_call(&b.h,&b.p,&trap) && b.h.active==1);
    C(ONE(&b,CloseHandle,y));
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *bad=kwin_vm_create();
    C(bad && kwin_vm_map(bad,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_ff_handles_enable(&a.h,bad));
    kwin_vm_destroy(bad);
    C(!live);
    setup(&a,1001);setup(&b,2001);
    C(kwin_ff_handles_import(&a.h,"ntdll.dll","NtClose",0)==kwin_invoke_address(KFFH_NtClose));
    C(kwin_ff_handles_import(&a.h,"api-ms-win-core-handle-l1-1-0.dll","CloseHandle",0)==kwin_invoke_address(KFFH_CloseHandle));
    C(!kwin_ff_handles_import(&a.h,"kernel32.dll","NtClose",0));
    C(!kwin_ff_handles_import(&a.h,"ntdll.dll","NtClose",2));
    C(!kwin_ff_handles_import(&a.h,"ntdll.dll","CloseHandle",0));
    C(!kwin_ff_handles_import(&a.h,"api-ms-win-core-handle-l1-1-1.dll","CloseHandle",0));
    C(!kwin_ff_handles_import(&a.h,"api-ms-win-core-handle-l1-1-0.dll","SetEvent",0));
    tests_abi();
    u64 metadata=0;
    u16 asset=42;
    bool signaled=false;
    C(!kwin_ffh_file_open(&a.h,5,0,&metadata) && !metadata);
    C(!kwin_ffh_file_open(&a.h,1,2,&metadata) && !metadata);
    for (u16 i=0;i<5;++i) {
        C(kwin_ffh_file_open(&a.h,i,i?0:0x100080,&metadata));
        C(kwin_ffh_file_lookup(&a.h,metadata,&asset) && asset==i);
        C(!kwin_ffh_file_lookup(&b.h,metadata,&asset));
        C(kwin_ff_event_access(&a.h,metadata)==6);
        C(!kwin_ff_event_try(&a.h,metadata,&signaled));
        C(!ONE(&a,SetEvent,metadata) && error(&a)==6);
        C(NT(DuplicateHandle,metadata,OUT,0,2));
        u64 alias=output();
        C(!ONE(&a,NtClose,metadata));
        C(!kwin_ffh_file_lookup(&a.h,metadata,&asset));
        C(kwin_ffh_file_lookup(&a.h,alias,&asset) && asset==i);
        C(ONE(&a,CloseHandle,alias));
        C(!kwin_ffh_file_lookup(&a.h,alias,&asset));
    }
    u64 evt=EVENT(&a,0,0);
    C(kwin_ff_event_access(&a.h,evt)==0);
    C(!kwin_ffh_file_lookup(&a.h,evt,&asset));
    C(NT(DuplicateHandle,evt,OUT,2,0));
    u64 limited=output();
    C(kwin_ff_event_access(&a.h,limited)==5);
    C(!kwin_ff_event_try(&a.h,limited,&signaled));
    C(ONE(&a,CloseHandle,evt) && ONE(&a,CloseHandle,limited));
    u64 prior=0,all[KWIN_FFH_CAP];
    for (u32 turn=0;turn<8;turn++) {
        for (u32 i=0;i<KWIN_FFH_CAP;i++) {
            all[i]=EVENT(&a,1,1);
            C(all[i]>prior && !(all[i]&3)); prior=all[i];
        }
        C(!EVENT(&a,0,0) && error(&a)==8);
        C(COUNT() && (u32)output()==KWIN_FFH_CAP);
        for (u32 i=0;i<KWIN_FFH_CAP;i++) {
            C(!ONE(&a,NtClose,all[i]));
            C(ONE(&a,NtClose,all[i])==0xc0000008);
        }
        C(!a.h.active);
    }
    C(EVENT(&a,0,0) && EVENT(&b,1,1));
    tear(&a);tear(&b);
    C(!live);
    printf("Handle broker: %u checks, two VMs, 2048 stale handles, zero live allocations.\n",tests);
}
