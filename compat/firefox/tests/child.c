/* Win64 ABI tests for two simultaneous unsigned scratch process contexts.
 * Uses real kernel code and VM page ownership; there is no PE execution. */
#include "compat/firefox/kwin_ff_job.h"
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
struct proc { struct kwin_process p; struct kwin_ff_handles h; struct kwin_crtinit crt; struct kwin_ff_job job; };
static struct proc a,b;
static u64 ticks;
u64 time_ms(void) { return ticks; }
bool kwin_wait_tick(void) { ++ticks; return ticks<500; }
static void setup(struct proc *s,u32 pid) {
    *s=(struct proc){0};
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_ff_handles_enable(&s->h,vm));
    C(kwin_invoke_map(vm));
    C(kwin_ff_handles_enable(&s->h,vm));
    C(!kwin_ff_handles_enable(&s->h,vm));
    C(!kwin_ff_job_enable(&s->job,&s->h,&s->crt));
    C(kwin_crtinit_enable(&s->crt,vm));
    C(kwin_ff_job_enable(&s->job,&s->h,&s->crt));
    C(!kwin_ff_job_enable(&s->job,&s->h,&s->crt));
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
    if (s==&a) return;
    C(kwin_vm_seal(vm) && kwin_process_ready(&s->p));
    C(kwin_vm_section_init(vm,0,2,true));
    C(kwin_vm_section_bind(vm,0,0,0,2,RW));
    C(kwin_vm_section_bind(vm,1,0,0,2,RW));
}
static void tear(struct proc *s) {
    kwin_vm *vm=s->p.vm;
    kwin_crtinit_release(&s->crt);
    C(!kwin_ff_job_import(&s->job,"kernel32.dll","CreateJobObjectW",0));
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
static const struct pair { const char *dll, *name; u32 op; unsigned image; } pairs[]={
#include <child_rows.inc>
};
static struct regs frame(u32 op,u64 x,u64 y,u64 z,u64 w) {
    return (struct regs){.cs=0x23,.ss=0x1b,.vec=0x80,.rflags=0x202,
                         .rax=op,.rip=kwin_invoke_address(op)+7,.rsp=TOP-104,
                         .rcx=x,.rdx=y,.r8=z,.r9=w};
}
static struct regs invoke(u32 id,u64 x,u64 y,u64 z,u64 w,u64 u) {
    struct regs r=frame(id,x,y,z,w);
    C(kwin_vm_write(a.p.vm,r.rsp+40,&u,8));
    C(kwin_ff_job_call(&a.job,&a.p,&r));
    return r;
}
#define JOB(n,x,y) invoke(KFJ_##n,x,y,0,0,0).rax
#define NEW() JOB(CreateJobObjectW,0,0)
#define SELF(r) invoke(KFJ_OpenProcess,r,0,40,0,0).rax
#define Q(h,c,n) invoke(KFJ_QueryInformationJobObject,h,c,LOW,n,OUT).rax
#define S(h,c,n) invoke(KFJ_SetInformationJobObject,h,c,LOW,n,0).rax
#define CLOSE(h) ONE(&a,CloseHandle,h)
static void put(u64 at,u64 v) { C(kwin_vm_write(a.p.vm,at,&v,8)); }
static u64 get(u64 at) { u64 v; C(kwin_vm_read(a.p.vm,&v,at,8)); return v; }
static u64 copy(u64 h,u32 rights) {
    C(!NT(NtDuplicateObject,h,OUT,rights,0));
    return output();
}
#define A_LIST (LOW+0x800u)
#define A_ARG (LOW+0x400u)
#define A_BITS (LOW+0x480u)
#define A_NEW(at,n,flags) invoke(KFJ_InitializeProcThreadAttributeList,at,n,flags,OUT,0).rax
#define A_SET(key,input,bytes) invoke(KFJ_UpdateProcThreadAttribute,A_LIST,0,key,input,bytes).rax
#define A_FREE(at) invoke(KFJ_DeleteProcThreadAttributeList,at,0,0,0,0).rax
#include "../kwin_ff_child.h"
#include "../kwin_ff_childlock.h"
#include "../kwin_ff_thread.h"
#include "../kwin_ff_wait.h"
#define SI (LOW+8192)
#define PI (SI+128)
static struct kwin_ff_child *slot;
static bool granted,terminal;
static u8 fx[512];
static bool permit(void *ctx,const struct kwin_process *child,u64 entry,const struct regs *r) {
    C(ctx==&a && child==&b.p && entry==APP+PG);
    return granted && (!r || (terminal && r->rax==KFC_ExitProcess));
}
static void open_slot(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    setup(&a,40);setup(&b,60);
    granted=false;terminal=false;
    C(!kwin_ff_child_open(&a.job,&a.p,&b.p,APP+PG,permit,&a));
    granted=true;
    C(!kwin_ff_child_open(&a.job,&a.p,&a.p,APP+PG,permit,&a));
    C(!kwin_ff_child_open(&a.job,&a.p,&b.p,APP,permit,&a));
    slot=kwin_ff_child_open(&a.job,&a.p,&b.p,APP+PG,permit,&a);
    C(slot && !kwin_ff_child_bind(slot));
    unsigned matches=0;
    for (unsigned j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair *x=pairs+j;
        const u64 va=kwin_ff_child_import(slot,x->dll,x->name,0);
        C(va==kwin_invoke_address(x->op));
        if (va) { C(!x->image && x->op==KFC_CreateProcessW);++matches; }
    }
    C(ARRAY_LEN(pairs)==806 && matches==1);
    C(!kwin_ff_child_import(slot,"kernel32.dll","CreateProcessW",1));
    C(!kwin_ff_child_import(slot,"kernel32.dll","CreateProcessA",0));
    C(kwin_vm_seal(a.p.vm));
    C(!kwin_ff_child_import(slot,"kernel32.dll","CreateProcessW",0));
    C(kwin_ff_child_bind(slot) && !kwin_ff_child_bind(slot));
    C(kwin_ff_child_import(slot,"kernel32.dll","CreateProcessW",0)==kwin_invoke_address(0x352));
    C(!kwin_ff_child_current(slot)); /* still in kernel CR3 */
    kwin_vm_test_cr3=kwin_vm_cr3(a.p.vm);
    C(kwin_ff_child_current(slot)==&a.p && kwin_ff_child_drained(slot));
    put(SI,104);
}
static struct kwin_ff_child_stats close_slot(void) {
    struct kwin_ff_child_stats stats;
    kwin_ff_child_close(slot,&stats);
    kwin_vm_test_cr3=virt_to_phys(root);
    tear(&a);tear(&b);C(!live);
    return stats;
}
static struct regs service(u32 op,u64 x,u64 y,u64 z) {
    struct regs r=frame(op,x,y,z,0);
    bool claimed=false;
    C(kwin_ff_child_call(slot,&a.p,&r,&claimed) && claimed);
    return r;
}
static struct regs launch(u64 path,u64 cmd,u64 inherit,u64 flags,u64 si,u64 pi) {
    u64 extras[]={inherit,flags,0,0,si,pi};
    C(kwin_vm_write(a.p.vm,TOP-64,extras,sizeof extras));
    return service(KFC_CreateProcessW,path,cmd,0);
}
static void rotate(struct regs *r,struct proc *to) {
    struct kwin_resume next={0};
    C(kwin_ff_child_schedule(slot,r,fx,&next));
    if (next.vm) {
        C(next.vm==to->p.vm && next.teb==to->p.layout.teb);
        C(!kwin_ff_child_current(slot)); /* old CR3 before hardware handoff */
        kwin_vm_test_cr3=kwin_vm_cr3(to->p.vm);
    }
    C(kwin_ff_child_current(slot)==&to->p);
}
static void authorizations(void) {
    open_slot();
    const u64 path=a.p.layout.image_path,cmd=a.p.layout.command_line;
    struct regs r=frame(KFC_CreateProcessW,path,cmd,0,0);
    bool claimed=false;
    C(!kwin_ff_child_call(slot,&b.p,&r,&claimed));
    r.rip++;C(!kwin_ff_child_call(slot,&a.p,&r,&claimed));
    C(!launch(path,cmd,1,4,SI,PI).rax && error(&a)==50);
    C(!launch(path,cmd,0,0x1000004,SI,PI).rax && error(&a)==50);
    C(!launch(path,cmd,0,4,SI,APP).rax && error(&a)==998);
    C(!launch(path,cmd,0,4,SI,SI+8).rax && error(&a)==87);
    C(!launch(path,cmd,0,4,SI,TOP-64).rax && error(&a)==87);
    C(!launch(path,cmd,0,4,TOP-16,PI).rax && error(&a)==998);
    put(SI+56,0x100);
    C(!launch(path,cmd,0,4,SI,PI).rax && error(&a)==50);
    put(SI+56,0);
    C(!launch(path+2,cmd,0,4,SI,PI).rax && error(&a)==5);
    C(!launch(0,cmd+2,0,4,SI,PI).rax && error(&a)==5);
    C(!launch(0,0,0,4,SI,PI).rax && error(&a)==5);
    granted=false;
    C(!launch(path,cmd,0,4,SI,PI).rax && error(&a)==5);
    granted=true;
    C(!a.h.active && !get(PI) && kwin_ff_child_drained(slot));
    u64 job=NEW(),self=SELF(0x101);
    C(job && self && JOB(AssignProcessToJobObject,job,self));
    C(!launch(path,cmd,0,4,SI,PI).rax && error(&a)==5);
    C(!close_slot().launches);
}
static void lifecycle(void) {
    open_slot();
    const u64 path=a.p.layout.image_path,cmd=a.p.layout.command_line;
    put(OUT,1024);C(A_NEW(A_LIST,3,0));
    put(A_BITS,1);put(A_BITS+8,1);put(A_BITS+16,0x8664);
    C(A_SET(0x20007,A_BITS,8) && A_SET(0x2000e,A_BITS+8,4) && A_SET(0x20019,A_BITS+16,2));
    put(SI,112);put(SI+104,A_LIST);
    put(A_BITS,0);
    C(!launch(path,cmd,0,0x80404,SI,PI).rax && error(&a)==50);
    put(A_BITS,1);
    struct regs r=launch(path,cmd,0,0x80404,SI,PI);
    C(r.rax==1 && a.h.active==2 && !kwin_ff_child_drained(slot));
    u64 hp=get(PI),ht=get(PI+8);
    C(hp!=ht && (u32)get(PI+16)==60 && (u32)(get(PI+16)>>32)==61);
    C(!launch(path,cmd,0,0x80404,SI,PI).rax && error(&a)==5);
    C(!JOB(TerminateProcess,hp,77) && error(&a)==6);
    u32 tid,status;C(kwin_ffh_thread_query(&a.h,ht,8,&tid,&status)==5);
    C(service(KFJ_GetExitCodeProcess,hp,OUT,0).rax && (u32)output()==259);
    C(service(KFWS_GetExitCodeThread,ht,OUT,0).rax && (u32)output()==259);
    C(service(KWIN_FF_WAIT_OP,hp,0,0).rax==258);
    C(service(KWIN_FF_WAIT_OP,hp,UINT32_MAX,0).rax==UINT32_MAX && error(&a)==1131);
    C(service(KFT_ResumeThread,hp,0,0).rax==UINT32_MAX && error(&a)==6);
    u64 read=copy(hp,0x1000),sync=copy(ht,0x100000);
    C(service(KWIN_FF_WAIT_OP,read,0,0).rax==UINT32_MAX && error(&a)==5);
    C(service(KFT_ResumeThread,sync,0,0).rax==UINT32_MAX && error(&a)==5);
    C(service(KFWS_WaitForSingleObjectEx,ht,0,1).rax==UINT32_MAX && error(&a)==50);
    r=service(KWIN_FF_WAIT_OP,hp,2,0);
    rotate(&r,&a);C(r.rax==258);
    C(service(KFT_ResumeThread,ht,0,0).rax==1);
    C(service(KFT_ResumeThread,ht,0,0).rax==0);
    C(CLOSE(hp) && CLOSE(ht));
    r=service(KWIN_FF_WAIT_OP,sync,500,0);
    memset(fx,0x96,sizeof fx);
    rotate(&r,&b);
    C(r.rip==APP+PG && r.rsp==b.p.layout.rsp && !r.rax && !r.rcx && !r.rdx);
    C(fx[0]==0x7f && fx[1]==3 && fx[24]==0x80 && fx[25]==0x1f && !fx[128]);
    bool claimed=false;
    r=frame(KFC_CreateProcessW,path,cmd,0,0);
    C(kwin_ff_child_call(slot,&b.p,&r,&claimed) && claimed && !r.rax && error(&b)==5);
    r=frame(KFC_ExitProcess,0x92312001,0,0,0);
    C(!kwin_ff_child_call(slot,&b.p,&r,&claimed));
    terminal=true;
    C(kwin_ff_child_call(slot,&b.p,&r,&claimed) && claimed);
    C(!kwin_ff_child_drained(slot));
    rotate(&r,&a);
    C(!r.rax && fx[0]==0x96 && fx[24]==0x96 && fx[511]==0x96);
    C(service(KWIN_FF_WAIT_OP,sync,0,0).rax==0);
    C(service(KFJ_GetExitCodeProcess,read,OUT,0).rax && (u32)output()==0x92312001);
    C(CLOSE(read) && CLOSE(sync) && !a.h.active && kwin_ff_child_drained(slot));
    struct kwin_ff_child_stats stats=close_slot();
    C(stats.started && stats.retired && stats.switches==2 && stats.observed==2);
    C(stats.launches==1 && stats.resumes==1 && stats.waits==2 && stats.wakes==2);
}
static void restricted(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    setup(&a,40);setup(&b,60);
    C(kwin_vm_seal(a.p.vm));
    const u64 path=a.p.layout.image_path,cmd=a.p.layout.command_line;
    struct regs r=frame(KFC_CreateProcessW,path,cmd,0,0);
    u64 extras[]={0,0x404,0,0,SI,PI};
    put(r.rsp,APP+PG);
    put(SI,104);
    put(PI,0x55443322);put(PI+8,0x99775533);put(PI+16,0x77665599);
    C(kwin_vm_write(a.p.vm,r.rsp+40,extras,sizeof extras));
#define LOCKED() kwin_ff_child_restricted(&a.job,&a.p,&r,KFC_ROLE_EXE_NO_CHILD)
    C(!LOCKED());
    kwin_vm_test_cr3=kwin_vm_cr3(a.p.vm);
    C(!kwin_ff_child_restricted(&a.job,&a.p,&r,KFC_ROLE_NONE));
    C(!kwin_ff_child_restricted(&b.job,&a.p,&r,KFC_ROLE_EXE_NO_CHILD));
    C(!kwin_ff_child_restricted(&a.job,&b.p,&r,KFC_ROLE_EXE_NO_CHILD));
    r.rip++; C(!LOCKED()); r.rip--;
    r.cs=0x8; C(!LOCKED()); r.cs=0x23;
    r.rflags|=0x3000u; C(!LOCKED()); r.rflags=0x202;
    r.vec=32; C(!LOCKED()); r.vec=0x80;
    put(r.rsp,PI); C(!LOCKED()); put(r.rsp,APP+PG);
    const struct regs valid=r;
#define REFUSED(e) do { \
    C(LOCKED() && !r.rax && error(&a)==(e)); \
    C(!a.h.active && !a.h.assigned_job && get(PI)==0x55443322 && \
      get(PI+8)==0x99775533 && get(PI+16)==0x77665599); \
    r=valid; \
} while(0)
    REFUSED(367);
    r.rdx=0;REFUSED(367);
    r.rcx=0;REFUSED(367);
    r.rcx=0;r.rdx=0;REFUSED(87);
    r.rcx=TOP-1; REFUSED(998);
    r.rdx=APP; REFUSED(998);
    r.r8=LOW; REFUSED(50);
    r.r9=LOW; REFUSED(50);
    put(r.rsp+40,1); REFUSED(50); put(r.rsp+40,0);
    put(r.rsp+48,0x1000004); REFUSED(50); put(r.rsp+48,0x404);
    put(r.rsp+56,LOW); REFUSED(50); put(r.rsp+56,0);
    put(r.rsp+64,a.p.layout.directory); REFUSED(367);
    put(r.rsp+64,TOP); REFUSED(998); put(r.rsp+64,0);
    put(r.rsp+72,TOP-32); REFUSED(998); put(r.rsp+72,SI);
    put(r.rsp+80,r.rsp); REFUSED(87); put(r.rsp+80,PI);
    put(SI+56,0x100); REFUSED(50); put(SI+56,0);
    put(SI,112); REFUSED(87);
    put(r.rsp+48,0x80404); REFUSED(50);
    put(r.rsp+48,0);
    put(OUT,1024); C(A_NEW(A_LIST,1,0));
    put(A_BITS,1); C(A_SET(0x20007,A_BITS,8));
    put(r.rsp+40,0); put(r.rsp+48,0x80404);
    put(SI+104,A_LIST); REFUSED(367);
    put(A_BITS,0); REFUSED(50);
    put(A_BITS,1); C(A_FREE(A_LIST)==0); REFUSED(50);

    /* Denial-only endpoints. The only permitted effects are LastError of
     * the caller and its FALSE/NULL ABI return. Check live, invalid, wrong
     * type, stale and foreign handles and malformed supervisor frames. */
    u64 self=SELF(0x1000),event=EVENT(&a,0,0);
    C(self && event && self!=event);
    u64 stale=SELF(0x1000);
    C(stale && stale!=self && CLOSE(stale));
    const u64 roles[]={UINT64_MAX,self,event,stale,0,UINT64_MAX-1};
    const u32 restricted_ops[]={KFX_DENY_WRITE,KFX_DENY_THREAD};
    for (u32 j=0;j<2;j++) for (u32 k=0;k<6;k++) {
        struct regs q=frame(restricted_ops[j],roles[k],UINT64_MAX,0,UINT64_MAX);
        put(q.rsp,APP+PG);
        put(q.rsp+40,OUT);
        put(OUT,0xc0ffeedead);
        const u32 handles=a.h.active;
        C(!kwin_ff_no_remote(&a.job,&a.p,&q,KFC_ROLE_NONE));
        C(!kwin_ff_no_remote(&b.job,&a.p,&q,KFC_ROLE_EXE_NO_CHILD));
        C(!kwin_ff_no_remote(&a.job,&b.p,&q,KFC_ROLE_EXE_NO_CHILD));
        q.rip++; C(!kwin_ff_no_remote(&a.job,&a.p,&q,KFC_ROLE_EXE_NO_CHILD)); q.rip--;
        q.rflags|=0x100; C(!kwin_ff_no_remote(&a.job,&a.p,&q,KFC_ROLE_EXE_NO_CHILD)); q.rflags=0x202;
        put(q.rsp,LOW); C(!kwin_ff_no_remote(&a.job,&a.p,&q,KFC_ROLE_EXE_NO_CHILD)); put(q.rsp,APP+PG);
        C(kwin_ff_no_remote(&a.job,&a.p,&q,KFC_ROLE_EXE_NO_CHILD));
        C(!q.rax && error(&a)==(k<2?5u:6u) && a.h.active==handles && output()==0xc0ffeedead);
    }
    C(CLOSE(self) && CLOSE(event) && !a.h.active);
#undef REFUSED
#undef LOCKED
    kwin_vm_test_cr3=virt_to_phys(root);
    tear(&a);tear(&b);C(!live);
}
static void preemption(void) {
    open_slot();
    struct regs r=launch(a.p.layout.image_path,0,0,0,SI,PI);
    C(r.rax==1 && a.h.active==2);
    u64 hp=get(PI),ht=get(PI+8);
    C(hp && ht && hp!=ht);
    r.vec=32;
    rotate(&r,&b); C(r.rip==APP+PG && r.rsp==b.p.layout.rsp);
    r.vec=32; r.rbx=0x70b0;
    rotate(&r,&a); C(r.rax==1 && r.vec==32 && !r.rbx);
    C(service(KFJ_GetExitCodeProcess,hp,OUT,0).rax && (u32)output()==259);
    C(service(KWIN_FF_WAIT_OP,hp,0,0).rax==258);
    r.vec=32;
    rotate(&r,&b); C(r.rbx==0x70b0);
    r=frame(KFC_ExitProcess,0xabcd,0,0,0);
    bool claimed=false; terminal=true;
    C(kwin_ff_child_call(slot,&b.p,&r,&claimed) && claimed);
    rotate(&r,&a); C(r.rax==1 && !r.rbx);
    C(service(KFJ_GetExitCodeProcess,hp,OUT,0).rax && (u32)output()==0xabcd);
    C(service(KFWS_GetExitCodeThread,ht,OUT,0).rax && (u32)output()==0xabcd);
    C(service(KWIN_FF_WAIT_OP,hp,0,0).rax==0);
    C(service(KFT_ResumeThread,ht,0,0).rax==UINT32_MAX && error(&a)==6);
    C(CLOSE(hp) && CLOSE(ht) && !a.h.active && kwin_ff_child_drained(slot));
    struct kwin_ff_child_stats stats=close_slot();
    C(stats.started && stats.retired && stats.switches==4 && stats.observed==4);
    C(stats.launches==1 && !stats.resumes && !stats.waits && !stats.wakes);
}
static void capacity(void) {
    open_slot();
    for (u32 j=1;j<KWIN_FFH_CAP;j++) C(EVENT(&a,0,0));
    C(!launch(0,a.p.layout.command_line,0,0,SI,PI).rax && error(&a)==8);
    C(a.h.active==KWIN_FFH_CAP-1 && !get(PI) && !get(PI+8));
    C(!close_slot().launches);
}
int main(void) {
    authorizations();lifecycle();preemption();capacity();restricted();
    printf("Isolated child: PASS %u (1/806 conditional slot; two VMs, no PE execution)\n",tests);
    return 0;
}
