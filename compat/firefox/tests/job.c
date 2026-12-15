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
u64 time_ms(void) { return 100; }
static bool no_calls(void *ctx,const kwin_vm *owner,u64 dest) {
    (void)ctx; (void)owner; (void)dest;
    return false;
}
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
#include <job_rows.inc>
};
static void names(void) {
    unsigned totals[5]={0},hits[5]={0};
    const unsigned counts[]={324,235,185,35,27},admitted[]={11,1,0,0,0};
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair e=pairs[i];
        ++totals[e.image];
        u64 va=kwin_ff_job_import(&a.job,e.dll,e.name,0);
        C(va==kwin_invoke_address(e.op));
        C(!kwin_ff_job_import(&a.job,e.dll,e.name,1));
        if (va) {
            C(kwin_ff_job_op(e.op) && !kwin_ff_handles_op(e.op));
            C(kwin_vm_check(a.p.vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(a.p.vm,va,1,KWIN_VM_W));
            ++hits[e.image];
        }
    }
    for (unsigned i=0;i<5;i++) C(totals[i]==counts[i] && hits[i]==admitted[i]);
    C(!kwin_ff_job_import(&a.job,"ntdll.dll","TerminateProcess",0));
    C(!kwin_ff_job_import(&a.job,"api-ms-win-core-processthreads-l1-1-0.dll","OpenProcess",0));
    C(!kwin_ff_job_import(&a.job,"kernel32.dll","TerminateJob",0));
}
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
static void guest_exit(struct regs r,u32 code) {
    C(r.rbx==code && r.rip>=KWIN_CRTINIT_RETURN && r.rip<KWIN_CRTINIT_RETURN+PG-7);
    C(kwin_crtinit_exited(&a.crt,a.p.vm,r.rip+7,code)==KCRT_NT_STOP);
    C(kwin_crtinit_exited(&a.crt,a.p.vm,r.rip+8,code)==KCRT_NOT_EXITED);
    C(kwin_crtinit_exited(&a.crt,a.p.vm,r.rip+7,code+1)==KCRT_NOT_EXITED);
    C(kwin_vm_check(a.p.vm,r.rip,7,RX) && !kwin_vm_check(a.p.vm,r.rip,1,KWIN_VM_W));
    C(!kwin_ff_job_call(&a.job,&a.p,&r)); /* new PC isn't an import */
}
static void process(void) {
    setup(&a,40); setup(&b,60);
    names();
    struct regs bad=frame(KFJ_OpenProcess,1,0,40,0);
    C(!kwin_ff_job_call(&a.job,&b.p,&bad));
    bad.cs=8; C(!kwin_ff_job_call(&a.job,&a.p,&bad));
    bad.cs=0x23; ++bad.rip; C(!kwin_ff_job_call(&a.job,&a.p,&bad));
    C(!invoke(KFJ_OpenProcess,1,0,0,0,0).rax && error(&a)==87);
    C(!invoke(KFJ_OpenProcess,1,0,60,0,0).rax && error(&a)==5);
    C(!invoke(KFJ_OpenProcess,1,1,40,0,0).rax && error(&a)==50);
    C(!SELF(0x20) && error(&a)==5); /* no VM write access */
    C(!SELF(0xffffffff) && error(&a)==5);
    u64 p=SELF(0x101501),query=copy(p,0x400),stop=copy(p,1);
    C(p && query && stop);
    C(!JOB(GetExitCodeProcess,stop,OUT) && error(&a)==5);
    C(!JOB(GetExitCodeProcess,p,APP) && error(&a)==998);
    C(JOB(GetExitCodeProcess,p,OUT) && (u32)output()==259);
    C(JOB(GetExitCodeProcess,query,OUT) && (u32)output()==259);
    C(JOB(GetExitCodeProcess,UINT64_MAX,OUT) && (u32)output()==259);
    C(call(&a,KFFH_GetProcessHandleCount,p,OUT,0,0,0,0,0) && (u32)output()==3);
    C(!call(&a,KFFH_GetProcessHandleCount,stop,OUT,0,0,0,0,0) && error(&a)==5);
    C(!JOB(TerminateProcess,query,0xbeef) && error(&a)==5);
    C(!JOB(TerminateProcess,0,0xbeef) && error(&a)==6);
    C(CLOSE(p) && !JOB(TerminateProcess,p,1) && error(&a)==6);
    bad=frame(KFJ_TerminateProcess,stop,10,0,0);
    C(!kwin_ff_job_call(&a.job,&a.p,&bad)); /* no policy */
    C(kwin_crtinit_guard(&a.crt,&a,no_calls));
    bad.ss=0;
    C(!kwin_ff_job_call(&a.job,&a.p,&bad));
    guest_exit(invoke(KFJ_TerminateProcess,stop,0x1abcdef01,0,0,0),0xabcdef01);
    tear(&a); tear(&b); C(!live);
}
static void jobs(void) {
    setup(&a,40); setup(&b,60);
    C(kwin_crtinit_guard(&a.crt,&a,no_calls));
    C(!JOB(CreateJobObjectW,APP,0) && error(&a)==50);
    C(!JOB(CreateJobObjectW,0,APP) && error(&a)==50);
    C(!Q(0,3,16) && error(&a)==6);
    u64 h=NEW(),reader=copy(h,4),other=NEW(),p=SELF(0x101),event=EVENT(&a,0,0);
    C(h && reader && p && other && event);
    C(kwin_ff_job_allows_unattached_child(&a.job));
    C(!JOB(AssignProcessToJobObject,reader,p) && error(&a)==5);
    C(!JOB(AssignProcessToJobObject,h,SELF(1)) && error(&a)==5);
    C(!JOB(AssignProcessToJobObject,h,event) && error(&a)==6);
    C(!JOB(TerminateJobObject,reader,7) && error(&a)==5);
    C(JOB(TerminateJobObject,other,7)==1); /* empty */
    C(Q(reader,3,16) && (u32)output()==8 && !get(LOW));
    C(!Q(reader,2,63) && error(&a)==122);
    C(!Q(reader,1,144) && error(&a)==50);
    C(!invoke(KFJ_QueryInformationJobObject,h,2,LOW,64,LOW+4).rax && error(&a)==87);
    C(!invoke(KFJ_QueryInformationJobObject,h,2,KWIN_VM_SEC_BASE,64,
              KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES).rax && error(&a)==87);
    C(!invoke(KFJ_QueryInformationJobObject,h,2,LOW,64,APP).rax && error(&a)==998);
    C(!S(reader,2,64) && error(&a)==5);
    C(!S(h,2,63) && error(&a)==87);
    put(LOW+16,8); put(LOW+40,0);
    C(!S(h,2,64) && error(&a)==87);
    put(LOW+40,1);
    C(S(h,2,64));
    put(LOW+16,0x2000); /* unimplemented kill-on-close must not be accepted */
    C(!S(h,9,144) && error(&a)==50);
    C(Q(h,9,144) && (u32)output()==144 && get(LOW+16)==8 && get(LOW+40)==1);
    u64 port;
    C(!kwin_ffh_port_open(&a.h,&port));
    put(LOW,0x444); put(LOW+8,event);
    C(!S(h,7,16) && error(&a)==6);
    put(LOW+8,port); C(S(h,7,16) && !S(h,7,16) && error(&a)==87);
    C(JOB(AssignProcessToJobObject,h,p) && !kwin_ff_job_allows_unattached_child(&a.job));
    C(!JOB(AssignProcessToJobObject,other,p) && error(&a)==5);
    C(Q(h,3,16) && (u32)output()==16 && get(LOW)==UINT64_C(0x100000001) && get(LOW+8)==40);
    C(!Q(h,9,144) && error(&a)==50);
    C(Q(h,2,64) && (u32)output()==64 && get(LOW+16)==8 && get(LOW+40)==1);
    struct kwin_ffh_port *queue;
    C(!kwin_ffh_port_access(&a.h,port,&queue) && queue->count==1);
    C(queue->ring[0].bytes==6 && queue->ring[0].over==40 && queue->ring[0].key==0x444);
    C(CLOSE(port) && queue->active);
    put(LOW+8,0); C(S(h,7,16) && !queue->active);
    C(!kwin_ffh_port_open(&a.h,&port));
    put(LOW,0x333); put(LOW+8,port); C(S(h,7,16));
    C(!kwin_ffh_port_access(&a.h,port,&queue) && queue->count==1);
    C(queue->ring[0].bytes==6 && queue->ring[0].key==0x333);
    C(CLOSE(reader) && CLOSE(p));
    guest_exit(invoke(KFJ_TerminateJobObject,h,0x1234,0,0,0),0x1234);
    tear(&a); tear(&b); C(!live);
}
static void lifetime(void) {
    setup(&a,40);
    for (unsigned n=0;n<100;n++) {
        u64 job=NEW(),port;
        C(!kwin_ffh_port_open(&a.h,&port));
        put(LOW,99); put(LOW+8,port);
        C(S(job,7,16));
        C(CLOSE(port) && CLOSE(job));
        C(!a.h.active && !a.h.ports[0].active);
    }
    u64 h=NEW(),p;
    C(!kwin_ffh_port_open(&a.h,&p));
    put(LOW,99); put(LOW+8,p);
    C(S(h,7,16));
    for (unsigned n=0;n<KWIN_FFH_PACKETS;n++) C(!kwin_ffh_port_post(&a.h,p,n,0,0,0));
    C(!JOB(AssignProcessToJobObject,h,UINT64_MAX) && error(&a)==8);
    C(!a.h.assigned_job && Q(h,3,16) && !get(LOW));
    put(LOW+8,0); C(S(h,7,16));
    C(JOB(AssignProcessToJobObject,h,UINT64_MAX));
    C(CLOSE(h) && CLOSE(p) && !a.h.active);
    C(Q(0,3,16) && get(LOW+8)==40);
    C(!Q(h,3,16) && error(&a)==6);
    tear(&a); C(!live);
}
#define A_LIST (LOW+0x800u)
#define A_ARG (LOW+0x400u)
#define A_BITS (LOW+0x480u)
#define A_NEW(at,n,flags) invoke(KFJ_InitializeProcThreadAttributeList,at,n,flags,OUT,0).rax
#define A_SET(key,input,bytes) invoke(KFJ_UpdateProcThreadAttribute,A_LIST,0,key,input,bytes).rax
#define A_FREE(at) invoke(KFJ_DeleteProcThreadAttributeList,at,0,0,0,0).rax
static void attributes(void) {
    setup(&a,40); setup(&b,60);
    struct kwin_ff_attr_spec spec={0};
    C(!kwin_ff_job_attributes(&a.job,A_LIST,&spec));
    C(!A_NEW(0,0,0) && error(&a)==87);
    C(!A_NEW(0,1,1) && error(&a)==87);
    C(!A_NEW(0,9,0) && error(&a)==87);
    C(!A_NEW(0,4,0) && error(&a)==122 && output()==120);
    put(OUT,119);
    C(!A_NEW(A_LIST,4,0) && error(&a)==122 && output()==120 && !get(A_LIST));
    C(!A_NEW(A_LIST+1,4,0) && error(&a)==87);
    C(!A_NEW(APP,4,0) && error(&a)==998);
    C(!invoke(KFJ_InitializeProcThreadAttributeList,0,4,0,APP,0).rax && error(&a)==998);
    C(A_NEW(A_LIST,4,0) && output()==120);
    C(!A_NEW(A_LIST,4,0) && error(&a)==87);
    C(!A_NEW(A_LIST+8,4,0) && error(&a)==87);
    C(kwin_ff_job_attributes(&a.job,A_LIST,&spec) && !spec.job && !spec.deny_children);
    C(!kwin_ff_job_attributes(&b.job,A_LIST,&spec));
    C(!A_SET(0x20000,A_ARG,8) && error(&a)==50); /* no parent substitution */
    C(!A_SET(0x20002,A_ARG,8) && error(&a)==50); /* no inheritance */
    C(!A_SET(0x20007,A_BITS,12) && error(&a)==87);
    C(!A_SET(0x20007,TOP-1,4) && error(&a)==998);
    put(A_BITS,2);
    C(!A_SET(0x20007,A_BITS,8) && error(&a)==50);
    put(A_BITS,1); put(A_BITS+8,0x100);
    C(!A_SET(0x20007,A_BITS,16) && error(&a)==50);
    put(A_BITS+8,0);
    C(A_SET(0x20007,A_BITS,16));
    C(!A_SET(0x20007,A_BITS,4) && error(&a)==183);
    C(kwin_ff_job_attributes(&a.job,A_LIST,&spec) && spec.require_dep);
    C(!A_SET(0x2000e,A_LIST+8,4) && error(&a)==87); /* generation == 1 */
    put(A_BITS+16,2);
    C(!A_SET(0x2000e,A_BITS+16,4) && error(&a)==50);
    put(A_BITS+16,1);
    C(A_SET(0x2000e,A_BITS+16,4));
    put(A_BITS+24,0x14c);
    C(!A_SET(0x20019,A_BITS+24,2) && error(&a)==50);
    put(A_BITS+24,0x8664);
    C(A_SET(0x20019,A_BITS+24,2));
    const u64 h=NEW(),reader=copy(h,4);
    put(A_ARG,reader);
    C(!A_SET(0x2000d,A_ARG,8) && error(&a)==5);
    put(A_ARG,h);
    C(A_SET(0x2000d,A_ARG,8));
    C(kwin_ff_job_attributes(&a.job,A_LIST,&spec));
    C(spec.machine==0x8664 && spec.job==h && spec.require_dep && spec.deny_children);
    put(A_BITS,0);
    C(!kwin_ff_job_attributes(&a.job,A_LIST,&spec)); /* changed referenced value */
    put(A_BITS,1);
    const u64 mirror=get(A_LIST);
    put(A_LIST,0);
    C(!kwin_ff_job_attributes(&a.job,A_LIST,&spec));
    C(!A_SET(0x2000e,A_ARG,4) && error(&a)==87);
    put(A_LIST,mirror);
    C(kwin_ff_job_attributes(&a.job,A_LIST,&spec));
    C(CLOSE(h) && !kwin_ff_job_attributes(&a.job,A_LIST,&spec));
    C(!A_FREE(A_LIST) && !get(A_LIST) && !get(A_LIST+8));
    struct regs bad=frame(KFJ_DeleteProcThreadAttributeList,A_LIST,0,0,0);
    C(!kwin_ff_job_call(&a.job,&a.p,&bad)); /* already freed */
    put(OUT,1024);
    C(A_NEW(A_LIST,1,0) && output()==48 && get(A_LIST+8)==2);
    C(A_SET(0x20007,A_BITS,4));
    C(!A_SET(0x2000e,A_BITS+16,4) && error(&a)==122);
    C(!A_FREE(A_LIST));
    put(OUT,1024);
    C(A_NEW(A_LIST,1,0));
    put(A_BITS,UINT64_C(1)|(UINT64_C(1)<<36));
    C(A_SET(0x20007,A_BITS,8));
    C(kwin_ff_job_attributes(&a.job,A_LIST,&spec) && spec.require_dep && spec.require_static_code);
    C(!A_FREE(A_LIST));
    put(OUT,1024);
    C(A_NEW(KWIN_VM_SEC_BASE,2,0));
    C(!A_NEW(KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES,2,0) && error(&a)==87);
    C(!A_FREE(KWIN_VM_SEC_BASE));
    for (unsigned i=0;i<KWIN_FF_ATTR_LISTS;i++) C(A_NEW(A_LIST+i*64,1,0));
    C(!A_NEW(A_LIST+0x600,1,0) && error(&a)==8);
    for (unsigned i=0;i<KWIN_FF_ATTR_LISTS;i++) C(!A_FREE(A_LIST+i*64));
    tear(&a); tear(&b); C(!live);
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    process(); jobs(); lifetime(); attributes();
    printf("Job checks: PASS %u (11 Firefox + 1 mozglue slots, real broker and terminal, no PE execution)\n",tests);
}
