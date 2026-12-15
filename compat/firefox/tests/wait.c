/* Win64 ABI and real scheduler tests. Monotonic time, RAM and CPU gates
 * are modeled; the handles, profile, process, VM and scheduler are real.
 * No Mozilla instructions are executed. */
#include "compat/firefox/kwin_ff_wait.h"
#include "compat/threads/kwin_threads.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"wait.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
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
u64 tsc_hz=2000000000;
int tz_offset_min;
static u64 ticks;
static unsigned remaining, idles;
u64 time_us(void) { return ticks*1000; }
u64 time_ms(void) { return ticks; }
u64 clock_epoch_at(u64 ms) { return 1700000000+ms/1000; }
bool kwin_wait_tick(void) {
    if (!remaining) return false;
    --remaining; ++ticks; ++idles;
    return true;
}
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); C(p); ++live; return p; }
void kfree(void *p) { C(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; C(false); }

struct scenario {
    struct kwin_process p;
    struct kwin_memory *memory;
    struct kwin_ff_handles handles;
    struct kwin_ff_wait wait;
    struct kwin_relay *relay;
    u8 fx[512];
};
static struct scenario a,b;
static const struct pair { const char *dll, *name; u32 admitted; unsigned image; } pairs[]={
#include <wait_rows.inc>
};
static void setup(struct scenario *s,u32 pid,bool threaded) {
    *s=(struct scenario){0};
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_ff_wait_enable(&s->wait,&s->handles));
    C(kwin_invoke_map(vm) && kwin_ff_handles_enable(&s->handles,vm));
    C(kwin_ff_wait_enable(&s->wait,&s->handles));
    C(!kwin_ff_wait_enable(&s->wait,&s->handles));
    C(kwin_vm_sections_reserve(vm));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path="C:\\Apps\\Wait.exe",.directory="C:\\Apps"
    };
    C(kwin_process_map(&s->p,vm,&req));
    s->memory=kwin_memory_open(&s->p,2*PG);
    C(s->memory);
    if (threaded) {
        s->relay=kwin_thread_open(&s->p,s->memory,2*PG);
        C(s->relay);
    }
    C(kwin_vm_seal(vm) && kwin_process_ready(&s->p));
    C(kwin_vm_section_init(vm,0,2,true));
    C(kwin_vm_section_bind(vm,0,0,0,2,RW));
    C(kwin_vm_section_bind(vm,1,0,0,2,RW));
    C(!kwin_ff_wait_enable(&(struct kwin_ff_wait){0},&s->handles));
}
static void release(struct scenario *s) {
    kwin_vm *vm=s->p.vm;
    if (s->relay) kwin_thread_close(s->relay);
    kwin_memory_close(s->memory);
    kwin_ff_handles_release(&s->handles);
    C(!s->handles.owner && !s->handles.active);
    C(!kwin_ff_wait_import(&s->wait,"kernel32.dll","WaitForSingleObject",0));
    kwin_process_release(&s->p);
    kwin_vm_destroy(vm);
}
static void check_names(void) {
    unsigned totals[5]={0},hits[5]={0};
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair e=pairs[i];
        ++totals[e.image];
        u64 va=kwin_ff_wait_import(&a.wait,e.dll,e.name,0);
        C(!!va==!!e.admitted);
        C(!kwin_ff_wait_import(&a.wait,e.dll,e.name,1));
        if (va) {
            C(va==kwin_invoke_address(e.admitted) && kwin_ff_wait_op(e.admitted));
            C(kwin_vm_check(a.p.vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(a.p.vm,va,1,KWIN_VM_W));
            ++hits[e.image];
        }
    }
    C(totals[0]==324 && totals[1]==235 && totals[2]==185 && totals[3]==35 && totals[4]==27);
    C(hits[0]==7 && hits[1]==4 && hits[2]==6 && !hits[3] && !hits[4]);
    C(!kwin_ff_wait_import(&a.wait,"api-ms-win-core-synch-l1-2-0.dll","WaitForSingleObject",0));
    C(!kwin_ff_wait_import(&a.wait,"kernel32.dll","SetWaitableTimerEx",0));
    C(!kwin_ff_wait_import(&a.wait,"ntdll.dll","WaitForSingleObject",0));
    C(!kwin_ff_wait_import(&a.wait,"kernel32.dll",NULL,0));
    printf("Pinned direct wait imports: %u/%u launcher, %u/%u mozglue, 6/185 msvcp.\n",
           hits[0],totals[0],hits[1],totals[1]);
}
static struct regs frame(struct scenario *s,u32 op,u64 x,u64 y,u64 z,u64 w) {
    u64 top=s->p.active?s->p.active->stack_top:s->p.stack_top;
    return (struct regs){.rax=op,.rcx=x,.rdx=y,.r8=z,.r9=w,.rsp=top-104,
                         .cs=0x23,.ss=0x1b,.rflags=0x202,.vec=128,.rip=kwin_invoke_address(op)+7};
}
static u64 event(struct scenario *s,bool manual,bool signal) {
    struct regs r=frame(s,KFFH_CreateEventW,0,manual,signal,0);
    C(kwin_ff_handles_call(&s->handles,&s->p,&r) && r.rax);
    return r.rax;
}
static u64 duplicate(struct scenario *s,u64 handle,u32 rights) {
    struct regs r=frame(s,KFFH_DuplicateHandle,UINT64_MAX,handle,UINT64_MAX,OUT);
    u64 extras[]={rights,0,0},copy;
    C(kwin_vm_write(s->p.vm,r.rsp+40,extras,sizeof extras));
    C(kwin_ff_handles_call(&s->handles,&s->p,&r) && r.rax);
    C(kwin_vm_read(s->p.vm,&copy,OUT,sizeof copy) && copy && copy!=handle);
    return copy;
}
static struct regs issue(struct scenario *s,u32 op,u64 handle,u64 ms) {
    struct regs r=frame(s,op,handle,ms,0,0);
    if (op==KWIN_FF_WAIT_OP) C(kwin_ff_wait_call(&s->wait,&s->p,s->relay,&r));
    else C(kwin_ff_handles_call(&s->handles,&s->p,&r) && r.rax==1);
    return r;
}
static u32 last(struct scenario *s) {
    u32 e=0;
    C(kwin_process_read_error(&s->p,&e));
    return e;
}
#define WAIT(s,h,t) issue((s),KWIN_FF_WAIT_OP,(h),(t)).rax
static struct regs thread_call(struct scenario *s,u32 op,u64 x,u64 y) {
    struct regs r=frame(s,op,x,y,0,0);
    C(kwin_ff_wait_call(&s->wait,&s->p,s->relay,&r));
    return r;
}
static u32 thread_status(struct scenario *s,u64 handle) {
    u64 value=UINT64_MAX;
    C(kwin_vm_write(s->p.vm,OUT,&value,sizeof value));
    C(thread_call(s,KFWS_GetExitCodeThread,handle,OUT).rax==1);
    C(kwin_vm_read(s->p.vm,&value,OUT,sizeof value) && value>>32==UINT32_MAX);
    return (u32)value;
}
static void thread_handles(void) {
    setup(&a,100,false);
    setup(&b,200,false);
    const u64 self=UINT64_MAX-1;
    C(kwin_process_write_error(&a.p,0x637));
    C(!thread_call(&a,KFWS_SwitchToThread,0,0).rax && last(&a)==0x637);
    C(thread_status(&a,self)==259 && last(&a)==0x637);
    C(!thread_call(&a,KFWS_GetExitCodeThread,self,APP).rax && last(&a)==998);
    const u64 h=duplicate(&a,self,0x100840), alias=duplicate(&a,h,0x800);
    const u64 read=duplicate(&a,self,0x40),sync=duplicate(&a,self,0x100000);
    u32 t,c;
    C(!kwin_ffh_thread_query(&a.handles,h,0x800,&t,&c) && t==101 && c==259);
    C(thread_status(&a,alias)==259 && thread_status(&a,read)==259);
    C(!thread_call(&a,KFWS_GetExitCodeThread,sync,OUT).rax && last(&a)==5);
    C(!thread_call(&b,KFWS_GetExitCodeThread,h,OUT).rax && last(&b)==6);
    C(!thread_call(&a,KFWS_GetExitCodeThread,event(&a,true,true),OUT).rax && last(&a)==6);
    C(!thread_call(&a,KFWS_GetExitCodeThread,UINT64_MAX,OUT).rax && last(&a)==6);
    C(WAIT(&a,h,0)==258 && WAIT(&a,sync,0)==258);
    C(WAIT(&a,read,0)==UINT32_MAX && last(&a)==5);
    C(!kwin_ffh_thread_complete(&a.handles,&a.p,10));
    struct regs r=frame(&a,KFFH_DuplicateHandle,UINT64_MAX,self,UINT64_MAX,OUT);
    u64 extra[3]={0x40000000,0,0};
    C(kwin_vm_write(a.p.vm,r.rsp+40,extra,sizeof extra));
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && !r.rax && last(&a)==5);
    r=issue(&a,KFFH_CloseHandle,h,0);
    C(!thread_call(&a,KFWS_GetExitCodeThread,h,OUT).rax && last(&a)==6);
    C(thread_status(&a,alias)==259);
    release(&a); release(&b); C(!live);
}
static void single(void) {
    setup(&a,100,false);
    setup(&b,200,false);
    check_names();
    u64 x=event(&a,false,true),y=event(&b,false,true),z=event(&a,true,true);
    C(x!=y && y!=z && z!=x);
    struct regs r=frame(&a,KWIN_FF_WAIT_OP,x,0,0,0),bad=r;
    bad.cs=8;
    C(!kwin_ff_wait_call(&a.wait,&a.p,NULL,&bad));
    bad=r; bad.rip++;
    C(!kwin_ff_wait_call(&a.wait,&a.p,NULL,&bad));
    bad=r; bad.rsp+=8;
    C(!kwin_ff_wait_call(&a.wait,&a.p,NULL,&bad));
    bad=r; bad.rax|=UINT64_C(1)<<32;
    C(!kwin_ff_wait_call(&a.wait,&a.p,NULL,&bad));
    C(!kwin_ff_wait_call(&a.wait,&b.p,NULL,&r));
    C(WAIT(&a,y,0)==UINT32_MAX && last(&a)==6);
    C(WAIT(&a,UINT64_MAX,10)==UINT32_MAX && last(&a)==6);
    C(WAIT(&b,y,0)==0 && WAIT(&b,y,0)==258);
    u64 modify=duplicate(&a,x,2),sync=duplicate(&a,x,0x100000);
    C(WAIT(&a,modify,0)==UINT32_MAX && last(&a)==5);
    C(kwin_process_write_error(&a.p,0x1badc0de));
    C(WAIT(&a,sync,0)==0 && last(&a)==0x1badc0de);
    C(WAIT(&a,x,0)==258 && last(&a)==0x1badc0de);
    C(WAIT(&a,z,UINT32_MAX)==0 && WAIT(&a,z,0)==0);
    C(idles==0);
    issue(&a,KFFH_SetEvent,modify,0);
    C(WAIT(&a,x,400)==0 && !idles);
    ticks=UINT64_MAX-2; remaining=20;
    C(WAIT(&a,x,7)==258 && ticks==4 && idles==7);
    C(last(&a)==0x1badc0de);
    issue(&a,KFFH_CloseHandle,x,0);
    C(WAIT(&a,x,10)==UINT32_MAX && last(&a)==6);
    issue(&a,KFFH_SetEvent,modify,0);
    C(WAIT(&a,sync,0)==0);
    remaining=3;
    r=frame(&a,KWIN_FF_WAIT_OP,sync,UINT32_MAX,0,0);
    C(!kwin_ff_wait_call(&a.wait,&a.p,NULL,&r) && r.rax==KWIN_FF_WAIT_OP);
    C(idles==10 && !remaining);
    remaining=2;
    r=frame(&a,KWIN_FF_WAIT_OP,sync,40,0,0);
    C(!kwin_ff_wait_call(&a.wait,&a.p,NULL,&r) && r.rax==KWIN_FF_WAIT_OP);
    C(idles==12 && !remaining);
    release(&a);
    release(&b);
    C(!live);
}
static struct regs sync_fn(u32 op,u64 x,u64 y,u64 z,u64 w,u64 u,u64 v,u64 q) {
    u64 extras[]={u,v,q};
    struct regs r=frame(&a,op,x,y,z,w);
    C(kwin_vm_write(a.p.vm,r.rsp+40,extras,sizeof extras));
    C(kwin_ff_wait_call(&a.wait,&a.p,a.relay,&r));
    return r;
}
#define SYNC(name,x,y,z,w) sync_fn(KFWS_##name,x,y,z,w,0,0,0).rax
#define SEM(x,y) sync_fn(KFWS_CreateSemaphoreExW,0,x,y,0,0,0x1f0003,0).rax
#define ARM(h,q,t) SYNC(SetWaitableTimerEx,h,q,t,0)
#define OPENPORT() SYNC(CreateIoCompletionPort,UINT64_MAX,0,UINT64_MAX,0)
#define QBYTES (LOW+0x100u)
#define QKEY (LOW+0x108u)
#define QOVER (LOW+0x110u)
#define POST(h,n,k,o) SYNC(PostQueuedCompletionStatus,h,n,k,o)
#define POP(h,ms) sync_fn(KFWS_GetQueuedCompletionStatus,h,QBYTES,QKEY,QOVER,ms,0,0)
static u64 output(u64 at) {
    u64 v;
    C(kwin_vm_read(a.p.vm,&v,at,8));
    return v;
}
static void ports(void) {
    setup(&a,100,false);
    setup(&b,200,false);
    ticks=100; idles=0; remaining=20;
    const u64 e=event(&a,true,false);
    C(!SYNC(CreateIoCompletionPort,e,0,0,0) && last(&a)==6);
    C(!SYNC(CreateIoCompletionPort,UINT64_MAX,e,0,0) && last(&a)==87);
    u64 file;
    C(kwin_ffh_file_open(&a.handles,0,0,&file));
    C(!SYNC(CreateIoCompletionPort,file,0,0,0) && last(&a)==87);
    C(!POST(e,1,2,3) && last(&a)==6);
    C(!POP(e,0).rax && last(&a)==6);
    C(kwin_process_write_error(&a.p,0x444));
    u64 h=OPENPORT();
    C(h && last(&a)==0x444);
    C(WAIT(&a,h,0)==UINT32_MAX && last(&a)==6);
    u64 reduced=duplicate(&a,h,1),alias=duplicate(&a,h,2);
    C(!POST(reduced,0,0,0) && last(&a)==5);
    C(!POP(reduced,0).rax && last(&a)==5);
    struct regs r=frame(&b,KFWS_PostQueuedCompletionStatus,h,1,2,3);
    C(kwin_ff_wait_call(&b.wait,&b.p,NULL,&r) && !r.rax && last(&b)==6);
    const u64 poison=UINT64_MAX;
    C(kwin_vm_write(a.p.vm,QBYTES,&poison,8) && kwin_vm_write(a.p.vm,QKEY,&poison,8));
    C(kwin_vm_write(a.p.vm,QOVER,&poison,8));
    C(!POP(h,0).rax && last(&a)==258 && !output(QOVER) && !idles);
    C(output(QBYTES)==poison && output(QKEY)==poison);
    C(!POP(h,3).rax && last(&a)==258 && !output(QOVER) && idles==3);
    C(POST(h,UINT64_C(0xaaaaaaaa00000009),UINT64_MAX-72,UINT64_C(0x8123456789abcdef)));
    C(!sync_fn(KFWS_GetQueuedCompletionStatus,h,QBYTES,QBYTES,QOVER,0,0,0).rax && last(&a)==87);
    C(!sync_fn(KFWS_GetQueuedCompletionStatus,h,QBYTES,TOP-7,QOVER,0,0,0).rax && last(&a)==998);
    C(!sync_fn(KFWS_GetQueuedCompletionStatus,h,QBYTES,QKEY,APP,0,0,0).rax && last(&a)==998);
    C(!sync_fn(KFWS_GetQueuedCompletionStatus,h,KWIN_VM_SEC_BASE,
               KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES,QOVER,0,0,0).rax && last(&a)==87);
    C(output(QBYTES)==poison && output(QKEY)==poison && !output(QOVER));
    C(kwin_process_write_error(&a.p,0x445));
    C(POP(alias,0).rax==1 && last(&a)==0x445 && idles==3);
    C(output(QBYTES)==UINT64_C(0xffffffff00000009) && output(QKEY)==UINT64_MAX-72);
    C(output(QOVER)==UINT64_C(0x8123456789abcdef));
    C(POST(alias,7,9,0) && POP(h,UINT32_MAX).rax && !output(QOVER) && output(QKEY)==9);
    for (unsigned j=0;j<KWIN_FFH_PACKETS;++j)
        C(POST(h,j,j+1000u,j+2000u));
    C(!POST(alias,2,3,4) && last(&a)==8);
    C(issue(&a,KFFH_CloseHandle,h,0).rax);
    for (unsigned j=0;j<KWIN_FFH_PACKETS;++j) {
        C(POP(alias,0).rax==1 && (u32)output(QBYTES)==j);
        C(output(QKEY)==j+1000u && output(QOVER)==j+2000u);
    }
    C(!POST(h,1,2,3) && last(&a)==6);
    C(POST(alias,4,5,6));
    C(issue(&a,KFFH_CloseHandle,reduced,0).rax);
    C(issue(&a,KFFH_CloseHandle,alias,0).rax);
    C(!a.handles.ports[0].active && !a.handles.ports[0].count);
    for (unsigned j=0;j<KWIN_FFH_PORTS;j++) {
        h=OPENPORT();
        C(h && !POP(h,0).rax && last(&a)==258);
    }
    C(!OPENPORT() && last(&a)==8);
    remaining=3;
    r=frame(&a,KFWS_GetQueuedCompletionStatus,h,QBYTES,QKEY,QOVER);
    C(kwin_vm_write(a.p.vm,r.rsp+40,&poison,8));
    C(!kwin_ff_wait_call(&a.wait,&a.p,NULL,&r) && !remaining && idles==6);
    C(r.rax==KFWS_GetQueuedCompletionStatus && a.wait.pending[0].handle==h);
    release(&a); release(&b);
    C(!live);
}
static void waitable(void) {
    setup(&a,100,false);
    ticks=100; idles=0; remaining=60;
    const u64 all=0x1f0003;
    C(!SYNC(CreateMutexW,0,1,LOW,0) && last(&a)==50);
    C(!SYNC(CreateEventExW,APP,0,0,all) && last(&a)==50);
    C(!SYNC(CreateEventExW,0,0,4,all) && last(&a)==87);
    C(!SYNC(CreateEventExW,0,0,0,0xffffffff) && last(&a)==5);
    C(!SYNC(CreateWaitableTimerExA,0,0,2,all) && last(&a)==50);
    C(!SYNC(CreateWaitableTimerExA,0,0,4,all) && last(&a)==87);
    C(!SEM(1,0) && !SEM(3,2) && !SEM(UINT32_MAX,3) && last(&a)==87);
    C(!a.handles.active);
    u64 m=SYNC(CreateMutexW,0,1,0,0);
    C(m && WAIT(&a,m,0)==0);
    C(SYNC(ReleaseMutex,m,0,0,0) && SYNC(ReleaseMutex,m,0,0,0));
    C(!SYNC(ReleaseMutex,m,0,0,0) && last(&a)==288);
    C(WAIT(&a,m|((u64)101<<32),0)==UINT32_MAX && last(&a)==6);
    C(WAIT(&a,m,0)==0 && SYNC(ReleaseMutex,m,0,0,0));
    u64 e=SYNC(CreateEventExW,0,0,2,all);
    C(e && !SYNC(WaitForSingleObjectEx,e,0,0,0));
    C(SYNC(WaitForSingleObjectEx,e,0,0,0)==258);
    C(SYNC(WaitForSingleObjectEx,e,0,1,0)==UINT32_MAX && last(&a)==50);
    C(!SYNC(ReleaseMutex,e,0,0,0) && last(&a)==6);
    C(!ARM(e,OUT,1) && last(&a)==6);
    u64 sem=SEM(2,3);
    C(sem && WAIT(&a,sem,0)==0 && WAIT(&a,sem,0)==0 && WAIT(&a,sem,0)==258);
    u64 t=SYNC(CreateWaitableTimerExA,0,0,0,all);
    C(t && WAIT(&a,t,0)==258);
    u64 modify=duplicate(&a,t,2),sync=duplicate(&a,t,0x100000);
    C(!ARM(sync,OUT,0) && last(&a)==5);
    C(WAIT(&a,modify,0)==UINT32_MAX && last(&a)==5);
    C(!ARM(t,TOP-4,0) && last(&a)==998);
    C(!ARM(t,OUT,UINT32_MAX) && last(&a)==87);
    C(!SYNC(SetWaitableTimerEx,t,OUT,0,APP) && last(&a)==50);
    u64 due=UINT64_C(0)-30001;
    C(kwin_vm_write(a.p.vm,OUT,&due,8) && ARM(modify,OUT,0));
    C(WAIT(&a,sync,3)==258 && ticks==103 && WAIT(&a,sync,1)==0 && ticks==104);
    C(WAIT(&a,sync,0)==258 && WAIT(&a,t,0)==258);
    due=UINT64_C(0)-20000;
    C(kwin_vm_write(a.p.vm,OUT,&due,8) && ARM(t,OUT,3));
    C(WAIT(&a,t,2)==0 && ticks==106 && WAIT(&a,t,0)==258);
    ticks=113;
    C(WAIT(&a,t,0)==0 && WAIT(&a,t,0)==258);
    C(WAIT(&a,sync,2)==0 && ticks==115);
    issue(&a,KFFH_CloseHandle,t,0);
    C(WAIT(&a,t,0)==UINT32_MAX && last(&a)==6 && WAIT(&a,sync,3)==0 && ticks==118);
    due=UINT64_C(116444736000000000)+UINT64_C(17000000000000000)+UINT64_C(1200000);
    u64 manual=SYNC(CreateWaitableTimerExA,0,0,1,all);
    C(manual && kwin_vm_write(a.p.vm,OUT,&due,8) && ARM(manual,OUT,0));
    C(WAIT(&a,manual,2)==0 && ticks==120 && WAIT(&a,manual,0)==0);
    due=UINT64_C(0)-1;
    C(kwin_vm_write(a.p.vm,OUT,&due,8) && ARM(manual,OUT,0));
    C(WAIT(&a,manual,0)==258 && WAIT(&a,manual,1)==0 && ticks==121);
    C(!SYNC(Sleep,0,0,0,0) && !SYNC(Sleep,5,0,0,0) && ticks==126);
    struct regs r=frame(&a,KFWS_Sleep,UINT32_MAX,0,0,0);
    remaining=3;
    C(!kwin_ff_wait_call(&a.wait,&a.p,NULL,&r) && !remaining && ticks==129);
    release(&a);
    C(!live);
}
#ifdef KWIN_FF_WAIT_SCHEDULER
static u32 tid(void) { C(a.p.active); return a.p.active->tid; }
static void schedule(struct regs *r,bool timer,u32 wanted) {
    struct kwin_resume next={0};
    u32 previous=tid();
    r->vec=timer?32:128;
    C(kwin_thread_schedule(a.relay,r,a.fx,&next));
    C(tid()==wanted);
    if (previous==wanted) C(!next.vm && !next.teb);
    else C(next.vm==a.p.vm && next.teb==a.p.active->teb);
}
static void prepare_worker(void) {
    setup(&a,300,true);
    struct regs r=frame(&a,0x340,0,0,APP+PG,0x382);
    u64 args[2]={0};
    C(kwin_vm_write(a.p.vm,r.rsp+40,args,sizeof args));
    C(kwin_thread_service(a.relay,&r) && kwin_thread_handle_kind(r.rax));
    schedule(&r,false,301);
    C(WAIT(&a,r.rax,0)==UINT32_MAX && last(&a)==6); /* non-event */
    C(kwin_process_write_error(&a.p,0x301));
}
static void thread_yields(void) {
    setup(&a,300,true);
    const u64 main=duplicate(&a,UINT64_MAX-1,0x100800);
    struct regs r=thread_call(&a,KFWS_SwitchToThread,0,0);
    C(!r.rax);
    schedule(&r,false,301);
    r=frame(&a,0x340,0,0,APP+PG,0x55);
    u64 args[2]={0};
    C(kwin_vm_write(a.p.vm,r.rsp+40,args,sizeof args));
    C(kwin_thread_service(a.relay,&r) && kwin_thread_handle_kind(r.rax));
    schedule(&r,false,301);
    u64 worker=0;
    C(!kwin_ffh_thread_open(&a.handles,302,KFFH_THREAD_ACCESS,&worker));
    C(thread_status(&a,worker)==259 && WAIT(&a,worker,0)==258);
    C(kwin_process_write_error(&a.p,71));
    r=thread_call(&a,KFWS_SwitchToThread,0,0);
    C(r.rax==1);
    schedule(&r,false,302);
    C(r.rip==APP+PG && r.rcx==0x55);
    C(kwin_process_write_error(&a.p,72));
    const u64 sibling=duplicate(&a,UINT64_MAX-1,0x100840);
    C(thread_status(&a,main)==259 && thread_status(&a,sibling)==259);
    r=thread_call(&a,KFWS_Sleep,0,0);
    schedule(&r,false,301);
    C(r.rax==1 && last(&a)==71);
    r=issue(&a,KWIN_FF_WAIT_OP,worker,500);
    schedule(&r,false,302);
    C(!r.rax && last(&a)==72);
    r=thread_call(&a,KFWS_SwitchToThread,0,0);
    C(!r.rax);
    schedule(&r,false,302);
    C(kwin_ffh_thread_complete(&a.handles,&a.p,0x81453721u));
    C(!kwin_ffh_thread_complete(&a.handles,&a.p,18));
    r=frame(&a,0x341,0x81453721u,0,0,0);
    C(kwin_thread_service(a.relay,&r));
    schedule(&r,false,301);
    C(!r.rax && last(&a)==71 && thread_status(&a,worker)==0x81453721u);
    C(WAIT(&a,worker,0)==0 && WAIT(&a,sibling,0)==0 && WAIT(&a,worker,0)==0);
    C(thread_status(&a,sibling)==0x81453721u && thread_status(&a,main)==259);
    C(!thread_call(&a,KFWS_SwitchToThread,0,0).rax);
    struct kwin_switches counts={0};
    kwin_thread_stats(a.relay,&counts);
    C(counts.wakes==1 && counts.switches==4 && !counts.preemptions);
    release(&a); C(!live);
}
static void peer_ports(void) {
    prepare_worker();
    ticks=0; remaining=20; idles=0;
    u64 h=OPENPORT();
    C(h && kwin_process_write_error(&a.p,0x301));
    struct regs r=POP(h,20);
    C(r.rax==KFWS_GetQueuedCompletionStatus);
    schedule(&r,false,302);
    C(kwin_process_write_error(&a.p,0x302));
    ticks+=3;
    r=sync_fn(KFWS_PostQueuedCompletionStatus,h,6,8,7,0,0,0);
    C(r.rax==1);
    schedule(&r,true,301);
    C(r.rax==1 && last(&a)==0x301 && output(QKEY)==8 && output(QOVER)==7);
    r=POP(h,4);
    schedule(&r,false,302);
    ticks+=4;
    r=sync_fn(KFWS_PostQueuedCompletionStatus,h,1,2,3,0,0,0);
    schedule(&r,true,301);
    C(!r.rax && last(&a)==258 && !output(QOVER));
    C(POP(h,0).rax==1 && output(QKEY)==2 && output(QOVER)==3);
    r=POP(h,UINT32_MAX);
    schedule(&r,false,302);
    r=issue(&a,KFFH_CloseHandle,h,0);
    C(last(&a)==0x302);
    schedule(&r,true,301);
    C(!r.rax && last(&a)==735 && !output(QOVER) && !idles);
    release(&a);
    C(!live);
}
static void scheduled(void) {
    prepare_worker();
    u64 x=event(&a,false,false),y=event(&a,false,false),z=event(&a,false,false);
    u64 duplicate_x=duplicate(&a,x,2);
    u64 sync_x=duplicate(&a,x,0x100000);
    C(kwin_process_write_error(&a.p,0x301));
    struct regs r=frame(&a,KWIN_FF_WAIT_OP,sync_x,100,0,0);
    C(!kwin_ff_wait_call(&a.wait,&a.p,NULL,&r));
    ticks=52; remaining=50; idles=0;
    r=issue(&a,KWIN_FF_WAIT_OP,sync_x,100);
    C(r.rax==KWIN_FF_WAIT_OP); /* parked: no success synthesized */
    schedule(&r,false,302);
    C(r.rip==APP+PG && r.rcx==0x382 && !idles);
    C(kwin_process_write_error(&a.p,0x302));
    r=issue(&a,KFFH_SetEvent,duplicate_x,0);
    schedule(&r,false,302);
    C(r.rax==1 && last(&a)==0x302);
    schedule(&r,true,301);
    C(r.rax==0 && r.rcx==sync_x && last(&a)==0x301 && !idles);
    C(WAIT(&a,x,0)==258); /* auto-reset consumed exactly once */
    r=issue(&a,KWIN_FF_WAIT_OP,y,8);
    schedule(&r,false,302);
    r=issue(&a,KWIN_FF_WAIT_OP,z,3);
    schedule(&r,false,302);
    C(r.rax==258 && last(&a)==0x302 && idles==3 && ticks==55);
    r=issue(&a,KWIN_FF_WAIT_OP,z,9);
    schedule(&r,false,301);
    C(r.rax==258 && last(&a)==0x301 && idles==8 && ticks==60);
    r=issue(&a,KFFH_SetEvent,z,0);
    schedule(&r,false,301);
    schedule(&r,true,302);
    C(r.rax==0 && last(&a)==0x302 && idles==8);
    r=issue(&a,KWIN_FF_WAIT_OP,y,UINT32_MAX);
    schedule(&r,false,301);
    r=issue(&a,KFFH_CloseHandle,y,0);
    schedule(&r,false,301);
    C(last(&a)==0x301);
    schedule(&r,true,302);
    C(r.rax==UINT32_MAX && last(&a)==6); /* only the waiting lane */
    struct kwin_switches counts={0};
    kwin_thread_stats(a.relay,&counts);
    C(counts.wakes==2 && counts.expirations==2 && counts.stale==1 && counts.waits==5);
    r=issue(&a,KWIN_FF_WAIT_OP,z,UINT32_MAX);
    schedule(&r,false,301);
    remaining=4;
    r=issue(&a,KWIN_FF_WAIT_OP,x,UINT32_MAX);
    struct kwin_resume next={0};
    C(!kwin_thread_schedule(a.relay,&r,a.fx,&next));
    C(!next.vm && !remaining && idles==12 && r.rax==KWIN_FF_WAIT_OP);
    release(&a);
    C(!live);
}
static void mutex_transfer(void) {
    prepare_worker();
    ticks=0; remaining=50; idles=0;
    u64 mutex=SYNC(CreateMutexW,0,1,0,0);
    C(mutex && WAIT(&a,mutex,0)==0); /* primary depth 2 */
    struct regs r=frame(&a,KFWS_Sleep,0,0,0,0);
    schedule(&r,true,302);
    C(!SYNC(ReleaseMutex,mutex,0,0,0) && last(&a)==288);
    C(WAIT(&a,mutex,0)==258);
    r=issue(&a,KWIN_FF_WAIT_OP,mutex,30);
    schedule(&r,false,301);
    r=sync_fn(KFWS_ReleaseMutex,mutex,0,0,0,0,0,0);
    C(r.rax==1); schedule(&r,true,301);
    r=sync_fn(KFWS_ReleaseMutex,mutex,0,0,0,0,0,0);
    C(r.rax==1); schedule(&r,true,302);
    C(!r.rax && last(&a)==288);
    C(SYNC(ReleaseMutex,mutex,0,0,0));
    u64 t=SYNC(CreateWaitableTimerExA,0,0,0,0x1f0003);
    u64 due=UINT64_C(0)-50000;
    C(kwin_vm_write(a.p.vm,OUT,&due,8) && ARM(t,OUT,0));
    r=issue(&a,KWIN_FF_WAIT_OP,t,100);
    schedule(&r,false,301);
    r=sync_fn(KFWS_Sleep,12,0,0,0,0,0,0);
    schedule(&r,false,302);
    C(!r.rax && r.rcx==t && ticks==5 && !WAIT(&a,mutex,0));
    release(&a);
    C(!live);
}
#endif
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    single(); waitable(); ports(); thread_handles();
#ifdef KWIN_FF_WAIT_SCHEDULER
    scheduled(); mutex_transfer(); peer_ports(); thread_yields();
    printf("Two-lane scheduler: signaled, timed out, stale, watchdog and cleanup passed.\n");
#endif
    printf("Wait checks: PASS %u (real handlers, no PE execution)\n",tests);
}
