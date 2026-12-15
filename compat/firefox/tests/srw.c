/* Win64 ABI and real scheduler tests. Monotonic time, RAM and CPU gates
 * are modeled; the SRW locks, process, VM and scheduler are real.
 * No Mozilla instructions are executed. */
#include "compat/firefox/kwin_ff_srw.h"
#ifdef KWIN_FF_WAIT_SCHEDULER
#include "compat/firefox/kwin_ff_wait.h"
#endif
#include "compat/threads/kwin_threads.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"srw.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define X LOW
#define Y (X+8)
#define Z (X+16)
#define AE KSRW_AcquireSRWLockExclusive
#define AS KSRW_AcquireSRWLockShared
#define RE KSRW_ReleaseSRWLockExclusive
#define RS KSRW_ReleaseSRWLockShared
#define TE KSRW_TryAcquireSRWLockExclusive
#define TS KSRW_TryAcquireSRWLockShared
#define IN KSRW_InitializeSRWLock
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
    struct kwin_ff_srw srw;
#ifdef KWIN_FF_WAIT_SCHEDULER
    struct kwin_ff_handles handles;
    struct kwin_ff_wait wait;
#endif
    struct kwin_relay *relay;
    u8 fx[512];
};
static struct scenario a,b;
static const struct pair { const char *dll, *name; u32 op; unsigned image; } pairs[]={
#include <srw_rows.inc>
};
static void setup(struct scenario *s,u32 pid,bool threaded) {
    *s=(struct scenario){0};
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_ff_srw_enable(&s->srw,vm));
    C(kwin_invoke_map(vm) && kwin_ff_srw_enable(&s->srw,vm));
    C(!kwin_ff_srw_enable(&s->srw,vm));
#ifdef KWIN_FF_WAIT_SCHEDULER
    C(kwin_ff_handles_enable(&s->handles,vm));
    C(kwin_ff_wait_enable(&s->wait,&s->handles));
#endif
    C(kwin_vm_sections_reserve(vm));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path="C:\\Apps\\Locks.exe",.directory="C:\\Apps"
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
    C(!kwin_ff_srw_enable(&b.srw,vm));
}
static void release(struct scenario *s) {
    kwin_vm *vm=s->p.vm;
    if (s->relay) kwin_thread_close(s->relay);
    kwin_memory_close(s->memory);
    kwin_ff_srw_release(&s->srw);
    C(!s->srw.owner && !s->srw.process && !s->srw.pending[0].set && !s->srw.pending[1].set);
    C(!kwin_ff_srw_import(&s->srw,"kernel32.dll","AcquireSRWLockExclusive",0));
#ifdef KWIN_FF_WAIT_SCHEDULER
    kwin_ff_handles_release(&s->handles);
    C(!s->handles.owner && !s->handles.active);
    C(!kwin_ff_wait_import(&s->wait,"kernel32.dll","WaitForSingleObject",0));
#endif
    kwin_process_release(&s->p);
    kwin_vm_destroy(vm);
}
static void check_names(void) {
    unsigned totals[5]={0},hits[5]={0};
    const unsigned counts[]={324,235,185,35,27},matched[]={11,12,6,0,0};
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair e=pairs[i];
        ++totals[e.image];
        u64 va=kwin_ff_srw_import(&a.srw,e.dll,e.name,0);
        C(va==kwin_invoke_address(e.op));
        C(!kwin_ff_srw_import(&a.srw,e.dll,e.name,1));
        if (va) {
            C(kwin_ff_srw_op(e.op));
            C(kwin_vm_check(a.p.vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(a.p.vm,va,1,KWIN_VM_W));
            ++hits[e.image];
        }
    }
    for (unsigned i=0;i<5;i++) C(totals[i]==counts[i] && hits[i]==matched[i]);
    C(!kwin_ff_srw_import(&a.srw,"api-ms-win-core-synch-l1-2-0.dll","AcquireSRWLockShared",0));
    C(!kwin_ff_srw_import(&a.srw,"kernel32.dll","AcquireSRWLockShared",0));
    C(!kwin_ff_srw_import(&a.srw,"ntdll.dll","AcquireSRWLockExclusive",0));
    C(!kwin_ff_srw_import(&a.srw,"ntdll.dll","RtlTryAcquireSRWLockExclusive",0));
    C(!kwin_ff_srw_import(&a.srw,"kernel32.dll",NULL,0));
    C(!kwin_ff_srw_import(&a.srw,NULL,"AcquireSRWLockExclusive",0));
    printf("SRW verified ordinary imports: %u/324 firefox, %u/235 mozglue, %u/185 msvcp, 0/62 vcruntimes.\n",
           hits[0],hits[1],hits[2]);
}
static struct regs frame(struct scenario *s,u32 op,u64 x,u64 y,u64 z,u64 w) {
    u64 top=s->p.active?s->p.active->stack_top:s->p.stack_top;
    return (struct regs){.rax=op,.rcx=x,.rdx=y,.r8=z,.r9=w,.rsp=top-104,
                         .cs=0x23,.ss=0x1b,.rflags=0x202,.vec=128,.rip=kwin_invoke_address(op)+7};
}
static u32 last(struct scenario *s) {
    u32 e=0;
    C(kwin_process_read_error(&s->p,&e));
    return e;
}
static bool dispatch(struct scenario *s,struct regs *r) {
    return kwin_ff_srw_call(&s->srw,&s->p,s->relay,r);
}
static struct regs issue(struct scenario *s,u32 op,u64 where) {
    struct regs r=frame(s,op,where,0,0,0);
    C(dispatch(s,&r));
    return r;
}
static void denied(struct scenario *s,u32 op,u64 where) {
    struct regs r=frame(s,op,where,0,0,0);
    C(!dispatch(s,&r) && r.rax==op);
}
static u64 word(struct scenario *s,u64 at) {
    u64 v;
    C(kwin_vm_read(s->p.vm,&v,at,8));
    return v;
}
static void put(struct scenario *s,u64 at,u64 v) {
    C(kwin_vm_write(s->p.vm,at,&v,8));
}
static void single(void) {
    setup(&a,100,false);
    setup(&b,200,false);
    check_names();
    struct regs r=frame(&a,AE,X,0,0,0),bad=r;
    bad.cs=8;
    C(!dispatch(&a,&bad));
    bad=r; bad.rip++;
    C(!dispatch(&a,&bad));
    bad=r; bad.rsp+=8;
    C(!dispatch(&a,&bad));
    bad=r; bad.rax|=UINT64_C(1)<<32;
    C(!dispatch(&a,&bad));
    C(!kwin_ff_srw_call(&a.srw,&b.p,NULL,&r));
    const u64 invalid[]={0,X+1,X+4,TOP,APP,APP+PG,KWIN_THUNK_VA,UINT64_MAX-7,
                         KWIN_VM_SEC_BASE,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES};
    for (unsigned j=0;j<ARRAY_LEN(invalid);j++)
        for (u32 op=AE;op<=IN;op++) denied(&a,op,invalid[j]);
    C(!word(&a,X) && !word(&a,Y) && !word(&a,KWIN_VM_SEC_BASE));
    put(&a,KWIN_VM_SEC_BASE,UINT64_MAX);
    denied(&a,IN,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES);
    C(word(&a,KWIN_VM_SEC_BASE)==UINT64_MAX);
    C(kwin_process_write_error(&a.p,0x1badc0de));
    put(&a,X,UINT64_MAX);
    denied(&a,TE,X);
    C(issue(&a,IN,X).rax==0 && !word(&a,X));
    C(issue(&a,TE,X).rax==1 && word(&a,X));
    C(issue(&b,TE,X).rax==1 && word(&b,X)); /* distinct process, same VA */
    C(!issue(&a,TE,X).rax && !issue(&a,TS,X).rax);
    denied(&a,IN,X);
    denied(&a,AE,X);
    denied(&a,AS,X);
    denied(&a,RS,X);
    u64 saved=word(&a,X);
    put(&a,Y,saved);                  /* not a transferable capability */
    denied(&a,RE,Y);
    denied(&a,TS,Y);
    put(&a,X,0);
    denied(&a,TE,X);
    denied(&a,RE,X);
    put(&a,X,saved);
    C(!issue(&a,RE,X).rax && !word(&a,X) && word(&b,X));
    denied(&a,RE,X);
    C(!issue(&b,RE,X).rax && !word(&b,X));
    C(!issue(&a,IN,Y).rax && !word(&a,Y));
    C(issue(&a,TS,X).rax==1 && word(&a,X));
    saved=word(&a,X);
    C(!issue(&a,AS,X).rax && word(&a,X)!=saved);
    denied(&a,AE,X);
    denied(&a,RE,X);
    C(!issue(&a,TE,X).rax);
    C(!issue(&a,RS,X).rax && word(&a,X)==saved);
    C(!issue(&a,RS,X).rax && !word(&a,X));
    denied(&a,RS,X);
    C(last(&a)==0x1badc0de);
    /* Active records are bounded, but idle locks are not retained. */
    for (unsigned i=0;i<KWIN_FF_SRW_CAP;i++) C(issue(&a,TE,X+8*i).rax==1);
    denied(&a,AE,X+8*KWIN_FF_SRW_CAP);
    C(!word(&a,X+8*KWIN_FF_SRW_CAP));
    C(!issue(&a,RE,X).rax && issue(&a,TE,X+8*KWIN_FF_SRW_CAP).rax==1);
    for (unsigned i=1;i<=KWIN_FF_SRW_CAP;i++) C(!issue(&a,RE,X+8*i).rax);
    for (unsigned i=0;i<2048;i++) {
        u64 at=X+PG+8*i;
        C(!issue(&a,AS,at).rax && !issue(&a,RS,at).rax && !word(&a,at));
    }
    /* Corruption of the opaque word cannot unlock or migrate the object. */
    C(!issue(&a,AE,Z).rax);
    put(&a,Z,UINT64_MAX);
    denied(&a,RE,Z);
    release(&a);
    release(&b);
    C(!live);
}
#define WA KSRW_WaitOnAddress
#define W1 KSRW_WakeByAddressSingle
#define WALL KSRW_WakeByAddressAll
#define CV KSRW_SleepConditionVariableSRW
#define CV1 KSRW_WakeConditionVariable
#define CVALL KSRW_WakeAllConditionVariable
#define NTCV KSRW_RtlSleepConditionVariableSRW
static void single_sleep(void) {
    setup(&a,400,false);
    ticks=10; remaining=20; idles=0;
    struct regs r;
    for (unsigned n=1;n<=8;n*=2) {
        put(&a,X,0);
        put(&a,Y,UINT64_C(1)<<(n*8-1));
        C(kwin_process_write_error(&a.p,0x444));
        r=frame(&a,WA,X,Y,n,UINT32_MAX);
        C(dispatch(&a,&r) && r.rax==1 && last(&a)==0x444 && !idles);
        put(&a,Y,n==8?0:UINT64_C(1)<<(n*8));
        r=frame(&a,WA,X,Y,n,0);
        C(dispatch(&a,&r) && !r.rax && last(&a)==1460 && !idles);
    }
    for (unsigned n=0;n<10;n++) {
        if (n==1 || n==2 || n==4 || n==8) continue;
        r=frame(&a,WA,X,Y,n,0);
        C(dispatch(&a,&r) && !r.rax && last(&a)==87);
    }
    r=frame(&a,WA,X,TOP-7,8,2);
    C(dispatch(&a,&r) && !r.rax && last(&a)==998);
    r=frame(&a,WA,TOP,Y,1,1);
    C(dispatch(&a,&r) && !r.rax && last(&a)==998);
    r=frame(&a,WA,X,Y,8,3);
    C(dispatch(&a,&r) && !r.rax && last(&a)==1460 && idles==3);
    C(!issue(&a,W1,X).rax && !issue(&a,WALL,X).rax);
    r=frame(&a,CV,Y,X,0,0);
    C(!dispatch(&a,&r) && !word(&a,X));
    C(!issue(&a,AE,X).rax);
    r=frame(&a,CV,X,X,1,0);
    C(!dispatch(&a,&r) && word(&a,X));
    r=frame(&a,CV,Y,X,1,2);
    C(dispatch(&a,&r) && !r.rax && last(&a)==87 && word(&a,X));
    r=frame(&a,CV,Y,X,1,1);
    C(!dispatch(&a,&r) && word(&a,X));
    r=frame(&a,CV,Y,X,2,0);
    C(dispatch(&a,&r) && !r.rax && last(&a)==1460 && idles==5);
    C(word(&a,X) && !issue(&a,RE,X).rax);
    C(!issue(&a,AS,X).rax);
    r=frame(&a,CV,Y,X,0,1);
    C(dispatch(&a,&r) && !r.rax && last(&a)==1460 && idles==5);
    C(word(&a,X) && !issue(&a,RS,X).rax);
    C(!issue(&a,AE,X).rax);
    C(kwin_process_write_error(&a.p,0x445));
    r=frame(&a,NTCV,Y,X,TOP,0);
    C(dispatch(&a,&r) && r.rax==0xc0000005u && last(&a)==0x445 && word(&a,X));
    r=frame(&a,NTCV,Y,X,Z,2);
    C(dispatch(&a,&r) && r.rax==0xc000000du && last(&a)==0x445 && word(&a,X));
    put(&a,Z,UINT64_MAX-10000); /* -10001 ticks = 1.0001 ms */
    r=frame(&a,NTCV,Y,X,Z,0);
    C(dispatch(&a,&r) && r.rax==0x102 && idles==7 && last(&a)==0x445 && word(&a,X));
    put(&a,Z,UINT64_C(133444736000000000)+(ticks+4)*10000);
    r=frame(&a,NTCV,Y,X,Z,0);
    C(dispatch(&a,&r) && r.rax==0x102 && idles==11 && last(&a)==0x445 && word(&a,X));
    put(&a,Z,0);
    r=frame(&a,NTCV,Y,X,Z,0);
    C(dispatch(&a,&r) && r.rax==0x102 && idles==11 && last(&a)==0x445 && word(&a,X));
    C(!issue(&a,RE,X).rax);
    put(&a,Y,3); denied(&a,CV1,Y);
    put(&a,Y,0); C(!issue(&a,CVALL,Y).rax);
    remaining=3;
    r=frame(&a,WA,X,Y,8,UINT32_MAX);
    C(!dispatch(&a,&r) && r.rax==WA && idles==14 && !remaining && a.srw.sleeps[0].key==X);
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
    C(kwin_process_write_error(&a.p,0x301));
}
static void scheduled_sleep(void) {
    prepare_worker();
    ticks=53; remaining=20; idles=0;
    C(!issue(&a,AE,X).rax);
    struct regs r=frame(&a,CV,Y,X,20,0);
    C(dispatch(&a,&r) && !word(&a,X) && r.rax==CV);
    schedule(&r,false,302);
    C(kwin_process_write_error(&a.p,0x302));
    denied(&a,IN,X);
    C(!issue(&a,AE,X).rax);
    r=issue(&a,CV1,Y);
    schedule(&r,true,302);
    C(a.srw.sleeps[0].notified && word(&a,X));
    ticks+=21; /* deadline passed after the condition was signaled */
    r=issue(&a,RE,X);
    schedule(&r,true,301);
    C(r.rax==1 && last(&a)==0x301 && word(&a,X) && !idles);
    C(!issue(&a,RE,X).rax);
    C(!issue(&a,AS,X).rax);
    r=frame(&a,CV,Y,X,4,1);
    C(dispatch(&a,&r) && !word(&a,X));
    schedule(&r,false,302);
    r=issue(&a,AE,X);
    ticks+=4;
    schedule(&r,true,302);
    C(a.srw.sleeps[0].expired && last(&a)==0x302);
    r=issue(&a,CVALL,Y);
    schedule(&r,true,302);
    r=issue(&a,RE,X);
    schedule(&r,false,302);
    C(last(&a)==0x302 && word(&a,X));
    schedule(&r,true,301);
    C(!r.rax && last(&a)==1460 && !idles);
    C(!issue(&a,RS,X).rax);
    C(kwin_process_write_error(&a.p,0x301));
    r=frame(&a,WA,X,Y,8,UINT32_MAX);
    C(dispatch(&a,&r) && r.rax==WA);
    schedule(&r,false,302);
    r=issue(&a,WALL,Y);
    schedule(&r,true,302);
    put(&a,X,100);
    schedule(&r,true,302); /* a store alone is not a wake */
    r=issue(&a,W1,X);
    schedule(&r,true,301);
    C(r.rax==1 && last(&a)==0x301 && !idles);
    put(&a,X,0);
    r=frame(&a,WA,X,Y,8,2);
    C(dispatch(&a,&r));
    schedule(&r,false,302);
    ticks+=2;
    r=issue(&a,WALL,X);
    schedule(&r,true,301);
    C(!r.rax && last(&a)==1460 && !idles);
    C(!issue(&a,AE,X).rax);
    r=frame(&a,NTCV,Y,X,0,0);
    C(dispatch(&a,&r) && !word(&a,X));
    schedule(&r,false,302);
    r=issue(&a,CVALL,Y);
    schedule(&r,true,301);
    C(!r.rax && word(&a,X) && last(&a)==1460);
    C(!issue(&a,RE,X).rax);
    struct kwin_switches counts={0};
    kwin_thread_stats(a.relay,&counts);
    C(counts.wakes==3 && counts.expirations==2 && counts.waits==5 && !counts.stale);
    release(&a);
    C(!live);
}
static void scheduled(void) {
    prepare_worker();
    ticks=52; remaining=20; idles=0;
    struct regs r=frame(&a,AE,X,0,0,0);
    C(!kwin_ff_srw_call(&a.srw,&a.p,NULL,&r));
    r=issue(&a,AE,X);
    schedule(&r,true,302);
    C(r.rip==APP+PG && r.rcx==0x382);
    C(kwin_process_write_error(&a.p,0x302));
    C(!issue(&a,TE,X).rax && !issue(&a,TS,X).rax);
    denied(&a,RE,X);
    r=issue(&a,AS,X);
    C(r.rax==AS && a.srw.pending[1].address==X);
    schedule(&r,false,301);
    C(last(&a)==0x301 && !idles);
    r=issue(&a,RE,X);
    schedule(&r,false,301);
    C(word(&a,X) && !a.srw.pending[1].set); /* child now holds a reader */
    denied(&a,RS,X);
    C(issue(&a,TS,X).rax==1); /* simultaneous readers */
    r=issue(&a,RS,X);
    schedule(&r,false,301);
    C(word(&a,X) && !issue(&a,TE,X).rax);
    r=issue(&a,AE,X);
    C(r.rax==AE && a.srw.pending[0].address==X);
    schedule(&r,false,302);
    C(!r.rax && last(&a)==0x302 && !idles);
    r=issue(&a,RS,X);
    schedule(&r,false,302);
    C(!issue(&a,TS,X).rax && !issue(&a,TE,X).rax);
    denied(&a,RE,X);
    schedule(&r,true,301);
    C(!r.rax && last(&a)==0x301);
    r=issue(&a,RE,X);
    schedule(&r,false,301);
    C(!word(&a,X));
    /* Shared timer/relay back end: an event wake interleaves with a lock
     * wait. Auto-reset must not be spuriously consumed by SRW retries. */
    r=frame(&a,KFFH_CreateEventW,0,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax);
    const u64 event=r.rax;
    r=frame(&a,KWIN_FF_WAIT_OP,event,10,0,0);
    C(kwin_ff_wait_call(&a.wait,&a.p,a.relay,&r));
    schedule(&r,false,302);
    r=issue(&a,AE,Y);
    schedule(&r,false,302);
    r=frame(&a,KFFH_SetEvent,event,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax==1);
    schedule(&r,false,302);
    schedule(&r,true,301);
    C(!r.rax && !idles && word(&a,Y));
    r=issue(&a,AE,Y);
    schedule(&r,false,302);
    r=issue(&a,RE,Y);
    schedule(&r,false,302);
    schedule(&r,true,301);
    C(!r.rax && word(&a,Y));
    r=issue(&a,RE,Y);
    C(!word(&a,Y));
    r=frame(&a,KWIN_FF_WAIT_OP,event,0,0,0);
    C(kwin_ff_wait_call(&a.wait,&a.p,a.relay,&r) && r.rax==258);
    struct kwin_switches counts={0};
    kwin_thread_stats(a.relay,&counts);
    C(counts.wakes==4 && !counts.expirations && !counts.stale && counts.waits==4);
    /* Two held locks, both lanes contending. Reaching the execution
     * watchdog must not grant either acquisition or return an API result. */
    r=issue(&a,AE,X);
    schedule(&r,true,302);
    r=issue(&a,AE,Y);
    schedule(&r,false,302);
    r=issue(&a,AE,X);
    schedule(&r,false,301);
    r=issue(&a,AE,Y);
    struct kwin_resume next={0};
    remaining=3;
    C(!kwin_thread_schedule(a.relay,&r,a.fx,&next));
    C(!next.vm && !remaining && idles==3 && r.rax==AE);
    C(a.srw.pending[0].address==Y && a.srw.pending[1].address==X);
    release(&a);
    C(!live);
    /* An owner has changed the guest word during another lane's wait.
     * Abort instead of treating forged zero as a release. */
    prepare_worker();
    r=issue(&a,AE,X);
    schedule(&r,true,302);
    r=issue(&a,AS,X);
    schedule(&r,false,301);
    put(&a,X,0);
    C(!kwin_thread_schedule(a.relay,&r,a.fx,&next));
    C(a.srw.pending[1].address==X);
    release(&a);
    C(!live);
}
#endif
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    single(); single_sleep();
#ifdef KWIN_FF_WAIT_SCHEDULER
    scheduled(); scheduled_sleep();
    printf("Two-lane SRW: reader sharing, writer handoff, CV & address waits, event interop, corruption, watchdog passed.\n");
#endif
    printf("SRW checks: PASS %u (real handlers, no PE execution)\n",tests);
}

