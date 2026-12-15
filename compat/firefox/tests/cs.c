/* Win64 ABI and real scheduler tests. Monotonic time, RAM and CPU gates
 * are modeled; the critical-section locks, process, VM and scheduler are real.
 * No Mozilla instructions are executed. */
#include "compat/firefox/kwin_ff_cs.h"
#ifdef KWIN_FF_WAIT_SCHEDULER
#include "compat/firefox/kwin_ff_wait.h"
#endif
#include "compat/threads/kwin_threads.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"cs.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define X (LOW+PG-16)
#define Y (X+40)
#define Z (X+80)
#define INIT KCS_InitializeCriticalSection
#define SPIN KCS_InitializeCriticalSectionAndSpinCount
#define EX KCS_InitializeCriticalSectionEx
#define ENTER KCS_EnterCriticalSection
#define TRY KCS_TryEnterCriticalSection
#define LEAVE KCS_LeaveCriticalSection
#define DEL KCS_DeleteCriticalSection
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
    struct kwin_ff_cs cs;
#ifdef KWIN_FF_WAIT_SCHEDULER
    struct kwin_ff_handles handles;
    struct kwin_ff_wait wait;
#endif
    struct kwin_relay *relay;
    u8 fx[512];
};
static struct scenario a,b;
static const struct pair { const char *dll, *name; u32 op; unsigned image; } pairs[]={
#include <cs_rows.inc>
};
static void setup(struct scenario *s,u32 pid,bool threaded) {
    *s=(struct scenario){0};
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_ff_cs_enable(&s->cs,vm));
    C(kwin_invoke_map(vm) && kwin_ff_cs_enable(&s->cs,vm));
    C(!kwin_ff_cs_enable(&s->cs,vm));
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
    C(!kwin_ff_cs_enable(&b.cs,vm));
}
static void release(struct scenario *s) {
    kwin_vm *vm=s->p.vm;
    if (s->relay) kwin_thread_close(s->relay);
    kwin_memory_close(s->memory);
    kwin_ff_cs_release(&s->cs);
    C(!s->cs.owner && !s->cs.process && !s->cs.pending[0] && !s->cs.pending[1]);
    C(!kwin_ff_cs_import(&s->cs,"kernel32.dll","EnterCriticalSection",0));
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
    const unsigned counts[]={324,235,185,35,27},matched[]={3,6,4,4,2};
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair e=pairs[i];
        ++totals[e.image];
        u64 va=kwin_ff_cs_import(&a.cs,e.dll,e.name,0);
        C(va==kwin_invoke_address(e.op));
        C(!kwin_ff_cs_import(&a.cs,e.dll,e.name,1));
        if (va) {
            C(kwin_ff_cs_op(e.op));
            C(kwin_vm_check(a.p.vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(a.p.vm,va,1,KWIN_VM_W));
            ++hits[e.image];
        }
    }
    for (unsigned i=0;i<5;i++) C(totals[i]==counts[i] && hits[i]==matched[i]);
    C(!kwin_ff_cs_import(&a.cs,"api-ms-win-core-synch-l1-2-0.dll","TryEnterCriticalSection",0));
    C(!kwin_ff_cs_import(&a.cs,"kernel32.dll","TryEnterCriticalSection",0));
    C(!kwin_ff_cs_import(&a.cs,"ntdll.dll","EnterCriticalSection",0));
    C(!kwin_ff_cs_import(&a.cs,"ntdll.dll","RtlEnterCriticalSection",0));
    C(!kwin_ff_cs_import(&a.cs,"kernel32.dll",NULL,0));
    C(!kwin_ff_cs_import(&a.cs,NULL,"EnterCriticalSection",0));
    printf("critical-section verified ordinary imports: %u/324 firefox, %u/235 mozglue, %u/185 msvcp, 6/62 vcruntimes.\n",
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
    return kwin_ff_cs_call(&s->cs,&s->p,s->relay,r);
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
    struct regs r=frame(&a,EX,X,0,0,0),bad=r;
    bad.cs=8;
    C(!dispatch(&a,&bad));
    bad=r; bad.rip++;
    C(!dispatch(&a,&bad));
    bad=r; bad.rsp+=8;
    C(!dispatch(&a,&bad));
    bad=r; bad.rax|=UINT64_C(1)<<32;
    C(!dispatch(&a,&bad));
    C(!kwin_ff_cs_call(&a.cs,&b.p,NULL,&r));
    const u64 invalid[]={0,X+1,X+4,TOP,TOP-32,APP,APP+PG,KWIN_THUNK_VA,UINT64_MAX-7,
                          KWIN_VM_SEC_BASE,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES};
    for (unsigned j=0;j<ARRAY_LEN(invalid);j++)
        for (u32 op=INIT;op<=DEL;op++) denied(&a,op,invalid[j]);
    C(!word(&a,X) && !word(&a,Y) && !word(&a,KWIN_VM_SEC_BASE));
    put(&a,KWIN_VM_SEC_BASE,UINT64_MAX);
    denied(&a,EX,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES);
    C(word(&a,KWIN_VM_SEC_BASE)==UINT64_MAX);
    denied(&a,ENTER,X);
    denied(&a,TRY,X);
    denied(&a,LEAVE,X);
    denied(&a,DEL,X);
    put(&a,X,0xdeadbeef);
    r=frame(&a,EX,X,4000,0x10,0);
    C(dispatch(&a,&r) && !r.rax && last(&a)==87);
    C(word(&a,X)==0xdeadbeef);
    C(kwin_process_write_error(&a.p,0x1badc0de));
    r=frame(&a,EX,X,4000,0x1000000,0);
    C(dispatch(&a,&r) && r.rax==1);
    C(word(&a,X)==UINT64_MAX && word(&a,X+8)==UINT32_MAX && !word(&a,X+16));
    C(!word(&a,X+24) && !word(&a,X+32));
    denied(&a,INIT,X);
    denied(&a,EX,X+8);
    denied(&a,SPIN,X-32);
    denied(&a,LEAVE,X);
    C(!issue(&a,ENTER,X).rax && word(&a,X+16)==101);
    C(issue(&a,TRY,X).rax==1 && word(&a,X+8)>>32==2);
    C(!issue(&b,INIT,X).rax && issue(&b,TRY,X).rax==1 && word(&b,X+16)==201);
    denied(&a,DEL,X);
    C(!issue(&a,LEAVE,X).rax && word(&a,X+8)>>32==1);
    C(!issue(&a,LEAVE,X).rax && !word(&a,X+16) && word(&b,X+16)==201);
    denied(&a,LEAVE,X);
    C(!issue(&b,LEAVE,X).rax && !issue(&b,DEL,X).rax);
    C(!issue(&a,DEL,X).rax && !word(&a,X) && !word(&a,X+8));
    denied(&a,ENTER,X);
    denied(&a,DEL,X);
    r=frame(&a,SPIN,X,UINT64_MAX,0,0);
    C(dispatch(&a,&r) && r.rax==1 && !word(&a,X+32));
    for (unsigned j=1;j<=256;j++) C(!issue(&a,ENTER,X).rax && word(&a,X+8)>>32==j);
    for (unsigned j=256;j>0;j--) C(!issue(&a,LEAVE,X).rax && word(&a,X+8)>>32==j-1);
    C(!issue(&a,DEL,X).rax && last(&a)==0x1badc0de);
    for (unsigned j=0;j<KWIN_FF_CS_CAP;j++) C(issue(&a,EX,X+40*j).rax==1);
    C(!issue(&a,EX,X+40*KWIN_FF_CS_CAP).rax && last(&a)==8);
    C(!issue(&a,SPIN,X+40*KWIN_FF_CS_CAP).rax && last(&a)==8);
    denied(&a,INIT,X+40*KWIN_FF_CS_CAP);
    C(!word(&a,X+40*KWIN_FF_CS_CAP+8));
    C(!issue(&a,DEL,X).rax && issue(&a,EX,X+40*KWIN_FF_CS_CAP).rax==1);
    for (unsigned j=1;j<=KWIN_FF_CS_CAP;j++) C(!issue(&a,DEL,X+40*j).rax);
    C(!issue(&a,INIT,Z).rax && issue(&a,TRY,Z).rax==1);
    for (unsigned off=0;off<40;off+=8) {
        u64 saved=word(&a,Z+off);
        put(&a,Z+off,~saved);
        denied(&a,LEAVE,Z);
        denied(&a,TRY,Z);
        put(&a,Z+off,saved);
    }
    C(!issue(&a,LEAVE,Z).rax && !issue(&a,DEL,Z).rax);
    release(&a);
    release(&b);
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
static void scheduled(void) {
    prepare_worker();
    ticks=52; remaining=20; idles=0;
    struct regs r=frame(&a,INIT,X,0,0,0);
    C(!kwin_ff_cs_call(&a.cs,&a.p,NULL,&r));
    C(!issue(&a,INIT,X).rax && !issue(&a,INIT,Y).rax);
    r=issue(&a,ENTER,X);
    schedule(&r,false,301);
    r=issue(&a,TRY,X);
    C(r.rax==1 && word(&a,X+8)>>32==2);
    schedule(&r,true,302);
    C(r.rip==APP+PG && r.rcx==0x382);
    C(kwin_process_write_error(&a.p,0x302));
    C(!issue(&a,TRY,X).rax && last(&a)==0x302);
    denied(&a,LEAVE,X);
    denied(&a,DEL,X);
    r=issue(&a,ENTER,X);
    C(r.rax==ENTER && a.cs.pending[1]==X);
    schedule(&r,false,301);
    C(last(&a)==0x301 && !idles);
    r=issue(&a,LEAVE,X);
    schedule(&r,true,301);
    C(word(&a,X+16)==301 && a.cs.pending[1]==X && word(&a,X+8)>>32==1);
    r=issue(&a,LEAVE,X);
    schedule(&r,false,301);
    C(word(&a,X+16)==302 && !a.cs.pending[1]);
    denied(&a,LEAVE,X);
    C(!issue(&a,TRY,X).rax && last(&a)==0x301);
    /* A real event and a recursive lock share the scheduler's wake path.
     * Event polling must never grant the critical section or vice versa. */
    r=frame(&a,KFFH_CreateEventW,0,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax);
    const u64 event=r.rax;
    r=frame(&a,KWIN_FF_WAIT_OP,event,10,0,0);
    C(kwin_ff_wait_call(&a.wait,&a.p,a.relay,&r));
    schedule(&r,false,302);
    C(!r.rax && last(&a)==0x302);
    r=frame(&a,KFFH_SetEvent,event,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax==1);
    schedule(&r,false,302);
    schedule(&r,true,301);
    C(!r.rax && !idles && word(&a,X+16)==302);
    r=issue(&a,ENTER,X);
    schedule(&r,false,302);
    r=issue(&a,LEAVE,X);
    schedule(&r,false,302);
    schedule(&r,true,301);
    C(!r.rax && word(&a,X+16)==301);
    r=issue(&a,LEAVE,X);
    C(!word(&a,X+16));
    r=frame(&a,KWIN_FF_WAIT_OP,event,0,0,0);
    C(kwin_ff_wait_call(&a.wait,&a.p,a.relay,&r) && r.rax==258);
    struct kwin_switches counts={0};
    kwin_thread_stats(a.relay,&counts);
    C(counts.wakes==3 && !counts.expirations && !counts.stale && counts.waits==3);
    /* Opposing holds deadlock. Watchdog stops without a fabricated grant. */
    r=issue(&a,ENTER,X);
    schedule(&r,true,302);
    r=issue(&a,ENTER,Y);
    schedule(&r,false,302);
    r=issue(&a,ENTER,X);
    schedule(&r,false,301);
    r=issue(&a,ENTER,Y);
    struct kwin_resume next={0};
    remaining=3;
    C(!kwin_thread_schedule(a.relay,&r,a.fx,&next));
    C(!next.vm && !remaining && idles==3 && r.rax==ENTER);
    C(a.cs.pending[0]==Y && a.cs.pending[1]==X);
    C(word(&a,X+16)==301 && word(&a,Y+16)==302);
    release(&a);
    C(!live);

    prepare_worker();
    C(issue(&a,EX,X).rax==1);
    r=issue(&a,ENTER,X);
    schedule(&r,true,302);
    r=issue(&a,ENTER,X);
    schedule(&r,false,301);
    put(&a,X+16,0);
    C(!kwin_thread_schedule(a.relay,&r,a.fx,&next));
    C(a.cs.pending[1]==X);
    release(&a);
    C(!live);
}
#endif
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    single();
#ifdef KWIN_FF_WAIT_SCHEDULER
    scheduled();
    printf("Two-lane recursive sections: partial and final leaves, handoff, event interop, corruption, watchdog passed.\n");
#endif
    printf("Critical section checks: PASS %u (real handlers, no PE execution)\n",tests);
}

