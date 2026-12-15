/* Win64 ABI and real scheduler tests. Monotonic time, RAM and CPU gates
 * are modeled; the handles, profile, process, VM and scheduler are real.
 * No Mozilla instructions are executed. */
#include "compat/firefox/kwin_ff_pool.h"
#include "compat/dll/kwin_dll.h"
#include "kwin_bind.h"
#include "compat/threads/kwin_threads.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"pool.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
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
    struct kwin_ff_pool pool;
    struct kwin_dll_registry reg;
    bool allowed;
    struct kwin_relay *relay;
    u8 fx[512];
};
static struct scenario a,b;
static const struct pair { const char *dll, *name; u32 admitted; unsigned image; } pairs[]={
#include <pool_rows.inc>
};
#define FUNC (APP+PG+32)
#define CTX UINT64_C(0x23563489abc)
static struct kwin_link_workspace workspace;
static u64 builtin(void *ctx,const char *dll,const char *name,u16 ordinal) {
    return kwin_ff_pool_import(ctx,dll,name,ordinal);
}
static bool approved(void *ctx,const kwin_vm *owner,u64 dest) {
    const struct scenario *s=ctx;
    return s && s->allowed && owner==s->p.vm && dest==FUNC;
}
static void setup(struct scenario *s,u32 pid) {
    *s=(struct scenario){0};
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_ff_pool_enable(&s->pool,&s->handles,&s->reg));
    C(kwin_invoke_map(vm) && kwin_ff_handles_enable(&s->handles,vm));
    C(kwin_vm_map(vm,KWIN_BRIDGE_VA,PG,RX,NULL,0));
    C(!kwin_dll_init(&s->reg,"C:\\Apps\\Pool.exe",APP,2*PG,PG,builtin,&s->pool));
    C(!kwin_dll_builtin(&s->reg,"C:\\Windows\\System32\\kernel32.dll",KWIN_BRIDGE_VA,3*PG));
    C(kwin_ff_pool_enable(&s->pool,&s->handles,&s->reg));
    C(!kwin_ff_pool_enable(&s->pool,&s->handles,&s->reg));
    C(kwin_ff_pool_import(&s->pool,"kernel32.dll","CreateThreadpoolWork",0)==kwin_invoke_address(0x320));
    C(!kwin_dll_link(&s->reg,&workspace));
    C(kwin_vm_sections_reserve(vm));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path="C:\\Apps\\Pool.exe",.directory="C:\\Apps"
    };
    C(kwin_process_map(&s->p,vm,&req));
    s->memory=kwin_memory_open(&s->p,2*PG);
    C(s->memory);
    s->relay=kwin_thread_open(&s->p,s->memory,2*PG);
    C(s->relay);
    C(!kwin_ff_pool_prepare(&s->pool,NULL));
    C(kwin_ff_pool_prepare(&s->pool,s->relay));
    C(!kwin_ff_pool_prepare(&s->pool,s->relay));
    C(!kwin_ff_pool_bind(&s->pool,approved,s));
    C(kwin_vm_seal(vm) && kwin_process_ready(&s->p));
    C(!kwin_ff_pool_import(&s->pool,"kernel32.dll","CreateThreadpoolWork",0));
    C(!kwin_ff_pool_prepare(&s->pool,s->relay));
    C(!kwin_ff_pool_bind(&s->pool,NULL,s));
    C(!kwin_ff_pool_bind(&s->pool,approved,NULL));
    C(kwin_ff_pool_bind(&s->pool,approved,s));
    C(!kwin_ff_pool_bind(&s->pool,approved,s));
    C(kwin_ff_pool_drained(&s->pool));
    s->allowed=true;
}
static void release(struct scenario *s) {
    kwin_vm *vm=s->p.vm;
    if (s->relay) kwin_thread_close(s->relay);
    kwin_memory_close(s->memory);
    kwin_ff_handles_release(&s->handles);
    C(!s->handles.owner && !s->handles.active);
    C(!kwin_ff_pool_import(&s->pool,"kernel32.dll","CreateThreadpoolWork",0));
    kwin_process_release(&s->p);
    kwin_vm_destroy(vm);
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
static struct regs cpu;
static void check_names(void) {
    u32 count[5]={0},hits[5]={0},mask=0;
    for (u32 j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair e=pairs[j];
        const u64 va=kwin_ff_pool_import(&a.pool,e.dll,e.name,0);
        C(va==kwin_invoke_address(e.admitted));
        C(!kwin_ff_pool_import(&a.pool,e.dll,e.name,1));
        C(!kwin_ff_pool_import(&a.pool,"user32.dll",e.name,0));
        count[e.image]++;
        if (va) {
            C(kwin_ff_pool_op(e.admitted) && e.admitted>=0x320 && e.admitted<=0x32c);
            C(kwin_vm_check(a.p.vm,va,8,RX) && !kwin_vm_check(a.p.vm,va,8,KWIN_VM_W));
            mask|=1u<<(e.admitted-0x320);
            hits[e.image]++;
        }
    }
    C(count[0]==324 && count[1]==235 && count[2]==185 && count[3]==35 && count[4]==27);
    C(hits[0]==2 && !hits[1] && hits[2]==11 && !hits[3] && !hits[4] && mask==0x1fff);
    C(!kwin_ff_pool_op(UINT64_C(0x100000320)));
    C(!kwin_ff_pool_import(&a.pool,"kernel32.dll","createthreadpoolwork",0));
    C(!kwin_ff_pool_import(&a.pool,"kernel32.dll","CloseThreadpool",0));
}
static void start(void) {
    ticks=10;
    setup(&a,300);
    cpu=frame(&a,0x340,0,0,APP+PG,0x382);
    u64 args[2]={0};
    C(kwin_vm_write(a.p.vm,cpu.rsp+40,args,sizeof args));
    C(kwin_thread_service(a.relay,&cpu) && kwin_thread_handle_kind(cpu.rax));
    schedule(&cpu,false,301);
    C(kwin_process_write_error(&a.p,0x301));
}
static void turn(u32 next) { schedule(&cpu,true,next); }
static u64 issue(u32 op,u64 x,u64 y,u64 z,u64 w) {
    cpu=frame(&a,op,x,y,z,w);
    C(kwin_ff_pool_call(&a.pool,&a.p,&cpu));
    u64 result=cpu.rax;
    schedule(&cpu,false,tid());
    return result;
}
#define API(name,x,y,z,w) issue(KFPOOL_##name,x,y,z,w)
#define CREATE(kind) API(CreateThreadpool##kind,FUNC,CTX,0,0)
#define CLOSE(kind,h) C(!API(CloseThreadpool##kind,h,0,0,0))
#define SUBMIT(h) C(!API(SubmitThreadpoolWork,h,0,0,0))
#define TIMER(h,stamp,period) C(!API(SetThreadpoolTimer,h,stamp,period,10))
#define WAIT(h,event,stamp) C(!API(SetThreadpoolWait,h,event,stamp,0))
#define DRAIN(h,stop) C(!API(WaitForThreadpoolTimerCallbacks,h,stop,0,0))
static bool ready(void) {
    bool found=false; C(kwin_ff_pool_ready(&a.pool,&found)); return found;
}
static u32 last(void) { u32 d; C(kwin_process_read_error(&a.p,&d)); return d; }
static u64 stamp(u64 ft) { C(kwin_vm_write(a.p.vm,OUT,&ft,8)); return OUT; }
static struct kwin_ff_pool_job receive(u64 h,u32 argc,u32 result) {
    struct kwin_ff_pool_job j;
    C(tid()==302 && ready() && !kwin_ff_pool_drained(&a.pool));
    C(kwin_ff_pool_next(&a.pool,&a.p,&j));
    C(j.fn==FUNC && j.argc==argc && j.args[0] && j.args[0]!=h && j.args[1]==CTX);
    C(j.args[2]==h && j.args[3]==result && j.cookie && j.cookie!=j.args[0]);
    struct kwin_ff_pool_job extra;
    C(!kwin_ff_pool_next(&a.pool,&a.p,&extra));
    C(!kwin_ff_pool_complete(&a.pool,&a.p,j.cookie+1));
    return j;
}
static void complete(struct kwin_ff_pool_job j) {
    C(kwin_ff_pool_complete(&a.pool,&a.p,j.cookie));
    C(!kwin_ff_pool_complete(&a.pool,&a.p,j.cookie));
}
static void guards(void) {
    setup(&b,500);
    struct regs r=frame(&a,KFPOOL_CreateThreadpoolWork,FUNC,CTX,0,0);
    C(!kwin_ff_pool_call(&b.pool,&a.p,&r));
    C(!kwin_ff_pool_call(&a.pool,&b.p,&r));
    C(!kwin_ff_pool_call(NULL,&a.p,&r));
    struct regs q=r; q.cs=8; C(!kwin_ff_pool_call(&a.pool,&a.p,&q));
    q=r; q.rax+=UINT64_C(1)<<32; C(!kwin_ff_pool_call(&a.pool,&a.p,&q));
    q=r; q.rsp++; C(!kwin_ff_pool_call(&a.pool,&a.p,&q));
    q=r; q.rsp=TOP-8; C(!kwin_ff_pool_call(&a.pool,&a.p,&q));
    q=r; q.rip++; C(!kwin_ff_pool_call(&a.pool,&a.p,&q));
    C(!API(CreateThreadpoolWork,FUNC+1,CTX,0,0) && last()==87);
    C(!API(CreateThreadpoolWork,LOW,CTX,0,0) && last()==87);
    C(!API(CreateThreadpoolWork,FUNC,CTX,LOW,0) && last()==50);
    C(!API(CreateThreadpoolWait,0,CTX,0,0) && last()==87);
    a.allowed=false; C(!CREATE(Work) && last()==87); a.allowed=true;
    C(!ready() && kwin_ff_pool_drained(&a.pool));
    release(&b);
}
static void work(void) {
    const u64 one=CREATE(Work),two=CREATE(Work);
    C(one && two && one!=two && !ready() && !kwin_ff_pool_drained(&a.pool));
    SUBMIT(one); SUBMIT(two); SUBMIT(one);
    CLOSE(Work,one); CLOSE(Work,two);
    struct kwin_ff_pool_job j;
    C(!kwin_ff_pool_next(&a.pool,&a.p,&j));
    turn(302);
    a.allowed=false; C(!kwin_ff_pool_next(&a.pool,&a.p,&j)); a.allowed=true;
    j=receive(one,3,0);
    struct kwin_dll_module *m=kwin_dll_by_address(&a.reg,KWIN_BRIDGE_VA,false);
    C(m && m->kind==KWIN_DLL_BUILTIN);
    m->refs=2;
    C(!API(FreeLibraryWhenCallbackReturns,j.args[0],m->base,0,0) && m->refs==2);
    a.allowed=false; C(!kwin_ff_pool_complete(&a.pool,&a.p,j.cookie)); a.allowed=true;
    C(m->refs==2);
    turn(301); C(!kwin_ff_pool_complete(&a.pool,&a.p,j.cookie));
    turn(302); complete(j); C(m->refs==1);
    const u64 old=j.args[0];
    j=receive(two,3,0); C(j.args[0]!=old); complete(j);
    j=receive(one,3,0); complete(j);
    C(!ready() && kwin_ff_pool_drained(&a.pool));
    C(kwin_ff_pool_next(&a.pool,&a.p,&j) && !j.fn && !j.cookie);
    turn(301);
}
static void timers(void) {
    const u64 h=CREATE(Timer);
    C(h && !ready());
    TIMER(h,stamp(0-30001ULL),0);
    ticks+=3; C(!ready()); ++ticks; C(ready());
    /* Disarming does not erase the callback already due. */
    TIMER(h,0,0); C(ready());
    DRAIN(h,1); C(!ready());
    const u64 origin=UINT64_C(116444736000000000)+UINT64_C(17000000000000000);
    TIMER(h,stamp(origin+(ticks+5)*10000),2);
    ticks+=4; C(!ready()); ++ticks; C(ready());
    ticks+=4; TIMER(h,0,0);
    C(a.pool.count==3);
    cpu=frame(&a,KFPOOL_WaitForThreadpoolTimerCallbacks,h,0,0,0);
    C(kwin_ff_pool_call(&a.pool,&a.p,&cpu));
    schedule(&cpu,false,302);
    for (u32 j=0;j<3;j++) {
        struct kwin_ff_pool_job job=receive(h,3,0);
        complete(job);
        turn(j==2?301:302);
    }
    C(!a.pool.drain && !ready() && !cpu.rax);
    TIMER(h,stamp(0),0);
    turn(302);
    struct kwin_ff_pool_job j=receive(h,3,0);
    turn(301);
    cpu=frame(&a,KFPOOL_WaitForThreadpoolTimerCallbacks,h,1,0,0);
    C(kwin_ff_pool_call(&a.pool,&a.p,&cpu));
    schedule(&cpu,false,302);
    C(!ready() && a.pool.drain==h);
    complete(j); turn(301);
    C(!a.pool.drain && !cpu.rax);
    TIMER(h,stamp(0),0); CLOSE(Timer,h);
    turn(302); complete(receive(h,3,0)); turn(301);
    C(!ready() && kwin_ff_pool_drained(&a.pool));
}
static void waits(void) {
    const u64 h=CREATE(Wait),e=event(&a,false,true);
    C(h && e && !ready());
    WAIT(h,e,0); C(ready() && ready());
    struct kwin_ffh_object *v;
    C(!kwin_ffh_sync_access(&a.handles,e,0x100000,KFFH_EVENT,&v) && v->signaled);
    turn(302); complete(receive(h,4,0)); turn(301);
    C(!v->signaled && !ready());
    WAIT(h,e,stamp(0-20000ULL)); ++ticks; C(!ready()); ++ticks;
    turn(302); complete(receive(h,4,258)); turn(301);
    C(!ready());
    WAIT(h,e,0); WAIT(h,0,0);
    struct regs r=frame(&a,KFFH_SetEvent,e,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax==1 && !ready());
    WAIT(h,e,stamp(0)); turn(302); complete(receive(h,4,0)); turn(301);
    const struct kwin_ffh_object sem={.type=KFFH_SEMAPHORE,.count=2,.limit=3};
    u64 sh;
    C(!kwin_ffh_sync_open(&a.handles,&sem,0x100000,&sh));
    WAIT(h,sh,0);
    C(ready() && !kwin_ffh_sync_access(&a.handles,sh,0x100000,KFFH_SEMAPHORE,&v) && v->count==2);
    turn(302); complete(receive(h,4,0)); C(v->count==1); turn(301);
    WAIT(h,sh,0); CLOSE(Wait,h);
    C(!ready() && v->count==1 && kwin_ff_pool_drained(&a.pool));
    r=frame(&a,KFFH_CloseHandle,e,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax==1);
    r=frame(&a,KFFH_CloseHandle,sh,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax==1);
}
static u64 registration(u64 dest,u64 handle,u64 fn,u32 ms,u32 flags,u32 expected) {
    const u64 tag=UINT64_C(0x1717ffddee998877);
    if (dest==OUT) C(kwin_vm_write(a.p.vm,OUT,&tag,8));
    cpu=frame(&a,KFPOOL_RegisterWaitForSingleObject,dest,handle,fn,CTX);
    u64 tail[2]={((u64)0x74<<32)|ms,((u64)0x27<<32)|flags};
    C(kwin_vm_write(a.p.vm,cpu.rsp+40,tail,sizeof tail));
    C(kwin_process_write_error(&a.p,0x444));
    C(kwin_ff_pool_call(&a.pool,&a.p,&cpu));
    C(cpu.rax==(expected?0u:1u) && last()==(expected?expected:0x444));
    u64 value=0;
    if (dest==OUT) {
        C(kwin_vm_read(a.p.vm,&value,OUT,8));
        C(expected ? value==tag : (value && value!=tag));
    }
    schedule(&cpu,false,tid());
    return expected?0:value;
}
static struct kwin_ff_pool_job receive_legacy(u64 timed) {
    struct kwin_ff_pool_job j;
    C(tid()==302 && ready() && !kwin_ff_pool_drained(&a.pool));
    C(kwin_ff_pool_next(&a.pool,&a.p,&j));
    C(j.fn==FUNC && j.argc==2 && j.args[0]==CTX && j.args[1]==timed);
    C(!j.args[2] && !j.args[3] && j.cookie);
    return j;
}
#define REG(e,timeout,flags) registration(OUT,e,FUNC,timeout,flags,0)
#define UNREG(h,event) API(UnregisterWaitEx,h,event,0,0)
static void registered(void) {
    const u64 watch=event(&a,false,false),done=event(&a,false,false);
    struct kwin_ffh_object *v,*completion;
    C(!kwin_ffh_sync_access(&a.handles,watch,0x100000,KFFH_EVENT,&v));
    C(!kwin_ffh_sync_access(&a.handles,done,0x100000,KFFH_EVENT,&completion));
    C(!registration(TOP-7,watch,FUNC,0,0,998));
    C(!registration(OUT,0,FUNC,0,0,6));
    C(!registration(OUT,watch,FUNC+2,0,0,87));
    C(!registration(OUT,watch,FUNC,0,0x80,50));
    C(!ready() && kwin_ff_pool_drained(&a.pool));

    /* Immediate timeout, asynchronous completion event, no stale reuse. */
    u64 h=REG(watch,0,8);
    C(h && ready() && !v->signaled && !completion->signaled);
    struct regs r=frame(&a,KFFH_CloseHandle,h,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && !r.rax && last()==6);
    turn(302);
    struct kwin_ff_pool_job j=receive_legacy(1);
    C(!UNREG(h,UINT64_MAX) && last()==1131);
    turn(301);
    C(!UNREG(h,0x1234) && last()==6);
    C(!UNREG(h,done) && last()==997 && !completion->signaled);
    C(!UNREG(h,0) && last()==6);
    turn(302); complete(j); turn(301);
    C(completion->signaled && kwin_ff_pool_drained(&a.pool));
    bool signaled=false;
    C(kwin_ff_event_try(&a.handles,done,&signaled) && signaled && !completion->signaled);

    /* Repeated wait: a signal resets the next deadline. Probe does not
     * consume the signal. The following time-out must produce TRUE. */
    h=REG(watch,3,0);
    ticks+=2; C(!ready());
    r=frame(&a,KFFH_SetEvent,watch,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax==1 && ready() && v->signaled);
    turn(302); complete(receive_legacy(0)); turn(301);
    C(!v->signaled && !ready()); ticks+=2; C(!ready()); ++ticks; C(ready());
    turn(302); j=receive_legacy(1);
    turn(301);
    cpu=frame(&a,KFPOOL_UnregisterWaitEx,h,UINT64_MAX,0,0);
    C(kwin_ff_pool_call(&a.pool,&a.p,&cpu) && a.pool.drain==h);
    schedule(&cpu,false,302);
    complete(j); turn(301);
    C(cpu.rax==1 && !a.pool.drain && kwin_ff_pool_drained(&a.pool));

    /* Infinite wait, immediate completion event when no callback pending. */
    h=REG(watch,UINT32_MAX,0);
    ticks+=500000; C(!ready());
    C(UNREG(h,done) && completion->signaled && kwin_ff_pool_drained(&a.pool));
    C(kwin_ff_event_try(&a.handles,done,&signaled) && signaled);
    h=REG(watch,0,8);
    turn(302); j=receive_legacy(1);
    C(!UNREG(h,0) && last()==997); complete(j); turn(301);
    C(kwin_ff_pool_drained(&a.pool));

    /* A queued callback can outlive its registration. */
    const u64 w=CREATE(Work); SUBMIT(w); CLOSE(Work,w);
    h=REG(watch,0,8);
    turn(302); j=receive(w,3,0);
    turn(301); C(!UNREG(h,done) && last()==997 && !completion->signaled);
    turn(302); complete(j); C(!completion->signaled);
    complete(receive_legacy(1)); turn(301);
    C(completion->signaled && kwin_ff_pool_drained(&a.pool));

    r=frame(&a,KFFH_CloseHandle,watch,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax);
    r=frame(&a,KFFH_CloseHandle,done,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax);
}
static void failures(void) {
    for (u32 i=0;i<6;i++) {
        start();
        const u64 h=CREATE(Work), timer=CREATE(Timer), w=CREATE(Wait);
        if (!i) { CLOSE(Work,h); cpu=frame(&a,KFPOOL_SubmitThreadpoolWork,h,0,0,0); }
        if (i==1) cpu=frame(&a,KFPOOL_SetThreadpoolTimer,timer,TOP-7,0,0);
        if (i==2) cpu=frame(&a,KFPOOL_CloseThreadpoolWork,w,0,0,0);
        if (i==3) cpu=frame(&a,KFPOOL_SetThreadpoolWait,w,0xabc,0,0);
        if (i==4) {
            for (u32 j=0;j<KFPOOL_PENDING;j++) SUBMIT(h);
            cpu=frame(&a,KFPOOL_SubmitThreadpoolWork,h,0,0,0);
        }
        if (i==5) {
            for (u32 j=3;j<KFPOOL_CAP;j++) C(CREATE(Work));
            C(!CREATE(Work) && last()==8);
            cpu=frame(&a,KFPOOL_FreeLibraryWhenCallbackReturns,h,KWIN_BRIDGE_VA,0,0);
        }
        C(!kwin_ff_pool_call(&a.pool,&a.p,&cpu));
        C(a.pool.failed && !kwin_ff_pool_drained(&a.pool));
        release(&a);
    }
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    start(); check_names(); guards(); work(); timers(); waits(); registered();
    struct kwin_switches stats;
    kwin_thread_stats(a.relay,&stats);
    C(stats.ran_worker && stats.waits==3 && stats.wakes==3);
    C(!a.handles.active && kwin_ff_pool_drained(&a.pool));
    release(&a); failures();
    C(!live);
    printf("Pool PASS: %u checks, 13/806 direct sites, %u relay switches, %u drains\n",
           tests,stats.switches,stats.wakes);
}
