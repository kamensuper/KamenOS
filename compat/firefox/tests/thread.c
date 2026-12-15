/* Reuse the repository's verified, relocatable TLS fixture setup. Only
 * models kernel-to-user handoffs here; check_spawn.py verifies CPU execution. */
#define main run_static_tls_tests
#include "../../static-tls/test_static_tls.c"
#undef main
#include "../kwin_ff_thread.h"
#include "../kwin_ff_wait.h"
#include "../kwin_ff_unwind.h"
#ifdef KWIN_FF_POOL_ENABLED
#include "../kwin_ff_pool.h"
static struct kwin_ff_pool pool;
#endif
#define OUT (LOW+8192)
#define START (EXE+0x1000)
#define DESTRUCTOR (EXE+0x1001)

u64 tsc_hz=2000000000;
int tz_offset_min;
static u64 ticks;
u64 time_us(void) { return ticks*1000; }
u64 time_ms(void) { return ticks; }
u64 clock_epoch_at(u64 ms) { return 1700000000+ms/1000; }
bool kwin_wait_tick(void) { ++ticks; return ticks<500; }
static const struct pair { const char *dll,*name; u32 op,image; } pairs[]={
#include "thread_rows.inc"
};
static struct fixture {
    struct test_vm test;
    struct kwin_tls_callbacks calls;
    struct kwin_memory *memory;
    struct kwin_ff_handles h;
    struct kwin_ff_local l;
    struct kwin_crtstrings crt;
    struct kwin_crtlocale locale;
    struct kwin_ff_thread t;
    struct kwin_ff_wait wait;
    struct kwin_dll_registry reg;
    u8 fx[512];
    bool approved;
} f;
static bool guard(void *ctx,const kwin_vm *owner,u64 dest) {
    CHECK(ctx==&f && owner==f.test.p.vm);
    return f.approved && (dest==START || dest==DESTRUCTOR);
}
static bool notify(void *ctx,const kwin_vm *owner,u64 base,u64 dest,bool tls) {
    CHECK(ctx==&f && owner==f.test.p.vm);
    if (!f.approved) return false;
    if (!tls) return base==DLL && dest==DLL+f.test.dll.plan.entry_rva;
    for (u32 j=0;j<f.calls.count;++j) {
        const struct kwin_tls_callback *t=f.calls.entries+j;
        if (t->image_base==base && t->callback==dest) return true;
    }
    return false;
}
static void setup(enum variant mode,bool mismatch) {
    memset(&f,0,sizeof f);
    init(&f.test,mode);
    struct kwin_process *p=&f.test.p;
    kwin_vm *vm=p->vm;
    CHECK(kwin_invoke_map(vm));
    CHECK(kwin_ff_handles_enable(&f.h,vm));
    CHECK(kwin_ff_local_enable(&f.l,vm));
    CHECK(kwin_crtstrings_enable(&f.crt,vm));
    CHECK(kwin_crtlocale_enable(&f.locale,vm));
    CHECK(kwin_ff_wait_enable(&f.wait,&f.h));
    CHECK(kwin_ff_thread_enable(&f.t,&f.h,&f.l,&f.crt));
    CHECK(!kwin_ff_thread_enable(&f.t,&f.h,&f.l,&f.crt));
    f.t.locale=&f.locale;
    f.memory=kwin_memory_open(p,f.test.exe.plan.image_size);
    CHECK(f.memory);
    f.reg.count=2;f.reg.order_count=1;f.reg.order[0]=1;f.reg.linked=true;
    for (u32 i=0;i<2;++i) {
        struct staged *m=i?&f.test.dll:&f.test.exe;
        f.test.mods[i]=(struct kwin_tls_module){m->base,&m->plan};
        f.reg.modules[i]=(struct kwin_dll_module){.base=m->base,.image_size=m->plan.image_size,
            .entry_rva=m->plan.entry_rva,.kind=i?KWIN_DLL_PRIVATE:KWIN_DLL_MAIN,.pinned=true,
            .plan=&m->plan,.image=m->bytes};
    }
    CHECK(kwin_tls_install(p,f.test.mods,2,&f.calls));
    if (mismatch) f.calls.entries[0].callback++;
    CHECK(kwin_ff_thread_prepare(&f.t,p,f.memory,&f.reg,&f.calls)!=mismatch);
#ifdef KWIN_FF_POOL_ENABLED
    if (!mismatch) {
        memset(&pool,0,sizeof pool);
        CHECK(kwin_ff_pool_enable(&pool,&f.h,&f.reg));
        CHECK(!kwin_ff_thread_pool(&f.t,&pool));
        CHECK(kwin_ff_pool_prepare(&pool,f.t.relay));
        CHECK(kwin_ff_thread_pool(&f.t,&pool));
        CHECK(!kwin_ff_thread_pool(&f.t,&pool));
    }
#endif
    CHECK(!p->active && kwin_vm_seal(vm));
#ifdef KWIN_FF_POOL_ENABLED
    if (!mismatch) CHECK(kwin_ff_pool_bind(&pool,guard,&f));
#endif
    CHECK(kwin_ff_local_guard(&f.l,&f,guard));
    CHECK(kwin_ff_thread_bind(&f.t,&f,guard,notify)!=mismatch);
    if (mismatch) { CHECK(!kwin_ff_thread_enter(&f.t));return; }
    CHECK(!kwin_ff_thread_bind(&f.t,&f,guard,notify));
    CHECK(kwin_ff_thread_enter(&f.t) && !kwin_ff_thread_enter(&f.t));
    CHECK(p->active && p->active->tid==2002);
    f.approved=true;
}
static void clear(void) {
    kwin_ff_thread_release(&f.t);
    kwin_ff_handles_release(&f.h);
    kwin_ff_local_release(&f.l);
    kwin_crtlocale_release(&f.locale);
    kwin_memory_close(f.memory);
    release(&f.test);
    CHECK(!allocations);
}
static void names(void) {
    u32 count[5]={0};
    for (u32 j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair *x=pairs+j;
        u64 pc=kwin_ff_thread_import(&f.t,x->dll,x->name,0);
        CHECK(!kwin_ff_thread_import(&f.t,x->dll,x->name,1));
        CHECK(pc==(x->op?kwin_invoke_address(x->op):0));
        if (pc) {
            CHECK(kwin_ff_thread_op(x->op));
            ++count[x->image];
        }
    }
    CHECK(ARRAY_LEN(pairs)==806 && count[0]==2 && count[1]==6 &&
          count[2]==2 && !count[3] && !count[4]);
}
static struct regs frame(u64 op,u64 a,u64 b,u64 c,u64 d) {
    return (struct regs){.rax=op,.rcx=a,.rdx=b,.r8=c,.r9=d,
        .rip=kwin_invoke_address((u32)op)+7,.rsp=f.test.p.active->stack_top-184,
        .cs=0x23,.ss=0x1b,.rflags=0x202,.vec=128};
}
static u64 invoke(u64 op,u64 a,u64 b,u64 c,u64 d,u64 e,u64 g) {
    struct regs r=frame(op,a,b,c,d);
    u64 extra[2]={e,g};
    CHECK(kwin_vm_write(f.test.p.vm,r.rsp+40,extra,16));
    CHECK(kwin_ff_thread_call(&f.t,&f.test.p,&r));
    return r.rax;
}
static u64 api(u64 op,u64 a) { return invoke(op,a,0,0,0,0,0); }
static u64 begin(u64 op,u64 fn,u64 flags,u64 output) {
    return invoke(op,0,0,fn,123,flags,output);
}
static u32 last(void) {
    u32 e;CHECK(kwin_process_read_error(&f.test.p,&e));return e;
}
static void sched(struct regs *r,bool timer,u32 tid) {
    r->vec=timer?32:128;
    struct kwin_resume next={0};
    CHECK(kwin_thread_schedule(f.t.relay,r,f.fx,&next));
    CHECK(f.test.p.active->tid==tid);
    if (next.vm) CHECK(next.vm==f.test.p.vm && next.teb==f.test.p.active->teb);
}
static struct regs start_worker(u64 h) {
    struct regs r=frame(KWIN_FF_WAIT_OP,h,50,0,0);
    CHECK(kwin_ff_wait_call(&f.wait,&f.test.p,f.t.relay,&r));
    sched(&r,false,2003);
    CHECK(r.rip==KFT_GATE && r.rsp==KWIN_WORKER_TOP-40 && f.test.p.active->teb==KWIN_WORKER_TEB);
    r.rax=KFT_GATE_OP;r.rip+=7;r.vec=128;
    struct regs bad=r;
    bad.rflags=0x10302;
    CHECK(!kwin_ff_thread_call(&f.t,&f.test.p,&bad)); /* RF + TF */
    bad.rflags=0x10202;bad.rip++;
    CHECK(!kwin_ff_thread_call(&f.t,&f.test.p,&bad));
    r.rflags=0x10202;
    CHECK(kwin_ff_thread_call(&f.t,&f.test.p,&r) && r.rflags==0x202);
    return r;
}
static void response(struct regs *r,u32 code) {
    CHECK(r->rsp==KWIN_WORKER_TOP-88 && value(f.test.p.vm,r->rsp,8)==KFT_GATE+16);
    r->vec=128;r->rax=KFT_GATE_OP;r->rip=KFT_GATE+26;r->rsp+=8;r->r10=code;
    CHECK(kwin_ff_thread_call(&f.t,&f.test.p,r));
}
static void completion(struct regs *r,u64 h,u32 code) {
    sched(r,false,2002);
    CHECK(!r->rax && kwin_ff_thread_drained(&f.t));
    u32 tid,actual;
    CHECK(!kwin_ffh_thread_query(&f.h,h,0x800,&tid,&actual) && tid==2003 && actual==code);
    CHECK(api(KFT_ResumeThread,h)==UINT32_MAX && last()==6);
    CHECK(!begin(KFT_CreateThread,START,0,0) && last()==8);
    CHECK(kwin_ff_thread_leave(&f.t) && !f.test.p.active);
    CHECK(kwin_ff_thread_enter(&f.t) && kwin_ff_thread_leave(&f.t));
}
static void callbacks(void) {
    setup(OK,false);
    names();
    CHECK(f.calls.count==3);
    CHECK(!begin(KFT_CreateThread,START,0,0) && last()==21);
    CHECK(kwin_ff_thread_activate(&f.t) && !kwin_ff_thread_activate(&f.t));
    CHECK(!api(KFT_DisableThreadLibraryCalls,DLL) && last()==87);
    CHECK(!api(KFT_DisableThreadLibraryCalls,EXE) && last()==6);
    CHECK(!begin(KFT_CreateThread,START+24,0,0) && last()==5);
    CHECK(!begin(KFT_CreateThread,START,8,0) && last()==87);
    CHECK(!begin(KFT_CreateThread,START,0,KWIN_WORKER_TEB) && last()==998);
    CHECK(!begin(KFT_CreateThread,START,0,EXE) && last()==998);
    CHECK(!begin(KFT_beginthreadex,START+16,0,0) && value(f.test.p.vm,KWIN_CRT_ERRNO_BASE,4)==13);
    CHECK(!f.h.active);
    struct regs r=frame(KFLO_FlsAlloc,DESTRUCTOR,0,0,0);
    CHECK(kwin_ff_local_call(&f.l,&f.test.p,&r));u64 index=r.rax;
    CHECK(index && index!=UINT32_MAX);
    u64 h=begin(KFT_CreateThread,START,4,OUT);
    CHECK(h && f.h.active==1 && value(f.test.p.vm,OUT,4)==2003 && !kwin_ff_thread_leave(&f.t));
    CHECK(api(KFT_SuspendThread,h)==1);
    CHECK(api(KFT_ResumeThread,h)==2);
    r=frame(KFWS_SwitchToThread,0,0,0,0);
    CHECK(kwin_ff_wait_call(&f.wait,&f.test.p,f.t.relay,&r) && !r.rax);
    sched(&r,true,2002);
    CHECK(api(KFT_ResumeThread,h)==1 && !api(KFT_ResumeThread,h));
    r=start_worker(h);
    CHECK(value(f.test.p.vm,KWIN_WORKER_TEB+0x58,8)==KWIN_TLS_WORKER_BASE);
    CHECK(value(f.test.p.vm,KWIN_TLS_WORKER_BASE,8)!=value(f.test.p.vm,KWIN_TLS_BASE,8));
    u64 entry=DLL+f.test.dll.plan.entry_rva;
    CHECK(r.rip==f.calls.entries[1].callback && r.rcx==DLL && r.rdx==2);
    struct regs bad=r;bad.rip=KFT_GATE+25;bad.rax=KFT_GATE_OP;
    CHECK(!kwin_ff_thread_call(&f.t,&f.test.p,&bad));
    f.approved=false;
    bad=r;bad.rip=KFT_GATE+26;bad.rax=KFT_GATE_OP;bad.rsp+=8;
    CHECK(!kwin_ff_thread_call(&f.t,&f.test.p,&bad));
    f.approved=true;
    response(&r,0);CHECK(r.rip==f.calls.entries[2].callback && r.rcx==DLL && r.rdx==2);
    response(&r,0);CHECK(r.rip==entry && r.rcx==DLL && r.rdx==2);
    response(&r,1);CHECK(r.rip==f.calls.entries[0].callback && r.rcx==EXE && r.rdx==2);
    response(&r,0);CHECK(r.rip==START && r.rcx==123 && !r.rdx);
    struct regs set=frame(KFLO_FlsSetValue,index,0x1234,0,0);
    CHECK(kwin_ff_local_call(&f.l,&f.test.p,&set) && set.rax);
    response(&r,259);CHECK(r.rip==DESTRUCTOR && r.rcx==0x1234);
    response(&r,0);CHECK(r.rip==f.calls.entries[0].callback && r.rcx==EXE && r.rdx==3);
    response(&r,0);CHECK(r.rip==f.calls.entries[1].callback && r.rcx==DLL && r.rdx==3);
    response(&r,0);CHECK(r.rip==f.calls.entries[2].callback && r.rcx==DLL && r.rdx==3);
    response(&r,0);CHECK(r.rip==entry && r.rcx==DLL && r.rdx==3);
    response(&r,1);completion(&r,h,259);
    clear();
}
static void end_thread(void) {
    setup(NO_TLS,false);
    CHECK(api(KFT_DisableThreadLibraryCalls,DLL));
    CHECK(kwin_ff_thread_activate(&f.t));
    u64 h=begin(KFT_beginthreadex,START,0,OUT);
    CHECK(h);
    struct regs r=start_worker(h);
    CHECK(r.rip==START);
    r=frame(KFT_endthreadex,67,0,0,0);
    CHECK(kwin_ff_thread_call(&f.t,&f.test.p,&r));
    completion(&r,h,67);
    clear();
}
#ifdef KWIN_FF_POOL_ENABLED
static void handoff(struct regs *r) {
    CHECK(kwin_ff_thread_service_tail(&f.t,r));
}
static void pool_api(struct regs *r,u64 op,u64 a,u64 b,u64 c,u64 d) {
    *r=frame(op,a,b,c,d);
    CHECK(kwin_ff_pool_call(&pool,&f.test.p,r));
    handoff(r);
}
static void gate_in(struct regs *r) {
    CHECK(r->rip==KFT_GATE && r->rsp==KWIN_WORKER_TOP-40);
    r->rax=KFT_GATE_OP; r->rip+=7; r->vec=128; r->rflags=0x10202;
    CHECK(kwin_ff_thread_call(&f.t,&f.test.p,r));
    handoff(r);
}
static void park(struct regs *r) {
    CHECK(!kwin_thread_is_running(f.t.relay,&f.test.p));
    sched(r,false,2002);
}
static void pool_begin(void) {
    setup(NO_TLS,false);
    CHECK(api(KFT_DisableThreadLibraryCalls,DLL));
    CHECK(kwin_ff_thread_activate(&f.t));
    CHECK(kwin_ff_pool_drained(&pool) && kwin_ff_thread_drained(&f.t));
}
static void pool_finish(struct regs *r,u64 result) {
    CHECK(kwin_ff_pool_drained(&pool) && !kwin_ff_thread_drained(&f.t));
    CHECK(!kwin_thread_is_running(f.t.relay,&f.test.p));
    sched(r,false,2003);
    gate_in(r);
    park(r);
    CHECK(r->rax==result && kwin_ff_thread_drained(&f.t));
    CHECK(kwin_ff_thread_leave(&f.t));
    clear();
}
static void pool_work(void) {
    pool_begin();
    struct regs r;
    pool_api(&r,KFPOOL_CreateThreadpoolWork,START,0x111,0,0);
    const u64 work=r.rax;
    CHECK(work && !kwin_ff_thread_drained(&f.t));
    CHECK(!begin(KFT_CreateThread,START,0,OUT) && last()==8);
    sched(&r,true,2003);
    gate_in(&r);
    CHECK(r.rip==KFT_GATE);
    park(&r);
    pool_api(&r,KFPOOL_SubmitThreadpoolWork,work,0,0,0);
    pool_api(&r,KFPOOL_SubmitThreadpoolWork,work,0,0,0);
    sched(&r,true,2003);
    gate_in(&r);
    CHECK(r.rip==START && r.rcx && r.rdx==0x111 && r.r8==work && !r.r9);
    const u64 first=r.rcx;
    struct regs stale=r;
    stale.rax=KFT_GATE_OP; stale.rip=KFT_GATE+7; stale.rsp=KWIN_WORKER_TOP-40;
    CHECK(!kwin_ff_thread_call(&f.t,&f.test.p,&stale));
    stale=r; stale.rax=KFT_GATE_OP; stale.rip=KFT_GATE+26; stale.rsp+=8;
    f.approved=false;
    CHECK(!kwin_ff_thread_call(&f.t,&f.test.p,&stale));
    f.approved=true;
    response(&r,5);handoff(&r);
    CHECK(r.rip==START && r.rcx && r.rcx!=first && r.rdx==0x111 && r.r8==work && !r.r9);
    response(&r,0);handoff(&r);
    park(&r);
    CHECK(!pool.executing && !pool.count && pool.cookie==2);
    pool_api(&r,KFPOOL_CloseThreadpoolWork,work,0,0,0);
    pool_finish(&r,0);
}
static void pool_timer(void) {
    pool_begin();
    struct regs r;
    pool_api(&r,KFPOOL_CreateThreadpoolTimer,START,0x222,0,0);
    u64 timer=r.rax;
    CHECK(timer && kwin_vm_write(f.test.p.vm,OUT,&(u64){UINT64_MAX-9999},8));
    pool_api(&r,KFPOOL_SetThreadpoolTimer,timer,OUT,0,0);
    ++ticks;
    pool_api(&r,KFPOOL_WaitForThreadpoolTimerCallbacks,timer,0,0,0);
    CHECK(!kwin_thread_is_running(f.t.relay,&f.test.p));
    sched(&r,false,2003);
    gate_in(&r);
    CHECK(r.rip==START && r.rcx && r.rdx==0x222 && r.r8==timer && !r.r9);
    response(&r,0);handoff(&r);
    park(&r);
    CHECK(!r.rax && !pool.drain && !pool.executing);
    pool_api(&r,KFPOOL_CloseThreadpoolTimer,timer,0,0,0);
    pool_finish(&r,0);
}
static void pool_wait(void) {
    pool_begin();
    struct regs r=frame(KFFH_CreateEventW,0,0,0,0);
    CHECK(kwin_ff_handles_call(&f.h,&f.test.p,&r) && r.rax);
    const u64 event=r.rax;
    pool_api(&r,KFPOOL_CreateThreadpoolWait,START,0x333,0,0);
    const u64 wait=r.rax;
    CHECK(wait && kwin_vm_write(f.test.p.vm,OUT,&(u64){0},8));
    pool_api(&r,KFPOOL_SetThreadpoolWait,wait,event,OUT,0);
    sched(&r,true,2003);
    gate_in(&r);
    CHECK(r.rip==START && r.rcx && r.rdx==0x333 && r.r8==wait && r.r9==258);
    response(&r,0);handoff(&r);
    park(&r);
    r=frame(KFPOOL_RegisterWaitForSingleObject,OUT,event,START,0x444);
    const u64 more[2]={0,8};
    CHECK(kwin_vm_write(f.test.p.vm,r.rsp+40,more,16));
    CHECK(kwin_ff_pool_call(&pool,&f.test.p,&r) && r.rax==1);
    handoff(&r);
    const u64 reg=value(f.test.p.vm,OUT,8);
    CHECK(reg);
    sched(&r,true,2003);
    gate_in(&r);
    CHECK(r.rip==START && r.rcx==0x444 && r.rdx==1 && !r.r8 && !r.r9);
    response(&r,0);handoff(&r);
    park(&r);
    pool_api(&r,KFPOOL_CloseThreadpoolWait,wait,0,0,0);
    pool_api(&r,KFPOOL_UnregisterWaitEx,reg,0,0,0);
    pool_finish(&r,1);
}
static void never_armed(void) {
    pool_begin();
    struct regs r;
    pool_api(&r,KFPOOL_CreateThreadpoolTimer,START,0,0,0);
    CHECK(r.rax);
    pool_api(&r,KFPOOL_CloseThreadpoolTimer,r.rax,0,0,0);
    pool_finish(&r,0);
}
#endif
static u64 snapshot(u64 h,u64 dest) {
    return invoke(KFT_GetThreadContext,h,dest,0,0,0,0);
}
static void context(void) {
    setup(NO_TLS,false);
    CHECK(api(KFT_DisableThreadLibraryCalls,DLL));
    CHECK(kwin_ff_thread_activate(&f.t));
    u64 h=begin(KFT_CreateThread,START,4,0),limited;
    CHECK(h && !kwin_ffh_thread_open(&f.h,2003,0x800,&limited));
    const u64 dst=OUT;struct ku_ctx c;kwin_vm *vm=f.test.p.vm;
    memset(&c,0xcc,sizeof c);
    c.flags=0x10000b;
    CHECK(kwin_vm_write(vm,dst,&c,sizeof c));
    CHECK(!snapshot(limited,dst) && last()==5);
    CHECK(!snapshot(UINT64_MAX-1,dst) && last()==50);
    CHECK(!snapshot(h,dst+1) && last()==87);
    CHECK(!snapshot(h,START) && last()==998);
    CHECK(!snapshot(h,KWIN_WORKER_LOW) && last()==998);
    CHECK(!snapshot(h,KWIN_WORKER_TEB) && last()==998);
    CHECK(!snapshot(h,KWIN_TLS_WORKER_BASE) && last()==998);
    CHECK(!snapshot(h,TOP-192) && last()==998);
    CHECK(value(vm,dst+248,8)==UINT64_C(0xcccccccccccccccc));
    CHECK(snapshot(h,dst) && kwin_vm_read(vm,&c,dst,sizeof c));
    CHECK(c.flags==0x10000b && c.ip==KFT_GATE && c.gpr[4]==KWIN_WORKER_TOP-40);
    CHECK(c.cs==0x23 && c.ss==0x1b && c.eflags==0x202 && c.mxcsr==0x1f80);
    CHECK(c.fx[0]==0x7f && c.fx[1]==3 && c.fx[24]==0x80 && c.fx[25]==0x1f);
    CHECK(c.ds==0xcccc && c.debug[0]==UINT64_C(0xcccccccccccccccc));
    c.flags=0x10001f;
    CHECK(kwin_vm_write(vm,dst,&c,sizeof c));
    CHECK(!snapshot(h,dst) && last()==87);
    c.flags=0x10000f;
    CHECK(kwin_vm_write(vm,dst,&c,sizeof c));
    CHECK(api(KFT_ResumeThread,h)==1);
    CHECK(!snapshot(h,dst) && last()==170);
    struct regs r=frame(KFWS_SwitchToThread,0,0,0,0);
    CHECK(kwin_ff_wait_call(&f.wait,&f.test.p,f.t.relay,&r) && r.rax==1);
    sched(&r,false,2003);
    r.rax=KFT_GATE_OP; r.rip+=7; r.vec=128;
    CHECK(kwin_ff_thread_call(&f.t,&f.test.p,&r) && r.rip==START && r.rcx==123);
    r.r9=567;r.r12=890;r.rax=456;
    /* The synthetic worker owns these bytes; none of the reserved FX
     * area or empty x87 slots may appear in an exposed context. */
    memset(f.fx,0xa5,sizeof f.fx);
    f.fx[3]=0;f.fx[4]=2;f.fx[24]=0x80;f.fx[25]=0x1f;f.fx[26]=f.fx[27]=0;
    sched(&r,true,2002);
    CHECK(!api(KFT_SuspendThread,h));
    CHECK(snapshot(h,dst) && kwin_vm_read(vm,&c,dst,sizeof c));
    CHECK(c.ip==START && c.gpr[4]==KWIN_WORKER_TOP-88 && c.gpr[1]==123 && c.gpr[0]==456);
    CHECK(c.gpr[9]==567 && c.gpr[12]==890 && c.ds==0x1b && c.gs==0x1b);
    CHECK(!c.fx[5] && !(c.fx[7]&0xf8) && !c.fx[8] && !c.fx[20] && !c.fx[32]);
    CHECK(c.fx[48]==0xa5 && !c.fx[58] && c.fx[160]==0xa5 && !c.fx[416] && !c.fx[511]);
    c.flags=0x100002;c.gpr[4]=444;c.mxcsr=1337;c.ip=1234;c.gpr[0]=0;
    CHECK(kwin_vm_write(vm,dst,&c,sizeof c) && snapshot(h,dst) && kwin_vm_read(vm,&c,dst,sizeof c));
    CHECK(c.ip==1234 && c.gpr[4]==444 && c.gpr[0]==456 && c.mxcsr==1337);
    CHECK(api(KFT_ResumeThread,h)==1);
    r=frame(KWIN_FF_WAIT_OP,h,50,0,0);
    CHECK(kwin_ff_wait_call(&f.wait,&f.test.p,f.t.relay,&r));
    sched(&r,false,2003);
    CHECK(r.rip==START && r.rax==456 && r.r12==890 && f.fx[511]==0xa5);
    r.r12=0;
    response(&r,71);
    sched(&r,false,2002);
    CHECK(!snapshot(h,dst) && last()==6);
    CHECK(kwin_ff_thread_leave(&f.t));
    clear();
}
int main(int argc,char **argv) {
    CHECK(argc==2);dir=argv[1];
    kwin_vm_test_cr3=virt_to_phys(root);
    setup(OK,true);clear();
    callbacks();end_thread();context();
#ifdef KWIN_FF_POOL_ENABLED
    pool_work();pool_timer();pool_wait();never_armed();
#endif
    printf("Threads: PASS %u (10/806 conditional slots, real VM, TLS, FLS and scheduler; host frames)\n",checks);
    return 0;
}
