/* Admission for a SINGLE prebuilt private Win64 guest child. This is a
 * launch policy plus an actual two-process scheduler. No host child,
 * no handle inheritance, no mutable image path or runtime code transfer.
 * https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw
 */
#include "kwin_ff_child.h"
#include "kwin_ff_thread.h"
#include "kwin_ff_wait.h"
#include "kwin_guest_overlap.h"
#include "kwin_crtbytes.h"
#ifndef KWIN_FF_CHILD_SCHEDULER
#error This profile requires the isolated child process scheduler
#endif
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
enum { DENIED=5,BAD_HANDLE=6,NO_MEMORY=8,UNSUPPORTED=50,INVALID=87,NO_ACCESS=998,
       SYNC=0x100000,THREAD_RESUME=2,PROCESS_QUERY=0x1000,THREAD_QUERY=0x800,
       SUSPENDED=4,UNICODE=0x400,EXTENDED=0x80000,WAIT_TIMEOUT_CODE=258 };
enum state { DORMANT, HELD, READY, DONE };
struct process_info { u64 handles[2];u32 pid,tid; };
_Static_assert(sizeof(struct process_info)==24,"Win64 PROCESS_INFORMATION");
struct task {
    struct kwin_process *p;
    struct regs frame;
    u8 fx[512];
};
struct kwin_ff_child {
    struct kwin_ff_job *job;
    struct task lane[2];
    kwin_ff_child_permit permit;
    void *guard;
    u64 entry,wait_start;
    u32 current,timeout;
    enum state life;
    bool bound,waiting,observe;
    struct kwin_ff_child_stats stats;
};
static bool primary(const struct kwin_process *p) {
    return p && p->vm && p->pid && p->tid && p->pid!=p->tid &&
        (!p->active || (p->active->tid==p->tid && p->active->teb==p->layout.teb &&
          p->active->stack_top==p->stack_top && p->active->stack_limit==p->stack_limit));
}
static bool independent(const struct kwin_process *a,const struct kwin_process *b) {
    return primary(a) && primary(b) && a!=b && a->vm!=b->vm &&
        a->tid!=UINT32_MAX && b->tid!=UINT32_MAX &&
        b->pid!=a->pid && b->pid!=a->tid && b->pid!=a->tid+1 &&
        b->tid!=a->pid && b->tid!=a->tid && b->tid!=a->tid+1 &&
        kwin_vm_cr3(a->vm)!=kwin_vm_cr3(b->vm);
}
static bool candidate(const struct kwin_ff_child *s) {
    if (!s || !s->job || !s->guard || !s->permit || !s->entry ||
        !independent(s->lane[0].p,s->lane[1].p) || s->job->owner!=s->lane[0].p->vm ||
        !kwin_ff_job_allows_unattached_child(s->job)) return false;
    const struct kwin_process *c=s->lane[1].p;
    return kwin_process_ready(c) && kwin_vm_check(c->vm,s->entry,1,RX) &&
        !kwin_vm_check(c->vm,s->entry,1,KWIN_VM_W) &&
        kcrt_exact(s->job->owner,KFC_CreateProcessW) &&
        kcrt_exact(c->vm,KFC_ExitProcess) &&
        s->permit(s->guard,c,s->entry,NULL);
}
struct kwin_ff_child *kwin_ff_child_open(struct kwin_ff_job *job,
    struct kwin_process *parent,struct kwin_process *child,u64 entry,
    kwin_ff_child_permit permit,void *guard) {
    if (!job || !independent(parent,child) || !permit || !guard ||
        parent->active || child->active || kwin_vm_cr3(parent->vm)) return NULL;
    struct kwin_ff_child *s=kmalloc_try(sizeof *s);
    if (!s) return NULL;
    memset(s,0,sizeof *s);
    s->lane[0].p=parent;s->lane[1].p=child;
    s->entry=entry;s->guard=guard;s->permit=permit;s->job=job;
    if (!candidate(s)) { kwin_ff_child_close(s,NULL);return NULL; }
    return s;
}
u64 kwin_ff_child_import(const struct kwin_ff_child *s,const char *dll,
                           const char *name,u16 ordinal) {
    if (!s || ordinal || !name || !dll || strcmp(dll,"kernel32.dll") ||
        strcmp(name,"CreateProcessW") || !candidate(s) ||
        (kwin_vm_cr3(s->job->owner) && !s->bound)) return 0;
    return kwin_invoke_address(KFC_CreateProcessW);
}
bool kwin_ff_child_bind(struct kwin_ff_child *s) {
    if (!candidate(s) || s->bound || !kwin_process_ready(s->lane[0].p)) return false;
    s->bound=true;
    return true;
}
void kwin_ff_child_close(struct kwin_ff_child *s,struct kwin_ff_child_stats *stats) {
    if (!s) return;
    if (stats) *stats=s->stats;
    volatile u8 *wipe=(volatile u8 *)s;
    for (size_t j=0;j<sizeof *s;++j) wipe[j]=0;
    kfree(s);
}
bool kwin_ff_child_drained(const struct kwin_ff_child *s) {
    return s && s->bound && !s->current && !s->waiting && !s->observe &&
        ((s->life==DORMANT && !s->stats.launches && !s->stats.switches) ||
         (s->life==DONE && s->stats.launches==1 && s->stats.started && s->stats.retired &&
          s->stats.switches>=2 && s->stats.switches==s->stats.observed));
}
static u64 active_root(void) {
#ifdef KWIN_VM_HOST_TEST
    extern u64 kwin_vm_test_cr3;
    return kwin_vm_test_cr3;
#else
    u64 cr3;
    __asm__ volatile ("mov %%cr3,%0" : "=r"(cr3));
    return cr3;
#endif
}
struct kwin_process *kwin_ff_child_current(struct kwin_ff_child *s) {
    if (!s || !s->bound || s->current>1) return NULL;
    struct kwin_process *p=s->lane[s->current].p;
    if (!primary(p) || !kwin_process_ready(p) || active_root()!=kwin_vm_cr3(p->vm))
        return NULL;
    if (s->observe) {
        ++s->stats.observed;
        s->observe=false;
    }
    return p;
}
static const u8 *snapshot(const struct kwin_process *p,u64 addr,u32 n) {
    const u64 base=p->layout.teb;
    return p->snapshot && addr>=base && n<=p->layout.bytes &&
        addr-base<=p->layout.bytes-n ? p->snapshot+(addr-base):NULL;
}
static u32 length(const struct kwin_process *p,u64 addr) {
    const u8 *src=snapshot(p,addr,2);
    if (!src || (addr&1)) return 0;
    const u64 left=p->layout.bytes-(addr-p->layout.teb);
    for (u32 j=2;j<=left && j<=65534;j+=2) if (!kd16(src+j-2)) return j;
    return 0;
}
static bool exact(const struct kwin_process *p,u64 addr,const u8 *src,u32 n) {
    if (!src || !addr || (addr&1) || !n || !kwin_vm_check(p->vm,addr,n,KWIN_VM_R)) return false;
    u8 buf[128];
    while (n) {
        const u32 take=MIN(n,(u32)sizeof buf);
        if (!kwin_vm_read(p->vm,buf,addr,take) || memcmp(buf,src,take)) return false;
        addr+=take;src+=take;n-=take;
    }
    return true;
}
/* Parent arguments select no paths or flags outside the prebuilt
 * contract. Compare immutable snapshots and actual candidate bytes.
 * Never reinterpret a user PEB pointer as an authoritative path. */
static bool request(const struct kwin_process *p,const struct kwin_process *c,const u64 *a) {
    const u32 pn=length(c,c->layout.image_path),cn=length(c,c->layout.command_line);
    const u8 *path=snapshot(c,c->layout.image_path,pn);
    const u8 *cmd=snapshot(c,c->layout.command_line,cn);
    const u32 dn=c->layout.directory_bytes,en=c->layout.environment_bytes;
    const u8 *dir=snapshot(c,c->layout.directory,dn);
    const u8 *env=snapshot(c,c->layout.environment,en);
    const u8 *pdir=snapshot(p,p->layout.directory,dn);
    if (pn<8 || cn<8 || !path || !cmd || !dir || !env || !pdir || !dn || !en ||
        p->layout.environment_bytes!=en ||
        p->layout.directory_bytes!=dn || memcmp(dir,pdir,dn) ||
        !exact(c,c->layout.image_path,path,pn) || !exact(c,c->layout.command_line,cmd,cn) ||
        !exact(p,p->layout.environment,env,en) || !exact(c,c->layout.environment,env,en)) return false;
    if (!a[0] && !a[1]) return false;
    if (a[0] && !exact(p,a[0],path,pn)) return false;
    if (a[1]) {
        if (!kwin_vm_check(p->vm,a[1],cn,RW) || !exact(p,a[1],cmd,cn)) return false;
    } else if (cn!=pn+4 || kd16(cmd)!='"' || kd16(cmd+cn-4)!='"' ||
               memcmp(path,cmd+2,pn-2)) return false;
    if (a[7] && !exact(p,a[7],dir,length(c,c->layout.directory))) return false;
    return true;
}
static bool fail(struct kwin_process *p,struct regs *r,u32 error,u64 value) {
    r->rax=value;
    return kwin_process_write_error(p,error);
}
static bool launch(struct kwin_ff_child *s,struct regs *r,const u64 *a) {
    struct kwin_process *p=s->lane[0].p,*c=s->lane[1].p;
    const u32 flags=(u32)a[5];
    if (s->current || s->life!=DORMANT || !candidate(s)) return fail(p,r,DENIED,0);
    if (a[2] || a[3] || (u32)a[4] || (flags&~(u32)(SUSPENDED|UNICODE|EXTENDED)) || a[6])
        return fail(p,r,UNSUPPORTED,0);
    const bool extended=!!(flags&EXTENDED);
    const u32 n=extended?112u:104u;
    u8 si[112]={0};
    struct process_info pi={.pid=c->pid,.tid=c->tid};
    if (!kwin_vm_read(p->vm,si,a[8],n) || !kwin_vm_check(p->vm,a[9],sizeof pi,RW))
        return fail(p,r,NO_ACCESS,0);
    if (kd32(si)!=n || kwin_guest_intersects(p->vm,a[8],n,a[9],sizeof pi) ||
        kwin_guest_intersects(p->vm,a[9],sizeof pi,r->rsp,88)) return fail(p,r,INVALID,0);
    for (u32 j=8;j<104;j++) if (si[j]) return fail(p,r,UNSUPPORTED,0);
    if (extended) {
        const u64 list=kd64(si+104);
        struct kwin_ff_attr_spec attrs;
        /* Sealed KamenOS VMs enforce NX and this profile allows no
         * descendants. No nested job or unimplemented protection. */
        if (!list || !kwin_ff_job_attributes(s->job,list,&attrs) || attrs.job ||
            (attrs.machine && attrs.machine!=0x8664)) return fail(p,r,UNSUPPORTED,0);
    }
    if (!request(p,c,a)) return fail(p,r,DENIED,0);
    const u32 error=kwin_ffh_child_pair(s->job->handles,c->pid,c->tid,pi.handles);
    if (error) return fail(p,r,error,0);
    if (!kwin_vm_write(p->vm,a[9],&pi,sizeof pi)) return false;
    struct task *t=s->lane+1;
    t->frame=(struct regs){.rip=s->entry,.rsp=c->layout.rsp,.vec=0x80,.cs=0x23,.ss=0x1b,.rflags=0x202};
    t->fx[0]=0x7f;t->fx[1]=0x03;t->fx[24]=0x80;t->fx[25]=0x1f;
    s->life=flags&SUSPENDED?HELD:READY;
    s->stats.launches=1;s->stats.status=259;
    r->rax=1;
    return true;
}
static bool valid_frame(const struct kwin_process *p,const struct regs *r) {
    return r && (r->vec==32 || r->vec==0x80) && !r->err && r->cs==0x23 && r->ss==0x1b &&
        (r->rflags&0x202)==0x202 && !(r->rflags&~UINT64_C(0x10ed7)) &&
        r->rsp>=p->stack_limit && r->rsp<p->stack_top &&
        kwin_vm_check(p->vm,r->rsp,1,RW) && kwin_vm_check(p->vm,r->rip,1,RX) &&
        !kwin_vm_check(p->vm,r->rip,1,KWIN_VM_W);
}
/* Only a validated, normal terminal call from the child can satisfy a
 * waiter. A trap, direct driver exit, unbound service or budget timeout
 * instead aborts the entire private attempt; it cannot signal success. */
static bool finish(struct kwin_ff_child *s,struct regs *r,const u64 *a) {
    struct kwin_process *c=s->lane[1].p;
    if (s->current!=1 || s->life!=READY || !s->stats.started || s->stats.retired ||
        !s->permit(s->guard,c,s->entry,r) ||
        !kwin_ffh_child_finish(s->job->handles,c->pid,c->tid,(u32)a[0])) return false;
    s->life=DONE;
    s->stats.retired=true;
    s->stats.status=(u32)a[0];
    return true;
}
bool kwin_ff_child_call(struct kwin_ff_child *s,struct kwin_process *p,struct regs *r,bool *claimed) {
    if (!p || !claimed || kwin_ff_child_current(s)!=p || !valid_frame(p,r) ||
        r->vec!=0x80 || (!s->current && s->waiting) || (s->current && s->life!=READY))
        return false;
    const u64 op=r->rax;
    u64 a[12];
    *claimed=true;
    if (op==KFC_CreateProcessW) {
        if (!kwin_invoke_args(p->vm,r,10,a)) return false;
        return s->current?fail(p,r,DENIED,0):launch(s,r,a);
    }
    if (s->current) {
        if (op==KFC_ExitProcess)
            return kwin_invoke_args(p->vm,r,1,a) && finish(s,r,a);
        *claimed=false;
        return true;
    }
    const bool waiting=op==KWIN_FF_WAIT_OP || op==KFWS_WaitForSingleObjectEx;
    const bool resume=op==KFT_ResumeThread;
    const bool code=op==KFJ_GetExitCodeProcess || op==KFWS_GetExitCodeThread;
    if ((!waiting && !resume && !code) || s->life==DORMANT) { *claimed=false;return true; }
    if (!kwin_invoke_args(p->vm,r,resume?1u:op==KFWS_WaitForSingleObjectEx?3u:2u,a)) return false;
    struct kwin_ffh_object *o;
    struct kwin_ff_handles *h=s->job->handles;
    const struct kwin_process *c=s->lane[1].p;
    if (kwin_ffh_sync_access(h,a[0],0,0,&o) || !o || !o->manual ||
        !((o->type==KFFH_PROCESS && o->holder==c->pid) ||
          (o->type==KFFH_THREAD && o->holder==c->tid))) { *claimed=false;return true; }
    const bool thread=o->type==KFFH_THREAD;
    if ((resume && !thread) || (code && thread!=(op==KFWS_GetExitCodeThread)))
        return fail(p,r,BAD_HANDLE,resume?UINT32_MAX:0);
    const u32 rights=waiting?SYNC:resume?THREAD_RESUME:thread?THREAD_QUERY:PROCESS_QUERY;
    const u32 e=kwin_ffh_sync_access(h,a[0],rights,o->type,&o);
    if (e) return fail(p,r,e,code?0:UINT32_MAX);
    if (resume) {
        if (s->life==DONE) return fail(p,r,BAD_HANDLE,UINT32_MAX);
        r->rax=s->life==HELD;
        if (r->rax) { ++s->stats.resumes;s->life=READY; }
        return true;
    }
    if (code) {
        if (!kwin_vm_write(p->vm,a[1],&o->count,4)) return fail(p,r,NO_ACCESS,0);
        r->rax=1;
        return true;
    }
    if (op==KFWS_WaitForSingleObjectEx && (u32)a[2])
        return fail(p,r,UNSUPPORTED,UINT32_MAX);
    if (o->signaled) { r->rax=0;return true; }
    if (!(u32)a[1]) { r->rax=WAIT_TIMEOUT_CODE;return true; }
    if (s->life==HELD && (u32)a[1]==UINT32_MAX) return fail(p,r,1131,UINT32_MAX);
    s->timeout=(u32)a[1];s->wait_start=time_ms();s->waiting=true;
    ++s->stats.waits;
    return true;
}
static void pump(struct kwin_ff_child *s) {
    if (!s->waiting) return;
    if (s->life==DONE) s->lane[0].frame.rax=0;
    else if (s->timeout!=UINT32_MAX && time_ms()-s->wait_start>=s->timeout)
        s->lane[0].frame.rax=WAIT_TIMEOUT_CODE;
    else return;
    s->waiting=false;
    ++s->stats.wakes;
}
bool kwin_ff_child_schedule(void *ctx,struct regs *r,u8 *fx,struct kwin_resume *next) {
    struct kwin_ff_child *s=ctx;
    struct kwin_process *p=kwin_ff_child_current(s);
    if (!p || !valid_frame(p,r) || !fx || !next || next->teb || next->vm) return false;
    const u32 i=s->current,j=1-i;
    struct task *from=s->lane+i,*to=s->lane+j;
    from->frame=*r;
    for (;;) {
        pump(s);
        const bool current=i?s->life==READY:!s->waiting;
        const bool other=i?!s->waiting:s->life==READY;
        if (current && (r->vec!=32 || !other)) { *r=from->frame;return true; }
        if (other) break;
        if (!kwin_wait_tick()) return false;
    }
    if (!candidate(s) || !valid_frame(to->p,&to->frame)) return false;
    memcpy(from->fx,fx,512);
    memcpy(fx,to->fx,512);
    *r=to->frame;
    s->current=j;
    s->observe=true;
    ++s->stats.switches;
    if (j) s->stats.started=true;
    next->teb=to->p->layout.teb;
    next->vm=to->p->vm;
    return true;
}
