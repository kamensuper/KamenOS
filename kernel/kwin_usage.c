/* GetProcessTimes in the uniprocessor synchronous profile. The calibrated
 * KamenOS monotonic clock delimits user and service intervals. Sleeping in
 * the service, time between invocations and privileged work outside this
 * gate are not process CPU time. Resolution is one microsecond.
 * https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-getprocesstimes */
#include "kwin_usage.h"
#include "kwin_enter.h"
#include "kwin_time.h"
enum { INVALID=87,NO_ACCESS=998 };

bool kwin_usage_op(u64 op) { return op==KUS_GetProcessTimes; }
bool kwin_usage_enable(struct kwin_usage *s,const kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    const u32 op=KUS_GetProcessTimes;
    const u64 va=kwin_invoke_address(op);
    const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
    u8 buf[KWIN_THUNK_LEN];
    u64 created;
    if (!va || !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
        kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) || !kwin_vm_read(vm,buf,va,sizeof buf) ||
        memcmp(buf,expected,sizeof buf) || !kwin_time_filetime_utc(&created)) return false;
    *s=(struct kwin_usage){.owner=vm,.created=created};
    return true;
}
void kwin_usage_release(struct kwin_usage *s) {
    if (s && s->phase==KUS_STOPPED) *s=(struct kwin_usage){0};
}
u64 kwin_usage_import(const struct kwin_usage *s,const char *dll,const char *name,u16 ordinal) {
    if (!s || !s->owner || s->fault || !dll || !name || ordinal ||
        (strcmp(dll,"kernel32.dll") && strcmp(dll,"api-ms-win-core-processthreads-l1-1-0.dll")) ||
        strcmp(name,"GetProcessTimes")) return 0;
    return kwin_invoke_address(KUS_GetProcessTimes);
}
bool kwin_usage_admits(const struct kwin_usage *s,u64 cr3_pa,u64 teb) {
    return s && s->owner && !s->scheduled && !s->fault && s->phase==KUS_STOPPED && cr3_pa &&
        kwin_vm_cr3(s->owner)==cr3_pa && teb && (!s->teb || s->teb==teb) &&
        kwin_vm_check(s->owner,teb,0x68,KWIN_VM_R|KWIN_VM_W);
}
void kwin_usage_transition(struct kwin_usage *s,enum kwin_usage_phase next) {
    if (!s) return;
    __asm__ volatile ("lfence" ::: "memory");
    const u64 now=time_us();
    __asm__ volatile ("lfence" ::: "memory");
    u64 *elapsed=s->phase==KUS_USER?&s->user_us:s->phase==KUS_KERNEL?&s->kernel_us:NULL;
    if (!s->owner || now<s->last_us || (unsigned)next>KUS_WAIT ||
        (unsigned)s->phase>KUS_WAIT) s->fault=true;
    if (elapsed && !s->fault) {
        const u64 delta=now-s->last_us;
        if (*elapsed>UINT64_MAX/10 || delta>UINT64_MAX/10-*elapsed) s->fault=true;
        else *elapsed+=delta;
    }
    s->last_us=now;
    s->phase=next;
}
static bool error(struct kwin_process *p,struct regs *r,u32 reason) {
    r->rax=0;
    return kwin_process_write_error(p,reason);
}
bool kwin_usage_call(struct kwin_usage *s,struct kwin_process *p,struct regs *r,u32 access_error) {
    u64 a[12];
    if (!s || !s->owner || s->fault || s->phase!=KUS_KERNEL ||
        !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        (s->scheduled ? (s->scheduled!=p || !p->active) : p->active!=NULL) ||
        s->teb!=p->layout.teb || !r || (r->cs&3)!=3 || !kwin_usage_op(r->rax) ||
        !kwin_enter_usage_current(r,s) || !kwin_invoke_args(p->vm,r,5,a)) return false;
    if (access_error) return error(p,r,access_error);
    /* Preflight every destination before publishing anything. Different
     * views of the same writable physical bytes also count as aliasing. */
    for (u32 j=1;j<=4;j++) {
        if (!kwin_vm_check(p->vm,a[j],8,KWIN_VM_W)) return error(p,r,NO_ACCESS);
        for (u32 k=1;k<j;k++)
            if (kwin_vm_overlap(p->vm,a[j],8,a[k],8)) return error(p,r,INVALID);
    }
    kwin_usage_transition(s,KUS_KERNEL);
    if (s->fault) return false;
    /* Exit time is undefined for the only supported target: living self. */
    const u64 out[4]={s->created,0,s->kernel_us*10,s->user_us*10};
    for (u32 j=0;j<4;j++) if (!kwin_vm_write(p->vm,a[j+1],&out[j],8)) return false;
    r->rax=1;
    return true;
}
