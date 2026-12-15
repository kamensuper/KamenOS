/* Isolated Win64 EXE process role. There is NO supervisor child permit,
 * secondary VM or child broker here. Do not silently drop requested
 * protections. ERROR_CHILD_PROCESS_BLOCKED is defined in SDK winerror.h.
 * https://learn.microsoft.com/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw
 */
#include "kwin_ff_childlock.h"
#include "kwin_guest_overlap.h"
#include "kwin_crtbytes.h"
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
enum { NOT_SUPPORTED=50, INVALID=87, BLOCKED=367, NO_ACCESS=998,
       SUSPENDED=4, UNICODE=0x400, EXTENDED=0x80000 };
static u64 root(void) {
#ifdef KWIN_VM_HOST_TEST
    extern u64 kwin_vm_test_cr3;
    return kwin_vm_test_cr3;
#else
    u64 cr3;
    __asm__ volatile ("mov %%cr3,%0" : "=r"(cr3));
    return cr3;
#endif
}
/* The application path is read-only. The Win32 command buffer must
 * be writable. Stay within page boundaries, allow no unbounded scans. */
static u32 string_arg(const kwin_vm *vm,u64 addr,bool writable) {
    if (!addr) return 0;
    if (addr&1) return NO_ACCESS;
    u8 buf[128];
    for (u32 left=65534;left;) {
        const u32 n=MIN(MIN(left,(u32)sizeof buf),4096u-(u32)(addr&4095));
        if ((writable && !kwin_vm_check(vm,addr,n,RW)) || !kwin_vm_read(vm,buf,addr,n))
            return NO_ACCESS;
        for (u32 j=0;j<n;j+=2) if (!kd16(buf+j))
            return left==65534 && !j?INVALID:0;
        left-=n;addr+=n;
    }
    return INVALID;
}
static u32 policy(struct kwin_ff_job *job,const struct regs *r,const u64 a[12]) {
    const kwin_vm *vm=job->owner;
    const u32 flags=(u32)a[5];
    if (!a[0] && !a[1]) return INVALID;
    if (a[2] || a[3] || (u32)a[4] || a[6] || (flags&~(u32)(SUSPENDED|UNICODE|EXTENDED)))
        return NOT_SUPPORTED;
    const u32 n=flags&EXTENDED?112u:104u;
    u8 si[112]={0};
    if (!kwin_vm_read(vm,si,a[8],n) || !kwin_vm_check(vm,a[9],24,RW)) return NO_ACCESS;
    if (kd32(si)!=n || kwin_guest_intersects(vm,a[8],n,a[9],24) ||
        kwin_guest_intersects(vm,a[9],24,r->rsp,88)) return INVALID;
    for (u32 i=8;i<104;i++) if (si[i]) return NOT_SUPPORTED;
    if (flags&EXTENDED) {
        struct kwin_ff_attr_spec attrs;
        const u64 list=kd64(si+104);
        if (!list || !kwin_ff_job_attributes(job,list,&attrs) || attrs.job ||
            (attrs.machine && attrs.machine!=0x8664)) return NOT_SUPPORTED;
    }
    u32 e=string_arg(vm,a[0],false);
    if (!e) e=string_arg(vm,a[1],true);
    if (!e) e=string_arg(vm,a[7],false);
    return e?e:BLOCKED;
}
bool kwin_ff_child_restricted(struct kwin_ff_job *job,struct kwin_process *p,
                              struct regs *r,enum kwin_ff_child_role role) {
    if (role!=KFC_ROLE_EXE_NO_CHILD || !job || !p || !r ||
        p->image_base!=UINT64_C(0x140000000) || !kwin_process_ready(p) ||
        !p->pid || !p->tid || job->owner!=p->vm || !job->handles || job->handles->owner!=p->vm ||
        !job->crt || job->crt->owner!=p->vm || !job->crt->bank || root()!=kwin_vm_cr3(p->vm) ||
        r->vec!=0x80 || r->err || r->cs!=0x23 || r->ss!=0x1b || r->rax!=KFC_CreateProcessW ||
        (r->rflags&0x202)!=0x202 || (r->rflags&~UINT64_C(0x10ed7)) ||
        !kcrt_exact(p->vm,KFC_CreateProcessW)) return false;
    const u64 bottom=p->active?p->active->stack_limit:p->stack_limit;
    const u64 top=p->active?p->active->stack_top:p->stack_top;
    u64 a[12],ret;
    if (!bottom || top<=bottom || r->rsp<bottom || r->rsp>=top || top-r->rsp<88 ||
        !kwin_invoke_args(p->vm,r,10,a) || !kwin_vm_read(p->vm,&ret,r->rsp,8) ||
        !kwin_vm_check(p->vm,ret,1,RX) || kwin_vm_check(p->vm,ret,1,KWIN_VM_W)) return false;
    const u32 e=policy(job,r,a);
    if (!kwin_process_write_error(p,e)) return false;
    r->rax=0;
    return true;
}

/* This isolated process has no right to write target processes or create
 * threads in another process. Never follow target pointers or touch any
 * guest output. Only update the calling thread's LastError and ABI result.
 * An invalid/foreign/private handle is distinct from a denied live one. */
bool kwin_ff_no_remote(const struct kwin_ff_job *job,struct kwin_process *p,
                       struct regs *r,enum kwin_ff_child_role role) {
    if (role!=KFC_ROLE_EXE_NO_CHILD || !job || !p || !r || !p->pid || !p->tid ||
        !kwin_process_ready(p) || p->image_base!=UINT64_C(0x140000000) ||
        job->owner!=p->vm || !job->handles || job->handles->owner!=p->vm ||
        root()!=kwin_vm_cr3(p->vm) || r->vec!=0x80 || r->err || r->cs!=0x23 || r->ss!=0x1b ||
        (r->rflags&0x202)!=0x202 || (r->rflags&~UINT64_C(0x10ed7))) return false;
    const u32 argc=r->rax==KFX_DENY_WRITE?5:r->rax==KFX_DENY_THREAD?7:0;
    const u64 low=p->active?p->active->stack_limit:p->stack_limit;
    const u64 high=p->active?p->active->stack_top:p->stack_top;
    u64 a[12],ret;
    if (!argc || !kcrt_exact(p->vm,(u32)r->rax) || r->rsp<low || r->rsp>=high ||
        high-r->rsp<8u*(1u+argc) || !kwin_invoke_args(p->vm,r,argc,a) ||
        !kwin_vm_read(p->vm,&ret,r->rsp,8) || ret<p->image_base || ret-p->image_base>=0x10a000 ||
        !kwin_vm_check(p->vm,ret,1,RX) || kwin_vm_check(p->vm,ret,1,KWIN_VM_W)) return false;
    const u32 status=kwin_ffh_self_access(job->handles,a[0],p->pid,0);
    if ((status && status!=6u) || !kwin_process_write_error(p,status?6u:5u)) return false;
    r->rax=0;
    return true;
}
