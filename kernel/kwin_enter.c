/* Synchronous bootstrap boundary for KamenOS-owned Win64 fixtures.
   No kernel addresses are exported and no guest bytes execute at CPL0. */
#include "kwin_enter.h"
#include "kwin_usage.h"
#ifdef KWIN_THREAD_LAB_ENABLED
#include "kwin_vm.h"
#include "../compat/threads/kwin_threads.h"
#endif

#define USER_LIMIT (1ULL << 47)
#define EFER_MSR 0xc0000080u
#define SYSENTER_CS_MSR 0x174u
#define USER_IF 0x200u
#define CALL_LIMIT 1024u
#define TICK_LIMIT 250u

extern void kwin_arch_enter(u64 phys, u64 ip, u64 sp, u64 teb);
extern void kwin_arch_leave(void) __attribute__((noreturn));

/* One CPU, no nested invocations. All interrupt entry uses a separate
   supervisor stack, not the suspended caller's stack or a user pointer. */
static u8 trap_stack[32768] __attribute__((aligned(4096)));
static u8 guest_fx[512] __attribute__((aligned(16)));
static struct {
    kwin_result *out;
    kwin_write_fn write;
    void *ctx;
    kwin_service_fn service;
    kwin_schedule_fn schedule;
    kwin_child_fault_fn child_fault;
    struct kwin_usage *usage;
    u64 started;
    u32 tick_limit, call_limit;
    int status;
} run;

/* A trusted service may inspect only its own currently interrupted user
 * frame. Do not copy processor-reserved bytes, old x87 instruction/data
 * pointers, or the inactive contents of empty x87 stack slots. The active
 * guest FX storage is never exposed by pointer; the caller owns the copy.
 * A scheduler can replace the active owner and is deliberately excluded. */
#ifdef KWIN_FF_IRQ_WITNESS
#include "kwin_irq_guard.h"
static struct kwin_irq_guard last_driver_irq;
static u64 irq_cr3(void) {
    u64 x;
    __asm__ volatile ("mov %%cr3,%0":"=r"(x));
    return x;
}
#endif
static const struct regs *interrupted_user;
static bool fx_active(const struct regs *r) {
    return r && r==interrupted_user && run.out && run.service && !run.schedule &&
        r->vec==0x80 && !r->err && r->cs==0x23 && r->ss==0x1b;
}
static u64 read_msr(u32 index);
#ifdef KWIN_THREAD_LAB_ENABLED
/* A process accounting bank is never transferable between address spaces.
 * Match the two trusted relay views, not TEB data supplied by user memory. */
static bool usage_lane(const struct kwin_process *p,const kwin_vm *vm,u64 teb,u64 rsp) {
    if (!p || p->vm!=vm || !p->active || !p->tid) return false;
    const struct kwin_thread_view *t=p->active;
    if (t->teb!=teb || rsp<t->stack_limit || rsp>=t->stack_top) return false;
    if (t->tid==p->tid)
        return teb==p->layout.teb && t->stack_limit==p->stack_limit && t->stack_top==p->stack_top;
    return p->tid!=UINT32_MAX && t->tid==p->tid+1 && teb==KWIN_WORKER_TEB &&
        t->stack_limit==KWIN_WORKER_LOW && t->stack_top==KWIN_WORKER_TOP;
}
#endif
bool kwin_enter_usage_current(const struct regs *r,const struct kwin_usage *s) {
    if (!s || s!=run.usage) return false;
    if (!run.schedule) return !s->scheduled && fx_active(r);
#ifdef KWIN_THREAD_LAB_ENABLED
    if (!r || r!=interrupted_user || !run.out || !run.service || run.child_fault ||
        r->vec!=0x80 || r->err || r->cs!=0x23 || r->ss!=0x1b) return false;
    u64 cr3;
    __asm__ volatile ("mov %%cr3,%0" : "=r"(cr3));
    return cr3 && cr3==kwin_vm_cr3(s->owner) &&
        usage_lane(s->scheduled,s->owner,read_msr(0xc0000102u),r->rsp);
#else
    return false;
#endif
}
bool kwin_enter_snapshot_fx(const struct regs *r,u8 out[512]) {
    if (!out || !fx_active(r)) return false;
    memset(out,0,512);
    memcpy(out,guest_fx,5);
    out[6]=guest_fx[6];
    out[7]=guest_fx[7]&7u;
    memcpy(out+24,guest_fx+24,8);
    u32 top=(guest_fx[3]>>3)&7u;
    for (u32 j=0;j<8;++j)
        if ((guest_fx[4]>>((top+j)&7u))&1u)
            memcpy(out+32+j*16,guest_fx+32+j*16,10);
    memcpy(out+160,guest_fx+160,256);
    return true;
}
bool kwin_enter_restore_xmm(const struct regs *r,const u8 xmm[256]) {
    if (!xmm || !fx_active(r)) return false;
    /* Only plain user XMM data. No raw FXRSTOR input, MXCSR, x87 control
     * words, debug state, kernel registers or privileged state can change. */
    memcpy(guest_fx+160,xmm,256);
    return true;
}

static u64 read_msr(u32 index) {
    u32 a, d;
    __asm__ volatile("rdmsr" : "=a"(a), "=d"(d) : "c"(index));
    return ((u64)d << 32) | a;
}

static void write_msr(u32 index, u64 value) {
    __asm__ volatile("wrmsr" : : "a"((u32)value), "d"((u32)(value >> 32)),
                     "c"(index) : "memory");
}

static bool has_sysenter(void) {
    u32 a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    return (d & (1u << 11)) != 0;
}

/* This boundary saves the x87/SSE set used by this kernel. Decline an
   extended state configuration which would require an XSAVE backing area. */
static bool supported_cpu(u64 cr3_pa) {
    u64 cr3, cr4;
    __asm__ volatile("mov %%cr3,%0; mov %%cr4,%1" : "=r"(cr3), "=r"(cr4));
    if ((cr3 & ~4095ULL) == cr3_pa || (cr4 & ((1u << 12) | (1u << 17)))) return false;
    if (cr4 & (1u << 18)) {
        u32 lo, hi;
        __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
        if (hi || (lo & ~3u)) return false;
    }
    return (read_msr(EFER_MSR) & (1u << 11)) != 0; /* NXE */
}

static void finish(struct regs *r, int status) __attribute__((noreturn));
static void finish(struct regs *r, int status) {
    kwin_result *out = run.out;
    out->vector = r->vec;
    out->error = r->err;
    out->rip = r->rip;
    out->cs = r->cs;
    if (r->vec == 14) __asm__ volatile("mov %%cr2,%0" : "=r"(out->cr2));
    run.status = status;
    kwin_arch_leave();
}

bool kwin_wait_tick(void) {
    if (!run.out || pit_ticks - run.started >= run.tick_limit) return false;
    /* only the normal already-enabled PIC IRQ paths may nest here */
    if (run.usage) kwin_usage_transition(run.usage,KUS_WAIT);
    __asm__ volatile("sti; hlt; cli" ::: "memory");
    if (run.usage) kwin_usage_transition(run.usage,KUS_KERNEL);
    return pit_ticks - run.started < run.tick_limit;
}

/* All switches happen after SWAPGS, on TSS.RSP0, with IRQs masked.
 * The old user GS is now IA32_KERNEL_GS_BASE. The ISR will exchange the
 * incoming TEB back into GS on return. No user pointer becomes a CR3. */
#ifdef KWIN_THREAD_LAB_ENABLED
static bool reschedule(struct regs *r) {
    struct kwin_resume next = {0};
    bool fault = r->vec < 32;
    if (!run.schedule(run.ctx, r, guest_fx, &next)) return false;
    if (run.usage) {
        const struct kwin_usage *s=run.usage;
        if (fault || (next.vm && next.vm!=s->owner) ||
            !usage_lane(s->scheduled,s->owner,next.vm?next.teb:read_msr(0xc0000102u),r->rsp))
            return false;
    }
    if (!next.vm) return !fault && !next.teb;
    u64 cr3 = kwin_vm_cr3(next.vm);
    if (!cr3 || r->cs != 0x23 || r->ss != 0x1b ||
        (r->rflags & 0x202) != 0x202 || (r->rflags & 0x67100) ||
        !kwin_vm_check(next.vm, next.teb, 0x68, KWIN_VM_R | KWIN_VM_W) ||
        !kwin_vm_check(next.vm, r->rip, 1, KWIN_VM_R | KWIN_VM_X) ||
        !kwin_vm_check(next.vm, r->rsp, 1, KWIN_VM_R | KWIN_VM_W)) return false;
    u64 old;
    __asm__ volatile ("mov %%cr3,%0" : "=r"(old));
    if (fault && cr3 == old) return false;
    if (cr3 != old) __asm__ volatile ("mov %0,%%cr3" :: "r"(cr3) : "memory");
    write_msr(0xc0000102u, next.teb);
    return true;
}
#endif

static void dispatch_trap(struct regs *r) {
    if (!run.out || (r->cs & 3) != 3)
        panic("KWin: unexpected trap outside user process (vec=%lu)", r->vec);
#if defined(KWIN_PIPE_LAB_ENABLED) && defined(KWIN_THREAD_LAB_ENABLED)
    if (r->vec == 14 && run.schedule && run.child_fault) {
        u64 address;
        __asm__ volatile ("mov %%cr2,%0" : "=r"(address));
        __asm__ volatile ("fxsave64 %0; fninit; ldmxcsr %1"
                          : "=m"(guest_fx) : "m"((const u32){ 0x1f80 }) : "memory");
        if (!run.child_fault(run.ctx,r,address)) finish(r,KWIN_FAULT);
        if (!reschedule(r)) finish(r,KWIN_PROTOCOL);
        __asm__ volatile ("fxrstor64 %0" :: "m"(guest_fx) : "memory");
        return;
    }
#endif
    if (r->vec < 32) finish(r, KWIN_FAULT);
    if (pit_ticks - run.started >= run.tick_limit) finish(r, KWIN_TIMEOUT);
    if (r->vec == 32) { /* timer IRQ, already acknowledged */
#ifdef KWIN_FF_IRQ_WITNESS
        kwin_irq_guard_observe(&last_driver_irq,r,irq_cr3(),read_msr(0xc0000102u));
#endif
#ifdef KWIN_THREAD_LAB_ENABLED
        if (run.schedule) {
            __asm__ volatile("fxsave64 %0; fninit; ldmxcsr %1"
                             : "=m"(guest_fx) : "m"((const u32){ 0x1f80 }) : "memory");
            bool ok = reschedule(r);
            __asm__ volatile("fxrstor64 %0" :: "m"(guest_fx) : "memory");
            if (!ok) finish(r, KWIN_PROTOCOL);
        }
#endif
        return;
    }
    if (r->vec != 0x80) finish(r, KWIN_PROTOCOL);
    if (++run.out->calls > run.call_limit) finish(r, KWIN_TIMEOUT);
#ifdef KWIN_FF_IRQ_WITNESS
    if (last_driver_irq.valid)
        (void)kwin_irq_guard_consume(&last_driver_irq,r,irq_cr3(),read_msr(0xc0000102u));
#endif

    switch (r->rax) {
    case 1:
        run.out->marker = r->rbx;
        r->rax = 0;
        return;
    case 2:
        run.out->exit_code = r->rbx;
        finish(r, KWIN_EXIT);
    case 3:
        if (!run.write || !r->rcx || r->rcx > 4096 ||
            r->rbx < 0x10000 || r->rbx > USER_LIMIT - r->rcx ||
            !run.write(run.ctx, r->rbx, r->rcx))
            finish(r, KWIN_PROTOCOL);
        r->rax = r->rcx;
        return;
    default:
        if (run.service) {
            /* The compositor may call code that uses SSE. Keep the
               user FX image independent even on ordinary system returns. */
            __asm__ volatile("fxsave64 %0; fninit; ldmxcsr %1"
                             : "=m"(guest_fx) : "m"((const u32){ 0x1f80 }) : "memory");
            interrupted_user=r;
            bool handled = run.service(run.ctx, r);
            interrupted_user=NULL;
#ifdef KWIN_THREAD_LAB_ENABLED
            if (handled && run.schedule) handled = reschedule(r);
#endif
            __asm__ volatile("fxrstor64 %0" :: "m"(guest_fx) : "memory");
            if (pit_ticks - run.started >= run.tick_limit) finish(r, KWIN_TIMEOUT);
            if (handled) return;
        }
        finish(r, KWIN_PROTOCOL);
    }
}

void kwin_trap(struct regs *r) {
    if (run.usage) kwin_usage_transition(run.usage,KUS_KERNEL);
    dispatch_trap(r);
    if (run.usage) kwin_usage_transition(run.usage,KUS_USER);
}

int kwin_enter(u64 cr3_pa, u64 entry, u64 rsp, kwin_write_fn write,
               void *ctx, kwin_result *out) {
    return kwin_enter_ex(cr3_pa, entry, rsp, write, ctx, out, NULL);
}

int kwin_enter_ex(u64 cr3_pa, u64 entry, u64 rsp, kwin_write_fn write,
                  void *ctx, kwin_result *out, const struct kwin_enter_options *options) {
    if (!out || run.out) return KWIN_INVALID;
    if (options && options->child_fault) {
#ifndef KWIN_PIPE_LAB_ENABLED
        return KWIN_INVALID;
#else
        if (!options->schedule) return KWIN_INVALID;
#endif
    }
    if (options && options->schedule) {
#ifndef KWIN_THREAD_LAB_ENABLED
        return KWIN_INVALID;
#else
        if (!options->service || !options->teb) return KWIN_INVALID;
#endif
    }
    *out = (kwin_result){0};
    if (!cr3_pa || (cr3_pa & 4095) || cr3_pa >= (1ULL << 52) ||
        entry < 0x10000 || entry >= USER_LIMIT ||
        rsp < 0x10000 || rsp > USER_LIMIT - 40 || (rsp & 15) != 8 ||
        (options && options->teb && (options->teb < 0x10000 || options->teb >= USER_LIMIT)) ||
        !irq_alive || !supported_cpu(cr3_pa))
        return KWIN_INVALID;

    if (options && options->usage_process && (!options->schedule || !options->usage))
        return KWIN_INVALID;
    if (options && options->usage) {
        if (options->child_fault || !options->service ||
            !kwin_usage_admits(options->usage,cr3_pa,options->teb)) return KWIN_INVALID;
#ifdef KWIN_THREAD_LAB_ENABLED
        const struct kwin_process *p=options->usage_process;
        if (options->schedule && (!p || !kwin_process_ready(p) ||
            options->teb!=p->layout.teb || !usage_lane(p,options->usage->owner,options->teb,rsp)))
            return KWIN_INVALID;
#endif
    }

    /* GUI paths may compose native demo windows on this supervisor stack.
       Avoid paying for the large transient stack on ordinary boots. */
    u8 *large_stack = options && options->service ? kmalloc_try(512 * 1024 + 16) : NULL;
    if (options && options->service && !large_stack) return KWIN_INVALID;
    u64 flags = irq_save();
    if (!(flags & USER_IF) || (inb(0x21) & 1)) {
        irq_restore(flags);
        if (large_stack) kfree(large_stack);
        return KWIN_INVALID;
    }

    /* No alternate fast system-call entry exists in KamenOS. Do not rely
       on the firmware's disposition of the SYSCALL and SYSENTER MSRs. */
    u64 efer = read_msr(EFER_MSR);
    u64 sep_cs = has_sysenter() ? read_msr(SYSENTER_CS_MSR) : 0;
    if (efer & 1) write_msr(EFER_MSR, efer & ~1ULL);
    if (sep_cs) write_msr(SYSENTER_CS_MSR, 0);
    u64 top = large_stack ? ((u64)large_stack + 512 * 1024 + 16) & ~15ULL :
                           (u64)(trap_stack + sizeof trap_stack);
    kwin_cpu_arm(top);
#ifdef KWIN_FF_IRQ_WITNESS
    last_driver_irq=(struct kwin_irq_guard){0};
#endif
    run.out = out;
    run.write = write;
    run.ctx = ctx;
    run.started = pit_ticks;
    run.service = options ? options->service : NULL;
    run.schedule = options ? options->schedule : NULL;
    run.child_fault = options ? options->child_fault : NULL;
    run.tick_limit = options && options->tick_limit ? options->tick_limit : TICK_LIMIT;
    run.call_limit = options && options->call_limit ? options->call_limit : CALL_LIMIT;
    run.status = KWIN_INVALID;
    run.usage = options ? options->usage : NULL;
    if (run.usage) {
        run.usage->teb=options->teb;
        run.usage->scheduled=options->usage_process;
        kwin_usage_transition(run.usage,KUS_USER);
    }

    kwin_arch_enter(cr3_pa, entry, rsp, options ? options->teb : 0);
#ifdef KWIN_FF_IRQ_WITNESS
    last_driver_irq=(struct kwin_irq_guard){0};
#endif

    /* Resumed in the original address space with IF clear. */
    if (run.usage) {
        kwin_usage_transition(run.usage,KUS_STOPPED);
        run.usage->scheduled=NULL;
    }
    run.usage=NULL;
    kwin_cpu_disarm();
    if (sep_cs) write_msr(SYSENTER_CS_MSR, sep_cs);
    if (efer & 1) write_msr(EFER_MSR, efer);
    int status = run.status;
    interrupted_user=NULL;
    run.out = NULL;
    run.write = NULL;
    run.ctx = NULL;
    run.service = NULL;
    run.schedule = NULL;
    run.child_fault = NULL;
    irq_restore(flags);
    if (large_stack) kfree(large_stack);
    return status;
}
