#include "kwin_pipes.h"
#include "kwin_invoke.h"
#include "kwin_time.h"
#define SELECT_PIPE(name,id,argc) OP_##name = id,
#define SELECT_CORE(name,id) OP_##name = id,
enum ops { KWIN_PIPE_APIS(SELECT_PIPE) KWIN_PROCESS_APIS(SELECT_CORE) };
#undef SELECT_PIPE
#undef SELECT_CORE
enum { RW = KWIN_VM_R|KWIN_VM_W, RX = KWIN_VM_R|KWIN_VM_X,
       DENIED=5, BAD_HANDLE=6, NO_MEMORY=8, UNSUPPORTED=50, INVALID=87, BROKEN=109,
       NO_ACCESS=998, TIMED_OUT=258, ACTIVE=259, PIPE_BYTES=64, IO_MAX=128,
       PROC_HANDLE=4, MAIN_HANDLE=5, N_HANDLES=6 };
enum state { DORMANT, READY, READING, WRITING, JOINING, DONE };
struct pipe { u8 bytes[PIPE_BYTES]; u32 start, size; };
struct win_startup {
    u32 cb, pad0;
    u64 reserved, desktop, title;
    u32 x, y, width, height, cols, rows, fill, flags;
    u16 show, reserved_size;
    u32 pad1;
    u64 reserved2, input, output, error;
};
struct win_security { u32 length; u64 descriptor; u32 inherit; };
struct win_pair { u64 process, thread; u32 pid, tid; };
_Static_assert(sizeof(struct win_startup) == 104 && offsetof(struct win_startup,input) == 80, "STARTUPINFO");
_Static_assert(sizeof(struct win_security) == 24 && offsetof(struct win_security,inherit) == 16, "SECURITY_ATTRIBUTES");
_Static_assert(sizeof(struct win_pair) == 24, "PROCESS_INFORMATION");
struct io {
    u8 bytes[IO_MAX];
    u32 slot, length, position;
    u64 buffer, count;
};
struct task {
    struct kwin_process *p;
    struct regs r;
    u8 fx[512];
    enum state status;
    u32 open, inherit;
    struct io io;
    u64 deadline;
};
struct kwin_ferry {
    struct task task[2];
    struct pipe streams[2];
    u32 current, built, serial;
    bool pending_observation;
    struct win_startup startup;
    struct kwin_pipe_stats stats;
};

static unsigned bits(u32 x) {
    unsigned n = 0;
    while (x) { x &= x-1; ++n; }
    return n;
}
bool kwin_pipe_handle_kind(u64 h) {
    return h >= 0x5a000000 && h <= 0x5afffffc && !(h&3);
}
/* Every slot in a launch has exactly one lifetime and belongs only to
 * processes granted its bit. No guessed numeric value confers ownership. */
static u64 token(const struct kwin_ferry *s, u32 slot) {
    return UINT64_C(0x5a000000) + s->serial*32u + 4u*slot;
}
static u32 lookup(const struct kwin_ferry *s, const struct task *t, u64 h) {
    if (kwin_pipe_handle_kind(h))
        for (u32 n=0;n<N_HANDLES;++n)
            if ((t->open & (1u<<n)) && h == token(s,n)) return n;
    return N_HANDLES;
}
static bool fail(struct task *t, struct regs *r, u32 err) {
    r->rax = 0;
    return kwin_process_write_error(t->p,err);
}
static bool invalid_handle(struct kwin_ferry *s, struct task *t, struct regs *r) {
    ++s->stats.bad_handle;
    return fail(t,r,BAD_HANDLE);
}
static bool denied(struct kwin_ferry *s, struct task *t, struct regs *r) {
    ++s->stats.denied;
    return fail(t,r,DENIED);
}
static bool u32out(struct task *t, u64 p, u32 v) { return kwin_vm_write(t->p->vm,p,&v,4); }
static bool u64out(struct task *t, u64 p, u64 v) { return kwin_vm_write(t->p->vm,p,&v,8); }
static bool publish(struct task *t, struct regs *r, u64 p, u32 v) {
    if (!u32out(t,p,v)) return fail(t,r,NO_ACCESS);
    r->rax = 1;
    return true;
}
static bool current_ok(struct kwin_ferry *s) {
    if (!s || s->current > 1) return false;
    u64 actual;
    __asm__ volatile ("mov %%cr3,%0" : "=r"(actual));
    if (actual != kwin_vm_cr3(s->task[s->current].p->vm)) return false;
    if (s->pending_observation) {
        ++s->stats.observed;
        s->pending_observation = false;
    }
    return true;
}
struct kwin_ferry *kwin_ferry_open(struct kwin_process *parent, struct kwin_process *child, u64 entry) {
    if (!parent || !child || !kwin_process_ready(parent) || !kwin_process_ready(child) ||
        parent->pid == child->pid || parent->tid == child->tid ||
        kwin_vm_cr3(parent->vm) == kwin_vm_cr3(child->vm) ||
        !kwin_vm_check(parent->vm,entry,1,RX) || !kwin_vm_check(child->vm,entry,1,RX) ||
        !kwin_vm_check(parent->vm,KWIN_FERRY_PRIVATE,4096,RW) ||
        kwin_vm_check(child->vm,KWIN_FERRY_PRIVATE,1,KWIN_VM_R)) return NULL;
    struct kwin_ferry *s = kmalloc_try(sizeof *s);
    if (!s) return NULL;
    memset(s,0,sizeof *s);
    s->serial = parent->pid & 0x7ffff;
    s->task[0].p = parent;
    s->task[0].status = READY;
    struct task *t = &s->task[1];
    t->p = child;
    t->r = (struct regs){.rip=entry,.rsp=child->layout.rsp,.cs=0x23,.ss=0x1b,.rflags=0x202};
    t->fx[0] = 0x7f; t->fx[1] = 0x03; t->fx[24]=0x80; t->fx[25]=0x1f;
    return s;
}
void kwin_ferry_close(struct kwin_ferry *s, struct kwin_pipe_stats *stats) {
    if (!s) return;
    s->stats.open_handles = bits(s->task[0].open)+bits(s->task[1].open);
    if (stats) *stats = s->stats;
    memset(s,0,sizeof *s);
    kfree(s);
}
static bool create_pipe(struct kwin_ferry *s, struct task *t, struct regs *r, const u64 *a) {
    if (s->current || s->built == 2 || s->stats.launched) return fail(t,r,NO_MEMORY);
    struct win_security sa = {0};
    if (a[2] && !kwin_vm_read(t->p->vm,&sa,a[2],sizeof sa)) return fail(t,r,NO_ACCESS);
    if ((a[2] && (sa.length!=sizeof sa || sa.descriptor)) || (u32)a[3] > PIPE_BYTES)
        return fail(t,r,UNSUPPORTED);
    if (!kwin_vm_check(t->p->vm,a[0],8,KWIN_VM_W) || !kwin_vm_check(t->p->vm,a[1],8,KWIN_VM_W))
        return fail(t,r,NO_ACCESS);
    if (a[1] < a[0]+8 && a[0] < a[1]+8) return fail(t,r,INVALID);
    u32 pair = 2*s->built;
    if (!u64out(t,a[0],token(s,pair)) || !u64out(t,a[1],token(s,pair+1))) return false;
    ++s->built;
    t->open |= 3u << pair;
    if (sa.inherit) t->inherit |= 3u << pair;
    r->rax = 1;
    return true;
}
static bool allowed_name(struct task *t, u64 addr) {
    static const char name[] = KWIN_FERRY_IMAGE;
    u16 path[sizeof name];
    if (!kwin_vm_read(t->p->vm,path,addr,sizeof path)) return false;
    for (u32 j=0;j<sizeof name;++j) if (path[j] != (u8)name[j]) return false;
    return true;
}
static bool launch(struct kwin_ferry *s, struct task *t, struct regs *r, const u64 *a) {
    /* Only the reviewed, already validated second image, no path search,
     * process attributes, arbitrary input arguments or side effects. */
    struct task *c = &s->task[1];
    if (s->current || s->stats.launched || c->status!=DORMANT || !allowed_name(t,a[0]) ||
        a[1] || a[2] || a[3] || !(u32)a[4] || (u32)a[5] || a[6] || a[7]) return denied(s,t,r);
    struct win_startup si;
    if (!kwin_vm_read(t->p->vm,&si,a[8],sizeof si) ||
        !kwin_vm_check(t->p->vm,a[9],sizeof(struct win_pair),KWIN_VM_W)) return fail(t,r,NO_ACCESS);
    u32 in=lookup(s,t,si.input),out=lookup(s,t,si.output);
    if (si.cb != sizeof si || si.reserved || si.desktop || si.title || si.flags != 0x100 ||
        si.reserved_size || si.reserved2 || si.error != si.output ||
        in>=4 || out>=4 || (in&1) || !(out&1) || in/2==out/2 ||
        t->inherit != ((1u<<in)|(1u<<out))) return denied(s,t,r);
    struct win_pair pair = {token(s,PROC_HANDLE), token(s,MAIN_HANDLE), c->p->pid, c->p->tid};
    if (!kwin_vm_write(t->p->vm,a[9],&pair,sizeof pair)) return false;
    t->open |= (1u<<PROC_HANDLE)|(1u<<MAIN_HANDLE);
    /* Publish only the validated pair. The startup block has no parent VAs. */
    s->startup = (struct win_startup){.cb=sizeof si, .flags=0x100, .input=si.input,
                                     .output=si.output,.error=si.output};
    c->open = c->inherit = t->inherit;
    s->stats.inherited = bits(c->open);
    s->stats.launched = 1;
    s->stats.child_code = ACTIVE;
    c->status = READY;
    r->rax = 1;
    return true;
}
static void finish_child(struct kwin_ferry *s, u32 code) {
    struct task *t = &s->task[1];
    s->stats.child_code = code;
    s->stats.retired = bits(t->open);
    t->open = t->inherit = 0;
    t->status = DONE;
    memset(&t->io,0,sizeof t->io);
}
bool kwin_ferry_fault(void *ctx, const struct regs *r, u64 address) {
    struct kwin_ferry *s = ctx;
    /* Only the specific child user-mode negative control is consumed.
     * Kernel faults, other vectors and unrelated child faults are not. */
    if (!current_ok(s) || s->current != 1 || s->task[1].status != READY ||
        r->vec != 14 || r->err != 4 || address != KWIN_FERRY_PRIVATE ||
        !kwin_vm_check(s->task[1].p->vm,r->rip,1,RX)) return false;
    s->stats.fault_vector = (u32)r->vec;
    s->stats.fault_error = (u32)r->err;
    s->stats.fault_address = address;
    s->stats.child_rip = r->rip;
    finish_child(s,0xc0000005u);
    return true;
}

static bool begin_io(struct kwin_ferry *s, struct task *t, struct regs *r, const u64 *a, bool write) {
    u32 n = (u32)a[2];
    if (!u32out(t,a[3],0)) return fail(t,r,NO_ACCESS);
    u32 slot = lookup(s,t,a[0]);
    if (slot>=4) return invalid_handle(s,t,r);
    if ((slot&1) != write) return denied(s,t,r);
    if (a[4] || n>IO_MAX) return fail(t,r,UNSUPPORTED);
    if (!n) { r->rax=1; return true; }
    if (!kwin_vm_check(t->p->vm,a[1],n,write ? KWIN_VM_R : KWIN_VM_W)) {
        ++s->stats.bad_buffer;
        return fail(t,r,NO_ACCESS);
    }
    if (a[3] < a[1]+n && a[1] < a[3]+4) return fail(t,r,INVALID);
    struct io *io = &t->io;
    *io = (struct io){.slot=slot,.length=n,.buffer=a[1],.count=a[3]};
    if (write && !kwin_vm_read(t->p->vm,io->bytes,a[1],n)) return false;
    t->status = write ? WRITING : READING;
    return true;
}

/* Once a lane blocks, its private source bytes are already copied. A read
 * copies only into the sealed *requester's* VM, not the current CPU's VM.
 * Closing the last peer wakes the opposite operation with BROKEN_PIPE. */
static bool pump(struct kwin_ferry *s, struct task *t) {
    if (t->status == JOINING) {
        if (s->task[1].status == DONE) t->r.rax = 0;
        else if (time_ms() >= t->deadline) t->r.rax = TIMED_OUT;
        else return true;
        t->status = READY;
        ++s->stats.wakeups;
        return true;
    }
    if (t->status!=READING && t->status!=WRITING) return true;
    struct io *io = &t->io;
    struct pipe *pipe = &s->streams[io->slot/2];
    bool peer = (s->task[0].open | s->task[1].open) & (1u<<(io->slot^1));
    if (!peer && (t->status == WRITING || !pipe->size)) {
        t->status = READY;
        ++s->stats.broken;
        memset(io,0,sizeof *io);
        return fail(t,&t->r,BROKEN);
    }
    if (t->status == READING) {
        if (!pipe->size) return true;
        u32 n = MIN(pipe->size,io->length);
        for (u32 i=0;i<n;++i) io->bytes[i]=pipe->bytes[(pipe->start+i)%PIPE_BYTES];
        if (!kwin_vm_write(t->p->vm,io->buffer,io->bytes,n) ||
            !u32out(t,io->count,n)) return false;
        pipe->start = (pipe->start+n)%PIPE_BYTES;
        pipe->size -= n;
        s->stats.received += n;
    } else {
        u32 pending = io->length-io->position;
        u32 n = MIN(pending,PIPE_BYTES-pipe->size);
        for (u32 i=0;i<n;++i)
            pipe->bytes[(pipe->start+pipe->size+i)%PIPE_BYTES]=io->bytes[io->position+i];
        pipe->size += n;
        io->position += n;
        s->stats.sent += n;
        if (io->position < io->length) {
            if (n) ++s->stats.stalled;
            return true;
        }
        if (!u32out(t,io->count,io->length)) return false;
    }
    ++s->stats.wakeups;
    memset(io,0,sizeof *io);
    t->status=READY;
    t->r.rax=1;
    return true;
}

bool kwin_ferry_call(void *ctx, struct regs *r) {
    struct kwin_ferry *s = ctx;
    if (!current_ok(s) || !r) return false;
    struct task *t = &s->task[s->current];
    if (t->status != READY) return false;
    ++s->stats.count[s->current];
    u32 argc;
    switch (r->rax) {
#define ARGS(name,id,count) case id: argc=count; break;
        KWIN_PIPE_APIS(ARGS)
#undef ARGS
    default: argc=4; break;
    }
    u64 a[12];
    if (!kwin_invoke_args(t->p->vm,r,argc,a)) return false;
    u32 slot = lookup(s,t,a[0]);
    switch (r->rax) {
    case OP_CreatePipe: return create_pipe(s,t,r,a);
    case OP_CreateProcessW: return launch(s,t,r,a);
    case OP_GetHandleInformation:
        if (slot >= N_HANDLES) return invalid_handle(s,t,r);
        return publish(t,r,a[1],(t->inherit>>slot)&1);
    case OP_SetHandleInformation:
        if (slot >= 4) return invalid_handle(s,t,r);
        if ((u32)a[1] != 1 || (u32)a[2] > 1) return fail(t,r,UNSUPPORTED);
        t->inherit = (t->inherit & ~(1u<<slot)) | ((u32)a[2]<<slot);
        r->rax=1;
        return true;
    case OP_GetStartupInfoW:
        if (!s->current) return kwin_process_call(t->p,r);
        r->rax=0;
        if (!kwin_vm_write(t->p->vm,a[0],&s->startup,sizeof s->startup))
            return fail(t,r,NO_ACCESS);
        return true;
    case OP_GetStdHandle:
        if (!s->current) return invalid_handle(s,t,r);
        if ((u32)a[0] == (u32)-10) r->rax = s->startup.input;
        else if ((u32)a[0] == (u32)-11 || (u32)a[0] == (u32)-12) r->rax = s->startup.output;
        else return invalid_handle(s,t,r);
        return true;
    case OP_CloseHandle:
        if (slot >= N_HANDLES) return invalid_handle(s,t,r);
        t->open &= ~(1u<<slot);
        t->inherit &= ~(1u<<slot);
        r->rax = 1;
        return true;
    case OP_ReadFile: return begin_io(s,t,r,a,false);
    case OP_WriteFile: return begin_io(s,t,r,a,true);
    case OP_ExitProcess:
        if (!s->current) return false;
        finish_child(s,(u32)a[0]);
        return true;
    case OP_GetExitCodeProcess:
        if (slot!=PROC_HANDLE) return invalid_handle(s,t,r);
        return publish(t,r,a[1],s->stats.child_code);
    case OP_WaitForSingleObject:
        if (slot!=PROC_HANDLE && slot!=MAIN_HANDLE) {
            if (!invalid_handle(s,t,r)) return false;
            r->rax=UINT32_MAX;
            return true;
        }
        if (s->task[1].status==DONE) r->rax=0;
        else if (!(u32)a[1]) r->rax=TIMED_OUT;
        else {
            t->status=JOINING;
            t->deadline=(u32)a[1]==UINT32_MAX ? UINT64_MAX : time_ms()+(u32)a[1];
        }
        return true;
    case OP_GetProcessId: case OP_GetThreadId:
        if ((r->rax==OP_GetProcessId && slot==PROC_HANDLE) ||
            (r->rax==OP_GetThreadId && slot==MAIN_HANDLE)) {
            r->rax=slot==PROC_HANDLE ? s->task[1].p->pid : s->task[1].p->tid;
            return true;
        }
        return kwin_process_call(t->p,r);
    case OP_GetEnvironmentVariableW: case OP_GetCurrentProcessId:
    case OP_GetCurrentThreadId: case OP_GetLastError: return kwin_process_call(t->p,r);
    case KWIN_TIME_GetTickCount64: {
        u32 e=0;
        return kwin_time_dispatch(t->p->vm,r,&e);
    }
    default: return false;
    }
}

/* Called with IRQs masked. Each return into the other VM is checked again
 * by the CPU gate; the next user service IRQ confirms the actual CR3. */
bool kwin_ferry_schedule(void *ctx, struct regs *r, u8 *fx, struct kwin_resume *next) {
    struct kwin_ferry *s=ctx;
    if (!r || !fx || !next || !current_ok(s)) return false;
    struct task *from=&s->task[s->current], *to=&s->task[1-s->current];
    bool timer=r->vec==32;
    from->r=*r;
    for (;;) {
        /* Pump both lanes before sleeping: a short read may release the
         * remaining bytes of a write on the opposite side. */
        if (!pump(s,from) || !pump(s,to) || !pump(s,from)) return false;
        if (from->status==READY && (!timer || to->status!=READY)) {
            *r=from->r;
            return true;
        }
        if (to->status==READY) break;
        if (!kwin_wait_tick()) return false;
    }
    memcpy(from->fx,fx,512);
    memcpy(fx,to->fx,512);
    *r=to->r;
    s->current=1-s->current;
    ++s->stats.switches;
    s->pending_observation=true;
    next->teb=to->p->layout.teb;
    next->vm=to->p->vm;
    return true;
}
