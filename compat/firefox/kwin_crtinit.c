/* Win64 C and C++ initialization and LIFO termination on the guest stack.
 * The kernel records and validates continuation state. A ret trampoline
 * captures EAX without making it the trusted service ID. No PE is executed
 * as a kernel pointer, no callback runs in the interrupt handler.
 * https://learn.microsoft.com/cpp/c-runtime-library/reference/initterm-initterm-e
 * https://learn.microsoft.com/cpp/c-runtime-library/execute-onexit-table-initialize-onexit-table-register-onexit-function */
#include "kwin_crtinit.h"
#include "kwin_crtbytes.h"
#include "kwin_guest_overlap.h"
#include "../dll/kwin_bytes.h"

#define PG KWIN_VM_PAGE_SIZE
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define BASE KWIN_CRTINIT_RETURN
#define TABLES KWIN_CRTINIT_TABLES
#define TOTAL (TABLES+1u)
#define MAXIMUM KWIN_CRTINIT_MAX
#define RUNTIME "api-ms-win-crt-runtime-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTINIT_APIS(DEF) };
#undef DEF
/* Each terminal path has a distinct, immutable exit PC. No PE code is
 * allowed to masquerade as a successful TLS/initializer return by exiting. */
#define EXIT_AT(reason) (32u+16u*(reason))
#define EGRESS(reason) [EXIT_AT(reason)]=0xb8,2,0,0,0,0xcd,0x80,0x0f,0x0b
static const u8 trampoline[]={
    0x41,0x89,0xc2,                    /* mov r10d,eax */
    0xb8,0xff,0x03,0x00,0x00,          /* mov eax,KINIT_RETURN */
    0xcd,0x80,                         /* int 0x80 */
    0x0f,0x0b,                         /* ud2: never fall through */
    EGRESS(KCRT_TERMINATE), EGRESS(KCRT_ABORT),
    EGRESS(KCRT_IMMEDIATE), EGRESS(KCRT_CLEANUP), EGRESS(KCRT_NT_STOP)
};
_Static_assert(KINIT_RETURN==0x3ff && MAXIMUM*8u==PG,"trampoline and exit table layout");
_Static_assert(BASE+TOTAL*PG<=0x4e200000,"reserved CRT space");
struct table {
    u64 address;
    u64 functions[MAXIMUM];
    u32 count;
    bool running;
};
/* Stored exclusively in trusted memory. A nested call owns the next frame
 * and must be lower on the SAME active thread's stack. */
struct invocation {
    u64 rsp,back,rip,teb,limit,top;
    u64 rbx,rbp,rdi,rsi,r12,r13,r14,r15;
    u64 first,end,callback;
    u32 op,tid,slot,steps,status;
    kwin_crtinit_done done;
    void *context;
    u64 arguments[4];
    u32 token;
};
struct kwin_crtinit_bank {
    struct table tables[TOTAL]; /* 0 is the process atexit list */
    struct invocation stack[KWIN_CRTINIT_DEPTH];
    u32 depth;
    u64 tls;
    bool tls_registered,terminated;
    enum kwin_crt_end reason;
    u32 exit_code;
    /* This process profile admits no signal() registration. These slots
     * only model SIG_DFL: refuse any other disposition until its handler
     * path is actually wired. No authority flows from a guest record. */
    u64 sigill,sigsegv,sigfpe;
};
static bool bridge(const kwin_vm *vm) {
    u8 bytes[sizeof trampoline];
    return kwin_vm_check(vm,BASE,sizeof bytes,RX) && !kwin_vm_check(vm,BASE,1,KWIN_VM_W) &&
        kwin_vm_read(vm,bytes,BASE,sizeof bytes) && !memcmp(bytes,trampoline,sizeof bytes);
}
bool kwin_crtinit_op(u64 op) {
    return op==KINIT_RETURN || kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL;
}
u64 kwin_crtinit_import(const struct kwin_crtinit *s,const char *dll,const char *name,u16 ordinal) {
    return s && s->bank && bridge(s->owner)?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}
bool kwin_crtinit_enable(struct kwin_crtinit *s,kwin_vm *vm) {
    if (!s || s->owner || s->bank || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    struct kwin_crtinit_bank *bank=kmalloc_try(sizeof *bank);
    if (!bank) return false;
    if (!kwin_vm_map(vm,BASE,PG,RX,trampoline,sizeof trampoline) ||
        !kwin_vm_map(vm,BASE+PG,TABLES*PG,RW,NULL,0)) {
        kfree(bank);
        return false; /* abandon VM on any failed setup */
    }
    memset(bank,0,sizeof *bank);
    *s=(struct kwin_crtinit){.owner=vm,.bank=bank};
    return true;
}
bool kwin_crtinit_guard(struct kwin_crtinit *s,void *ctx,kwin_crtinit_target approved) {
    if (!s || !s->bank || !ctx || !approved || s->approved || !kwin_vm_cr3(s->owner) ||
        !bridge(s->owner) || s->bank->depth) return false;
    s->policy=ctx; s->approved=approved;
    return true;
}
bool kwin_crtinit_streams(struct kwin_crtinit *s,void *ctx,kwin_crtinit_close flush_close) {
    if (!s || !s->bank || !ctx || !flush_close || s->flush_close || !kwin_vm_cr3(s->owner) ||
        s->bank->depth || s->bank->terminated) return false;
    s->streams=ctx; s->flush_close=flush_close;
    return true;
}
void kwin_crtinit_release(struct kwin_crtinit *s) {
    if (!s) return;
    if (s->bank) {
        volatile u8 *ptr=(volatile u8 *)s->bank;
        for (u32 i=0;i<sizeof *s->bank;i++) ptr[i]=0;
        kfree(s->bank);
    }
    *s=(struct kwin_crtinit){0};
}
bool kwin_crtinit_pending(const struct kwin_crtinit *s) { return s && s->bank && s->bank->depth; }

static bool egress(struct kwin_crtinit *s,struct regs *r,enum kwin_crt_end why,u32 status) {
    if (s->bank->reason || why<KCRT_TERMINATE || why>KCRT_NT_STOP || !bridge(s->owner))
        return false;
    s->bank->reason=why; s->bank->exit_code=status;
    /* int 0x80, service 2 leaves the current CPL3 VM. No kernel termination
     * is attempted. This path does not return to the guest caller. */
    r->rbx=status; r->rip=BASE+EXIT_AT(why);
    return true;
}
enum kwin_crt_end kwin_crtinit_exited(const struct kwin_crtinit *s,const kwin_vm *owner,
                                      u64 rip,u64 exit_code) {
    if (!s || !s->bank || !owner || s->owner!=owner || !kwin_vm_cr3(owner) ||
        !bridge(owner) || !s->bank->reason || s->bank->exit_code!=exit_code ||
        rip!=BASE+EXIT_AT(s->bank->reason)+7) return KCRT_NOT_EXITED;
    return s->bank->reason;
}

static bool target(const struct kwin_crtinit *s,u64 fn) {
    return fn && s->approved && s->policy && (fn<BASE || fn>=BASE+PG) &&
           (fn<KWIN_THUNK_VA || fn>=KWIN_THUNK_VA+KWIN_THUNK_BYTES) &&
           kwin_vm_check(s->owner,fn,1,RX) && !kwin_vm_check(s->owner,fn,1,KWIN_VM_W) &&
           s->approved(s->policy,s->owner,fn);
}
static u64 teb(const struct kwin_process *p) { return p->active?p->active->teb:p->layout.teb; }
static u32 tid(const struct kwin_process *p) { return p->active?p->active->tid:p->tid; }
static u64 limit(const struct kwin_process *p) { return p->active?p->active->stack_limit:p->stack_limit; }
static u64 top(const struct kwin_process *p) { return p->active?p->active->stack_top:p->stack_top; }
static bool thread(const struct invocation *f,const struct kwin_process *p) {
    return f->teb==teb(p) && f->tid==tid(p) && f->limit==limit(p) && f->top==top(p);
}
static bool saved(const struct invocation *f,const struct regs *r) {
    return r->rbx==f->rbx && r->rbp==f->rbp && r->rsi==f->rsi && r->rdi==f->rdi &&
           r->r12==f->r12 && r->r13==f->r13 && r->r14==f->r14 && r->r15==f->r15;
}
static bool back_ok(const kwin_vm *vm,const struct invocation *f) {
    u64 value;
    return kwin_vm_read(vm,&value,f->rsp,8) && value==f->back &&
           kwin_vm_check(vm,value,1,RX) && !kwin_vm_check(vm,value,1,KWIN_VM_W);
}
/* Non-arena mappings cannot be rebound, removed or have an alias. */
static bool span(const kwin_vm *vm,u64 first,u64 bytes,u32 perms) {
    struct kwin_vm_view v;
    return !(first&7u) && kwin_vm_query(vm,first,&v) && v.allocation &&
           !v.arena && !v.section && v.access==perms && first<v.limit &&
           bytes<=v.limit-first && kwin_vm_check(vm,first,bytes,perms);
}
static bool valid_header(const struct kwin_crtinit *s,u64 addr,u64 rsp) {
    return span(s->owner,addr,24,RW) && !kdintersects(addr,24,BASE,TOTAL*PG) &&
           !kdintersects(addr,24,rsp,40);
}
static u32 find_slot(const struct kwin_crtinit *s,u64 addr) {
    for (u32 i=1;i<TOTAL;i++) if (s->bank->tables[i].address==addr) return i;
    return 0;
}
/* Three guest pointers are an opaque mirror, never a dispatch authority.
 * The address, length and each callable value are held in supervisor state.
 * Reject tampering rather than trusting pointer arithmetic from a guest. */
static void descriptor(u32 slot,u32 count,u64 out[3]) {
    const u64 at=BASE+slot*PG;
    out[0]=count?at:0; out[1]=count?at+8u*count:0; out[2]=count?at+PG:0;
}
static bool mirror(struct kwin_crtinit *s,u32 slot,bool check) {
    if (!slot) return true;
    struct table *t=s->bank->tables+slot;
    u64 v[3],g[3];
    descriptor(slot,t->count,v);
    if (check)
        return kwin_vm_read(s->owner,g,t->address,sizeof g) && !memcmp(v,g,sizeof v);
    return kwin_vm_write(s->owner,t->address,v,sizeof v);
}
static bool init_table(struct kwin_crtinit *s,u64 addr,struct regs *r) {
    if (!addr) { r->rax=UINT32_MAX; return true; }
    if (!valid_header(s,addr,r->rsp)) return false;
    u32 slot=0;
    for (u32 i=1;i<TOTAL;i++) {
        struct table *t=s->bank->tables+i;
        if (!t->address && !slot) slot=i;
        if (t->address==addr) {
            if (t->running || !mirror(s,i,true)) return false;
            r->rax=0;
            return true;
        }
        if (t->address && kdintersects(t->address,24,addr,24)) return false;
    }
    if (!slot) { r->rax=UINT32_MAX; return true; }
    struct table *t=s->bank->tables+slot;
    t->address=addr;
    r->rax=0;
    return mirror(s,slot,false);
}
static bool enqueue(struct kwin_crtinit *s,u32 slot,u64 fn,struct regs *r) {
    struct table *t=s->bank->tables+slot;
    if (t->count>=MAXIMUM || (!slot && s->bank->terminated)) { r->rax=UINT32_MAX; return true; }
    if (!target(s,fn) || !mirror(s,slot,true)) return false;
    if (slot && !kwin_vm_write(s->owner,BASE+slot*PG+t->count*8u,&fn,8)) return false;
    t->functions[t->count++]=fn;
    r->rax=0;
    return mirror(s,slot,false);
}
static bool pop_exit(struct kwin_crtinit *s,u32 slot,u64 *fn) {
    struct table *t=s->bank->tables+slot;
    *fn=0;
    if (!t->running || !mirror(s,slot,true)) return false;
    if (!t->count) return true;
    const u32 n=t->count-1u;
    const u64 value=t->functions[n];
    if (!target(s,value)) return false;
    if (slot) {
        const u64 va=BASE+slot*PG+n*8u;
        u64 copy;
        if (!kwin_vm_read(s->owner,&copy,va,8) || copy!=value ||
            !kwin_vm_write(s->owner,va,&(u64){0},8)) return false;
    }
    t->count=n; t->functions[n]=0;
    *fn=value;
    return mirror(s,slot,false);
}
/* Make a fresh 16-byte-aligned Win64 call frame below the original
 * caller: return slot + 32 bytes of home space + an alignment gap. */
static bool branch(struct kwin_crtinit *s,struct invocation *f,struct regs *r,u64 fn) {
    if (++f->steps>MAXIMUM+1 || !back_ok(s->owner,f) || !target(s,fn) ||
        !kwin_vm_write(s->owner,f->rsp-48,&(u64){BASE},8)) return false;
    f->callback=fn;
    r->rsp=f->rsp-48;
    r->rip=fn;
    r->rax=r->rcx=r->rdx=r->r8=r->r9=0;
    return true;
}
static bool advance(struct kwin_crtinit *s,struct regs *r,u32 status) {
    struct kwin_crtinit_bank *b=s->bank;
    struct invocation *f=b->stack+b->depth-1;
    u64 fn=0;
    if (f->op==KINIT__initterm || f->op==KINIT__initterm_e) {
        if (f->op==KINIT__initterm) status=0;
        while (!status && f->first<f->end) {
            if (!kwin_vm_read(s->owner,&fn,f->first,8)) return false;
            f->first+=8;
            if (fn) return branch(s,f,r,fn);
        }
    } else {
        status=0;
        const u32 slot=f->slot;
        if (!slot && b->tls) {
            fn=b->tls; b->tls=0;
            /* TLS destructor: (NULL, DLL_PROCESS_DETACH, NULL). */
            return branch(s,f,r,fn);
        }
        if (!pop_exit(s,slot,&fn)) return false;
        if (fn) return branch(s,f,r,fn);
        if (!slot) {
            if (!s->flush_close || !s->flush_close(s->streams,s->owner)) return false;
            b->terminated=true;
        }
        memset(b->tables+slot,0,sizeof(struct table));
    }
    if (!back_ok(s->owner,f)) return false;
    if (f->op==KINIT_exit) {
        const u32 code=f->status;
        *f=(struct invocation){0}; --b->depth;
        return egress(s,r,KCRT_CLEANUP,code);
    }
    r->rsp=f->rsp; r->rip=f->rip; r->rax=status;
    *f=(struct invocation){0}; --b->depth;
    return true;
}
static bool resume(struct kwin_crtinit *s,struct kwin_process *p,struct regs *r) {
    struct kwin_crtinit_bank *b=s->bank;
    if (!b->depth || r->rip!=BASE+10 || r->r10>UINT32_MAX) return false;
    const struct invocation *f=b->stack+b->depth-1;
    u64 addr;
    if (!thread(f,p) || r->rsp!=f->rsp-40 || !saved(f,r) || !back_ok(s->owner,f) ||
        !kwin_vm_read(s->owner,&addr,f->rsp-48,8) || addr!=BASE ||
        !kwin_vm_check(s->owner,f->rsp-48,88,RW)) return false;
    if (f->done) {
        const u32 status=(u32)r->r10;
        kwin_crtinit_done done=f->done;
        void *ctx=f->context;
        u32 token=f->token;
        r->rsp=f->rsp; r->rip=f->rip; r->rax=f->op;
        r->rcx=f->arguments[0]; r->rdx=f->arguments[1];
        r->r8=f->arguments[2]; r->r9=f->arguments[3];
        b->stack[--b->depth]=(struct invocation){0};
        return done(ctx,p,r,token,status);
    }
    return advance(s,r,(u32)r->r10);
}
static bool begin_call(struct kwin_crtinit *s,struct kwin_process *p,struct regs *r,u64 first,u64 end,u32 slot) {
    struct kwin_crtinit_bank *b=s->bank;
    if (b->depth>=KWIN_CRTINIT_DEPTH || r->rsp<limit(p)+48 ||
        !kwin_vm_check(s->owner,r->rsp-48,88,RW)) return false;
    const u32 op=(u32)r->rax;
    const bool init=op==KINIT__initterm || op==KINIT__initterm_e;
    if (init) {
        if (end<first || (end&7u) || end-first>8u*MAXIMUM ||
            !span(s->owner,first,end-first,KWIN_VM_R)) return false;
        /* Preflight every non-null entry before transferring to the first.
         * The array must be immutable. Recheck each target on branch. */
        for (u64 addr=first;addr<end;addr+=8) {
            u64 fn;
            if (!kwin_vm_read(s->owner,&fn,addr,8) || (fn && !target(s,fn))) return false;
        }
    } else if (b->tables[slot].running || !mirror(s,slot,true)) return false;
    struct invocation *f=b->stack+b->depth;
    *f=(struct invocation){.rsp=r->rsp,.rip=r->rip,.teb=teb(p),.tid=tid(p),.limit=limit(p),.top=top(p),
            .rbx=r->rbx,.rbp=r->rbp,.rdi=r->rdi,.rsi=r->rsi,.r12=r->r12,.r13=r->r13,
            .r14=r->r14,.r15=r->r15,.first=first,.end=end,.op=op,.slot=slot,.status=(u32)r->rcx};
    if (!kwin_vm_read(s->owner,&f->back,f->rsp,8) || !back_ok(s->owner,f)) return false;
    if (!init) b->tables[slot].running=true;
    ++b->depth;
    return advance(s,r,0);
}
bool kwin_crtinit_approves(const struct kwin_crtinit *s,u64 fn) {
    return s && s->owner && s->bank && !s->bank->reason && kwin_vm_cr3(s->owner) &&
           bridge(s->owner) && target(s,fn);
}
bool kwin_crtinit_callback(struct kwin_crtinit *s,struct kwin_process *p,struct regs *r,
                           u64 fn,u64 argument,kwin_crtinit_done done,void *ctx,u32 token) {
    u64 a[12];
    if (!s || !p || s->owner!=p->vm || !done || !ctx || !kwin_process_ready(p) ||
        !r || r->cs!=0x23 || r->ss!=0x1b || r->vec!=0x80 || r->err ||
        (r->rflags&0x202)!=0x202 || (r->rflags&0x67500) || !teb(p) || !tid(p) ||
        !kwin_invoke_args(p->vm,r,0,a) || !kcrt_exact(p->vm,(u32)r->rax) ||
        !kwin_crtinit_approves(s,fn) || s->bank->depth>=KWIN_CRTINIT_DEPTH ||
        r->rsp<limit(p)+48 || r->rsp+40>top(p) ||
        !kwin_vm_check(p->vm,r->rsp-48,88,RW)) return false;
    struct kwin_crtinit_bank *b=s->bank;
    if (b->depth) {
        const struct invocation *prev=b->stack+b->depth-1;
        if (!thread(prev,p) || r->rsp+40>prev->rsp-48) return false;
    }
    struct invocation *f=b->stack+b->depth;
    *f=(struct invocation){.rsp=r->rsp,.rip=r->rip,.teb=teb(p),.tid=tid(p),.limit=limit(p),.top=top(p),
            .rbx=r->rbx,.rbp=r->rbp,.rdi=r->rdi,.rsi=r->rsi,.r12=r->r12,.r13=r->r13,
            .r14=r->r14,.r15=r->r15,.op=(u32)r->rax,.done=done,.context=ctx,.token=token,
            .arguments={a[0],a[1],a[2],a[3]}};
    if (!kwin_vm_read(s->owner,&f->back,f->rsp,8) || !branch(s,f,r,fn)) {
        *f=(struct invocation){0}; return false;
    }
    ++b->depth; r->rcx=argument; return true;
}
bool kwin_crtinit_nt_stop(void *ctx,const struct kwin_process *p,struct regs *r,u32 status) {
    struct kwin_crtinit *s=ctx;
    u64 a[12];
    if (!s || !s->bank || !p || !s->owner || s->owner!=p->vm || !s->approved ||
        s->bank->reason || !s->policy || !kwin_process_ready(p) || !r || r->cs!=0x23 || r->ss!=0x1b ||
        r->vec!=0x80 || r->err || (r->rflags&0x202)!=0x202 || (r->rflags&0x67500) ||
        !teb(p) || !tid(p) || (r->rax!=0x2d7 && r->rax!=0x2da) ||
        !kwin_invoke_args(p->vm,r,2,a) || (u32)a[1]!=status || !kcrt_exact(p->vm,(u32)r->rax) ||
        r->rsp<limit(p) || r->rsp+40>top(p)) return false;
    /* A stop while a guarded callback is outstanding is still a terminal
     * event. Preserve its pending state for diagnostics; resume is barred. */
    return egress(s,r,KCRT_NT_STOP,status);
}
/* Microsoft Learn: cpp/c-runtime-library/reference/seh-filter-dll-seh-filter-exe.
 * The CRT _except filter is not the kernel unwinder. It must not swallow a
 * fault on behalf of the image. When a matching user action is SIG_DFL, or
 * the exception is not in the CRT's table, the next SEH filter must run.
 * Only admit loader-shaped first-pass AMD64 records. No continuation may
 * use any pointer/register from them; the dispatcher keeps its own copy. */
static bool exception_filter(const struct kwin_crtinit *s,const struct kwin_process *p,
                             struct regs *r,bool dll,u32 code,u64 pair) {
    u64 ptr[2];
    u8 record[152],ctx[256];
    const kwin_vm *vm=s->owner;
    if ((pair&7) || !kwin_vm_read(vm,ptr,pair,sizeof ptr) || (ptr[0]&7) || (ptr[1]&15) ||
        !kwin_vm_read(vm,record,ptr[0],sizeof record) || !kwin_vm_check(vm,ptr[1],1232,KWIN_VM_R) ||
        !kwin_vm_read(vm,ctx,ptr[1],sizeof ctx)) return false;
    const u64 fields[]={pair,ptr[0],ptr[1],r->rsp};
    const u32 lengths[]={16,152,1232,40};
    for (u32 j=0;j<4;j++) for (u32 k=0;k<j;k++)
        if (kwin_guest_intersects(vm,fields[j],lengths[j],fields[k],lengths[k])) return false;
    const u64 pc=kd64(record+16),sp=kd64(ctx+152),ip=kd64(ctx+248);
    if (kd32(record)!=code || (kd32(record+4)&~1u) || kd64(record+8) ||
        kd32(record+24)>15 || (kd32(ctx+48)&0x00ff0001u)!=0x00100001u ||
        kd16(ctx+56)!=0x23 || kd16(ctx+66)!=0x1b || sp<limit(p) || sp>=top(p) ||
        !kwin_vm_check(vm,sp,1,RW) || !kwin_vm_check(vm,ip,1,RX) ||
        !kwin_vm_check(vm,pc,1,RX)) return false;
    const struct kwin_crtinit_bank *b=s->bank;
    if (!dll) switch (code) {
    case 0xc0000005: if (b->sigsegv) return false; break; /* access violation */
    case 0xc000001d: case 0xc0000096: if (b->sigill) return false; break;
    case 0xc000008d: case 0xc000008e: case 0xc000008f: case 0xc0000090:
    case 0xc0000091: case 0xc0000092: case 0xc0000093:
        if (b->sigfpe) return false;
        break;
    default: break; /* includes the MSVC C++ exception */
    }
    /* A DLL's C++ exception isn't a CRT signal either. EXCEPTION_CONTINUE_SEARCH
     * is 0, not EXCEPTION_EXECUTE_HANDLER or EXCEPTION_CONTINUE_EXECUTION. */
    r->rax=0;
    return true;
}
bool kwin_crtinit_call(struct kwin_crtinit *s,struct kwin_process *p,struct regs *r) {
    if (!s || !s->bank || !p || !s->owner || s->owner!=p->vm || !s->approved ||
        s->bank->reason || !s->policy || !kwin_process_ready(p) || !r || r->cs!=0x23 || r->ss!=0x1b ||
        r->vec!=0x80 || r->err || (r->rflags&0x202)!=0x202 || (r->rflags&0x67500) ||
        !bridge(s->owner) || !teb(p) || !tid(p)) return false;
    if (r->rax==KINIT_RETURN) return resume(s,p,r);
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    struct kwin_crtinit_bank *b=s->bank;
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a) ||
        r->rsp<limit(p) || r->rsp+40>top(p)) return false;
    if (b->depth) {
        const struct invocation *f=b->stack+b->depth-1;
        if (!thread(f,p) || r->rsp+40>f->rsp-48) return false;
    }
    switch (e->op) {
    case KINIT__initterm: case KINIT__initterm_e: return begin_call(s,p,r,a[0],a[1],0);
    case KINIT__initialize_onexit_table: return init_table(s,a[0],r);
    case KINIT__register_onexit_function: case KINIT__execute_onexit_table: {
        const u32 slot=find_slot(s,a[0]);
        if (!slot || !a[0]) { r->rax=UINT32_MAX; return true; }
        if (!valid_header(s,a[0],r->rsp)) return false;
        if (e->op==KINIT__register_onexit_function) return enqueue(s,slot,a[1],r);
        return begin_call(s,p,r,0,0,slot);
    }
    case KINIT__crt_atexit: return enqueue(s,0,a[0],r);
    case KINIT__register_thread_local_exe_atexit_callback:
        if (b->tls_registered || b->terminated || b->tables[0].running || !target(s,a[0])) return false;
        b->tls_registered=true; b->tls=a[0]; r->rax=0; return true;
    /* The admitted profile has no set_terminate, signal or error-report
     * provider. Do not combine with custom handlers until routed through
     * the same guarded callback machinery. Retail default: abort -> _exit(3). */
    case KINIT_terminate: return egress(s,r,KCRT_TERMINATE,3);
    case KINIT_abort: return egress(s,r,KCRT_ABORT,3);
    case KINIT__exit: return egress(s,r,KCRT_IMMEDIATE,(u32)a[0]);
    case KINIT__seh_filter_exe: case KINIT__seh_filter_dll:
        return exception_filter(s,p,r,e->op==KINIT__seh_filter_dll,(u32)a[0],a[1]);
    case KINIT__c_exit:
        /* Return to the caller without flushing or running TLS/atexit
         * destructors. There is no at_quick_exit registration in the profile. */
        if (b->terminated || b->tables[0].running) return false;
        b->terminated=true;
        b->tls=0;
        memset(b->tables,0,sizeof b->tables[0]);
        r->rax=0;
        return true;
    case KINIT_exit: case KINIT__cexit:
        if (!s->flush_close || !s->streams || b->terminated) return false;
        return begin_call(s,p,r,0,0,0);
    default: return false;
    }
}

u64 kwin_crtinit_tail_onexit(const struct kwin_crtinit *s,const struct kwin_process *p,
                             const struct regs *r) {
    if (!p || !s || !r || !p->vm || p->vm!=s->owner || !kwin_process_ready(p) ||
        !kwin_crtinit_pending(s) || s->bank->depth>KWIN_CRTINIT_DEPTH ||
        s->bank->terminated || s->bank->reason || r->cs!=0x23 || r->ss!=0x1b ||
        r->vec!=0x80 || r->err || (r->rflags&0x202)!=0x202 || (r->rflags&0x67500) ||
        !bridge(s->owner)) return 0;
    const struct invocation *f=s->bank->stack+s->bank->depth-1;
    u64 back=0;
    if (f->op!=KINIT__execute_onexit_table || !f->slot || f->slot>=TOTAL ||
        !s->bank->tables[f->slot].running || f->done || !f->steps || !thread(f,p) ||
        !saved(f,r) || !back_ok(s->owner,f) || f->rsp<limit(p)+48 ||
        r->rsp!=f->rsp-48 || !kwin_vm_check(p->vm,r->rsp,88,RW) ||
        !kwin_vm_read(p->vm,&back,r->rsp,8) || back!=BASE || !target(s,f->callback))
        return 0;
    return f->callback;
}

u64 kwin_crtinit_tail_initializer(const struct kwin_crtinit *s,const struct kwin_process *p,
                                  const struct regs *r) {
    if (!p || !s || !r || !p->vm || p->vm!=s->owner || !kwin_process_ready(p) ||
        !kwin_crtinit_pending(s) || s->bank->depth>KWIN_CRTINIT_DEPTH ||
        s->bank->terminated || s->bank->reason || r->cs!=0x23 || r->ss!=0x1b ||
        r->vec!=0x80 || r->err || (r->rflags&0x202)!=0x202 || (r->rflags&0x67500) ||
        !bridge(s->owner)) return 0;
    const struct invocation *f=s->bank->stack+s->bank->depth-1;
    u64 back=0,entry=0;
    if ((f->op!=KINIT__initterm && f->op!=KINIT__initterm_e) || f->slot || f->done ||
        !f->steps || f->first<8 || f->first>f->end || !thread(f,p) ||
        !saved(f,r) || !back_ok(s->owner,f) || f->rsp<limit(p)+48 ||
        r->rsp!=f->rsp-48 || !kwin_vm_check(p->vm,r->rsp,88,RW) ||
        !kwin_vm_read(p->vm,&back,r->rsp,8) || back!=BASE ||
        !span(s->owner,f->first-8,8,KWIN_VM_R) ||
        !kwin_vm_read(p->vm,&entry,f->first-8,8) || entry!=f->callback ||
        !target(s,f->callback)) return 0;
    return f->callback;
}
