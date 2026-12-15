/* FLS / InitOnceExecuteOnce. The only invocation path is a checked Win64
 * call frame in the owning CPL3 VM. Code and data addresses never become
 * host pointers. An unapproved callback is a terminal protocol rejection.
 *
 * Microsoft fibersapi.h FlsAlloc/FlsFree/FlsGetValue/FlsSetValue,
 * synchapi.h InitOnceExecuteOnce and ntddk.h RtlRunOnceExecuteOnce. */
#include "kwin_ff_local.h"
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RETURN KWIN_LOCAL_RETURN
#define NT_FAIL UINT32_C(0xc0000001)
#define NT_SHORT UINT32_C(0xc0000017)
enum { KERNEL=1, SYNCH=2, NT=4, ALLOCATED=1, DELETING=2 };
static const struct { const char *name; u32 op,argc,libs; } routes[]={
    {"FlsAlloc",KFLO_FlsAlloc,1,KERNEL},
    {"FlsFree",KFLO_FlsFree,1,KERNEL},
    {"FlsGetValue",KFLO_FlsGetValue,1,KERNEL},
    {"FlsSetValue",KFLO_FlsSetValue,2,KERNEL},
    {"InitOnceExecuteOnce",KFLO_InitOnceExecuteOnce,4,KERNEL|SYNCH},
    {"RtlRunOnceExecuteOnce",KFLO_RtlRunOnceExecuteOnce,4,NT},
    {"RtlRunOnceInitialize",KFLO_RtlRunOnceInitialize,1,NT}
};
/* Preserve the callback BOOL in R10D, not in the service selector. */
static const u8 bridge[]={
    0x41,0x89,0xc2,               /* mov r10d,eax */
    0xb8,0xc8,0x02,0,0,          /* mov eax,KFLO_RETURN */
    0xcd,0x80,0x0f,0x0b          /* int 0x80 ; ud2 */
};
_Static_assert(KFLO_RETURN==0x2c8 && ARRAY_LEN(routes)==KFLO_RETURN-KFLO_FlsAlloc,
               "local return and import op layout");
struct slot {
    u64 fn,value[2];
    u32 state;
};
struct once {
    u64 addr,word; /* 1 running, context|2 complete */
};
struct frame {
    u64 rsp,rip,back,teb,limit,top,fn,out;
    u64 rbx,rbp,rdi,rsi,r12,r13,r14,r15;
    u32 tid,op,index,next;
};
struct lane {
    u32 depth;
    struct frame stack[KWIN_LOCAL_DEPTH];
};
struct kwin_ff_local_bank {
    struct slot slots[KWIN_LOCAL_FLS];
    struct once records[KWIN_LOCAL_ONCE];
    struct lane lanes[2];
    struct kwin_process *process;
};
static bool bridge_ok(const kwin_vm *vm) {
    u8 bytes[sizeof bridge];
    return vm && kwin_vm_check(vm,RETURN,sizeof bytes,RX) &&
           !kwin_vm_check(vm,RETURN,sizeof bytes,KWIN_VM_W) &&
           kwin_vm_read(vm,bytes,RETURN,sizeof bytes) && !memcmp(bytes,bridge,sizeof bytes);
}
bool kwin_ff_local_op(u64 op) {
    return op>=KFLO_FlsAlloc && op<=KFLO_RETURN;
}
bool kwin_ff_local_enable(struct kwin_ff_local *s,kwin_vm *vm) {
    if (!s || s->owner || s->bank || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(routes);++j) {
        const u32 op=routes[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (op!=KFLO_FlsAlloc+j || !va || !kwin_vm_check(vm,va,sizeof buf,RX) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) ||
            !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    struct kwin_ff_local_bank *bank=kmalloc_try(sizeof *bank);
    if (!bank) return false;
    if (!kwin_vm_map(vm,RETURN,KWIN_VM_PAGE_SIZE,RX,bridge,sizeof bridge)) {
        kfree(bank);
        return false;
    }
    memset(bank,0,sizeof *bank);
    *s=(struct kwin_ff_local){.owner=vm,.bank=bank};
    return true;
}
bool kwin_ff_local_guard(struct kwin_ff_local *s,void *ctx,kwin_ff_local_target approved) {
    if (!s || !s->bank || !ctx || !approved || s->approved || s->bank->process ||
        !kwin_vm_cr3(s->owner) || !bridge_ok(s->owner)) return false;
    s->policy=ctx;
    s->approved=approved;
    return true;
}
void kwin_ff_local_release(struct kwin_ff_local *s) {
    if (!s) return;
    if (s->bank) {
        volatile u8 *wipe=(volatile u8 *)s->bank;
        for (u32 i=0;i<sizeof *s->bank;++i) wipe[i]=0;
        kfree(s->bank);
    }
    *s=(struct kwin_ff_local){0};
}
bool kwin_ff_local_pending(const struct kwin_ff_local *s) {
    return s && s->bank && (s->bank->lanes[0].depth || s->bank->lanes[1].depth);
}
bool kwin_ff_local_worker_empty(const struct kwin_ff_local *s,const struct kwin_process *p) {
    if (!s || !s->bank || !p || s->owner!=p->vm || !p->active ||
        p->tid==UINT32_MAX || p->active->tid!=p->tid+1 || s->bank->lanes[1].depth ||
        (s->bank->process && s->bank->process!=p)) return false;
    for (u32 j=1;j<KWIN_LOCAL_FLS;++j) {
        const struct slot *x=s->bank->slots+j;
        if (x->state==DELETING || x->value[1]) return false;
    }
    return true;
}
bool kwin_ff_local_drained(const struct kwin_ff_local *s) {
    if (!s || !s->bank || kwin_ff_local_pending(s)) return false;
    for (u32 j=1;j<KWIN_LOCAL_FLS;++j) {
        const struct slot *x=s->bank->slots+j;
        if (x->state==DELETING || (x->fn && (x->value[0] || x->value[1]))) return false;
    }
    return true;
}
u64 kwin_ff_local_import(const struct kwin_ff_local *s,const char *dll,
                         const char *name,u16 ordinal) {
    if (!s || !s->bank || !dll || !name || ordinal || !bridge_ok(s->owner)) return 0;
    u32 bit=!strcmp(dll,"kernel32.dll") ? KERNEL :
            !strcmp(dll,"api-ms-win-core-synch-l1-2-0.dll") ? SYNCH :
            !strcmp(dll,"ntdll.dll") ? NT : 0;
    for (u32 j=0;j<ARRAY_LEN(routes);j++)
        if ((routes[j].libs&bit) && !strcmp(routes[j].name,name))
            return kwin_invoke_address(routes[j].op);
    return 0;
}
static bool ret(struct regs *r,u64 value) { r->rax=value; return true; }
static bool fail(struct kwin_process *p,struct regs *r,u64 value,u32 code) {
    r->rax=value;
    return kwin_process_write_error(p,code);
}
static bool target(const struct kwin_ff_local *s,u64 fn) {
    return fn && s->approved && s->policy && (fn<RETURN || fn>=RETURN+KWIN_VM_PAGE_SIZE) &&
        (fn<KWIN_THUNK_VA || fn>=KWIN_THUNK_VA+KWIN_THUNK_BYTES) &&
        kwin_vm_check(s->owner,fn,1,RX) && !kwin_vm_check(s->owner,fn,1,KWIN_VM_W) &&
        s->approved(s->policy,s->owner,fn);
}
bool kwin_ff_local_worker_pop(struct kwin_ff_local *s,const struct kwin_process *p,
                              u64 *fn,u64 *value) {
    if (!fn || !value || !s || !s->bank || !p || s->owner!=p->vm || !p->active ||
        p->tid==UINT32_MAX || p->active->tid!=p->tid+1 || s->bank->lanes[1].depth ||
        (s->bank->process && s->bank->process!=p)) return false;
    *fn=0; *value=0;
    for (u32 j=1;j<KWIN_LOCAL_FLS;++j) {
        struct slot *x=s->bank->slots+j;
        if (x->state==DELETING) return false;
        if (!x->value[1]) continue;
        if (x->state!=ALLOCATED || (x->fn && !target(s,x->fn))) return false;
        *value=x->value[1];
        x->value[1]=0;
        if (x->fn) { *fn=x->fn; return true; }
    }
    *value=0;
    return true;
}
static bool same(const struct frame *f,const struct kwin_thread_view *t) {
    return t->tid==f->tid && t->teb==f->teb && t->stack_limit==f->limit && t->stack_top==f->top;
}
static bool back_ok(const kwin_vm *vm,const struct frame *f) {
    u64 back;
    return kwin_vm_read(vm,&back,f->rsp,8) && back==f->back &&
           kwin_vm_check(vm,back,1,RX) && !kwin_vm_check(vm,back,1,KWIN_VM_W);
}
static struct frame *push(struct kwin_ff_local *s,struct lane *lane,
                          const struct kwin_thread_view *t,struct regs *r,u32 index,u64 fn) {
    if (lane->depth>=KWIN_LOCAL_DEPTH || r->rsp<t->stack_limit+48 ||
        !kwin_vm_check(s->owner,r->rsp-48,88,RW) || !target(s,fn)) return NULL;
    struct frame f={.rsp=r->rsp,.rip=r->rip,.fn=fn,.index=index,.op=(u32)r->rax,
        .teb=t->teb,.tid=t->tid,.top=t->stack_top,.limit=t->stack_limit,
        .rbx=r->rbx,.rbp=r->rbp,.rdi=r->rdi,.rsi=r->rsi,
        .r12=r->r12,.r13=r->r13,.r14=r->r14,.r15=r->r15};
    if (!kwin_vm_read(s->owner,&f.back,f.rsp,8) || !back_ok(s->owner,&f)) return NULL;
    lane->stack[lane->depth]=f;
    return lane->stack+lane->depth++;
}
static bool branch(struct kwin_ff_local *s,struct frame *f,struct regs *r,u64 x,u64 y,u64 z) {
    if (!target(s,f->fn) || !back_ok(s->owner,f) ||
        !kwin_vm_write(s->owner,f->rsp-48,&(u64){RETURN},8)) return false;
    r->rsp=f->rsp-48; r->rip=f->fn;
    r->rcx=x; r->rdx=y; r->r8=z; r->r9=0; r->rax=0;
    return true;
}
static bool finish(struct lane *lane,struct regs *r,u64 result) {
    struct frame *f=lane->stack+lane->depth-1;
    r->rip=f->rip;
    r->rsp=f->rsp;
    r->rax=result;
    *f=(struct frame){0};
    --lane->depth;
    return true;
}
/* FlsFree invokes the registered callback once for each non-null value.
 * The current service caller retains the thread context for all invocations. */
static bool drain(struct kwin_ff_local *s,struct lane *lane,struct regs *r) {
    struct frame *f=lane->stack+lane->depth-1;
    struct slot *x=s->bank->slots+f->index;
    if (x->state!=DELETING || !x->fn || x->fn!=f->fn) return false;
    while (f->next<2) {
        u64 value=x->value[f->next++];
        if (value) return branch(s,f,r,value,0,0);
    }
    *x=(struct slot){0};
    return finish(lane,r,1);
}
static bool fls(struct kwin_ff_local *s,struct kwin_process *p,
                const struct kwin_thread_view *t,struct regs *r,const u64 *a,u32 id) {
    struct kwin_ff_local_bank *b=s->bank;
    if (r->rax==KFLO_FlsAlloc) {
        if (a[0] && !target(s,a[0])) return false;
        /* Slot zero reserved. An allocation never observes a retired value. */
        for (u32 j=1;j<KWIN_LOCAL_FLS;++j) if (!b->slots[j].state) {
            b->slots[j]=(struct slot){.fn=a[0],.state=ALLOCATED};
            return ret(r,j);
        }
        return fail(p,r,UINT32_MAX,259);
    }
    const u32 j=(u32)a[0];
    if (!j || j>=KWIN_LOCAL_FLS || b->slots[j].state!=ALLOCATED)
        return fail(p,r,0,87);
    struct slot *x=b->slots+j;
    if (r->rax==KFLO_FlsSetValue) { x->value[id]=a[1]; return ret(r,1); }
    if (r->rax==KFLO_FlsGetValue) {
        /* Clear last error so a legitimate NULL can be distinguished. */
        return kwin_process_write_error(p,0) && ret(r,x->value[id]);
    }
    if (!x->fn || (!x->value[0] && !x->value[1])) {
        *x=(struct slot){0};
        return ret(r,1);
    }
    struct lane *lane=b->lanes+id;
    if (!push(s,lane,t,r,j,x->fn)) return false;
    x->state=DELETING;
    return drain(s,lane,r);
}
/* Reject aliases for VA-keyed rendezvous. The owner checks the guest
 * mirror rather than trusting its low bits as an initialization claim. */
static bool storage(const kwin_vm *vm,u64 addr) {
    return !(addr&7u) && (addr<KWIN_VM_SEC_BASE || addr>=KWIN_VM_SEC_END) &&
           kwin_vm_check(vm,addr,8,RW);
}
static bool run_once(struct kwin_ff_local *s,struct kwin_process *p,struct lane *lane,
                     const struct kwin_thread_view *t,struct regs *r,const u64 *a) {
    const bool reset=r->rax==KFLO_RtlRunOnceInitialize;
    const bool native=r->rax==KFLO_RtlRunOnceExecuteOnce;
    const u64 addr=a[0],out=reset?0:a[3];
    u64 word;
    if (!storage(s->owner,addr) || !kwin_vm_read(s->owner,&word,addr,8) ||
        (out && (!kwin_vm_check(s->owner,out,8,RW) ||
                 kwin_vm_overlap(s->owner,addr,8,out,8)))) return false;
    struct once *found=NULL,*empty=NULL;
    for (u32 j=0;j<KWIN_LOCAL_ONCE;++j) {
        struct once *o=s->bank->records+j;
        if (o->addr==addr) { found=o; break; }
        if (!empty && !o->addr) empty=o;
    }
    /* A pending recursive call cannot complete on this lane; the current
     * activation profile does not permit concurrent initializer ownership. */
    if (found && found->word==1) return false;
    if (reset) {
        if (!kwin_vm_write(s->owner,addr,&(u64){0},8)) return false;
        if (found) *found=(struct once){0};
        return ret(r,0);
    }
    if (found) {
        if (word!=found->word || (word&3u)!=2u) return false;
        const u64 context=word&~UINT64_C(3);
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (out && !kwin_vm_write(s->owner,out,&context,8)) return false;
        return ret(r,native?0:1);
    }
    if (word || r->rsp<t->stack_limit+48 ||
        kwin_vm_overlap(s->owner,addr,8,r->rsp-48,88) ||
        (out && kwin_vm_overlap(s->owner,out,8,r->rsp-48,88))) return false;
    if (!empty) return native ? ret(r,NT_SHORT) : fail(p,r,0,8);
    const u32 index=(u32)(empty-s->bank->records);
    struct frame *f=push(s,lane,t,r,index,a[1]);
    if (!f) return false;
    f->out=out;
    *empty=(struct once){addr,1};
    if (!kwin_vm_write(s->owner,addr,&empty->word,8)) return false;
    return branch(s,f,r,addr,a[2],out);
}
static bool resume(struct kwin_ff_local *s,struct lane *lane,
                   const struct kwin_thread_view *t,struct regs *r) {
    if (!lane->depth || r->rip!=RETURN+10 || r->r10>UINT32_MAX) return false;
    struct frame *f=lane->stack+lane->depth-1;
    u64 link;
    if (!same(f,t) || r->rsp!=f->rsp-40 || !back_ok(s->owner,f) ||
        !kwin_vm_read(s->owner,&link,f->rsp-48,8) || link!=RETURN ||
        !kwin_vm_check(s->owner,f->rsp-48,88,RW) || !target(s,f->fn) ||
        r->rbx!=f->rbx || r->rbp!=f->rbp || r->rdi!=f->rdi || r->rsi!=f->rsi ||
        r->r12!=f->r12 || r->r13!=f->r13 || r->r14!=f->r14 || r->r15!=f->r15)
        return false;
    if (f->op==KFLO_FlsFree) return drain(s,lane,r);
    if (f->op!=KFLO_InitOnceExecuteOnce && f->op!=KFLO_RtlRunOnceExecuteOnce) return false;
    const bool native=f->op==KFLO_RtlRunOnceExecuteOnce;
    struct once *o=s->bank->records+f->index;
    u64 word,context=0;
    if (o->word!=1 || !storage(s->owner,o->addr) ||
        !kwin_vm_read(s->owner,&word,o->addr,8) || word!=1) return false;
    if (!r->r10) {
        /* Preserve the callback's TEB LastError. A later call may retry. */
        if (!kwin_vm_write(s->owner,o->addr,&(u64){0},8)) return false;
        *o=(struct once){0};
        return finish(lane,r,native?NT_FAIL:0);
    }
    if (f->out && (!kwin_vm_read(s->owner,&context,f->out,8) || (context&3u))) return false;
    o->word=context|2u;
    __atomic_thread_fence(__ATOMIC_RELEASE);
    if (!kwin_vm_write(s->owner,o->addr,&o->word,8)) return false;
    return finish(lane,r,native?0:1);
}
bool kwin_ff_local_call(struct kwin_ff_local *s,struct kwin_process *p,struct regs *r) {
    if (!s || !s->owner || !s->bank || !p || p->vm!=s->owner ||
        !kwin_process_ready(p) || (s->bank->process && s->bank->process!=p) ||
        !r || (r->cs&3)!=3 || !kwin_ff_local_op(r->rax) || !bridge_ok(s->owner)) return false;
    const struct kwin_thread_view main={p->layout.teb,p->stack_limit,p->stack_top,p->tid};
    const struct kwin_thread_view *t=p->active?p->active:&main;
    if (!p->tid || t->tid<p->tid || t->tid-p->tid>1 || !t->teb ||
        t->stack_limit<KWIN_VM_LOW || t->stack_top>KWIN_VM_END ||
        t->stack_top<=t->stack_limit || t->stack_top-t->stack_limit<88 ||
        r->rsp<t->stack_limit || r->rsp>t->stack_top-40) return false;
    u32 id=t->tid-p->tid;
    struct lane *lane=s->bank->lanes+id;
    if (r->rax==KFLO_RETURN) return resume(s,lane,t,r);
    if (lane->depth) {
        const struct frame *f=lane->stack+lane->depth-1;
        if (!same(f,t) || r->rsp+40>f->rsp-48) return false;
    }
    u64 a[12];
    if (!kwin_invoke_args(p->vm,r,routes[r->rax-KFLO_FlsAlloc].argc,a)) return false;
    s->bank->process=p;
    if (r->rax<=KFLO_FlsSetValue) return fls(s,p,t,r,a,id);
    return run_once(s,p,lane,t,r,a);
}
