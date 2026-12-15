/* CRT _matherr dispatcher and x64 XMM ABI. See Microsoft Learn
 * /cpp/c-runtime-library/setusermatherr and /reference/matherr.
 * Only guarded guest callbacks can override results. */
#include "kwin_crtcompute.h"
#include "kwin_crtbytes.h"
#include "kwin_enter.h"
#define MATH "api-ms-win-crt-math-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTTRANS_APIS(DEF) };
#undef DEF
#define RW (KWIN_VM_R|KWIN_VM_W)
struct math_record {
    u32 type,padding;
    u64 name,arg1,arg2,retval;
    char label[24];
};
_Static_assert(sizeof(struct math_record)==64 &&
               __builtin_offsetof(struct math_record,label)==40 &&
               KWIN_CRTINIT_DEPTH*64<=KWIN_VM_PAGE_SIZE,"Win64 _exception");
static bool range(void *ctx,struct kwin_process *p,struct kwin_crtstrings *crt,struct regs *r,
                  u64 x,i32 power,u64 result);
bool kwin_crttrans_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_crttrans_import(const struct kwin_crttrans *s,const char *dll,const char *name,u16 ordinal) {
    return s?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}
bool kwin_crttrans_enable(struct kwin_crttrans *s,kwin_vm *vm,
                           struct kwin_crtinit *init,struct kwin_crtstrings *crt,
                           struct kwin_crtmath *math) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm) || !init || init->owner!=vm ||
        !crt || crt->owner!=vm || !math || math->owner!=vm || math->range || math->context)
        return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    if (!kwin_vm_map(vm,KWIN_CRT_EXCEPTIONS,KWIN_VM_PAGE_SIZE,RW,NULL,0)) return false;
    memset(s,0,sizeof *s);
    s->owner=vm; s->init=init; s->crt=crt; s->math=math;
    math->range=range; math->context=s;
    return true;
}
void kwin_crttrans_release(struct kwin_crttrans *s) {
    if (!s) return;
    if (s->math && s->math->context==s && s->math->range==range) {
        s->math->range=NULL; s->math->context=NULL;
    }
    memset(s,0,sizeof *s);
}
static bool active(const struct kwin_crttrans *s,const struct kwin_process *p,const struct regs *r) {
    return s && s->owner && p && p->vm==s->owner && kwin_process_ready(p) &&
           s->init && s->init->owner==s->owner && s->crt && s->crt->owner==s->owner &&
           s->math && s->math->owner==s->owner && s->math->context==s && s->math->range==range &&
           r && r->cs==0x23 && r->ss==0x1b && r->vec==0x80 && !r->err;
}
static bool snapshot(struct kwin_crttrans *s,const struct regs *r) {
    u32 mxcsr;
    if (!kwin_enter_snapshot_fx(r,s->fx)) return false;
    memcpy(&mxcsr,s->fx+24,4);
    return (mxcsr&~63u)==0x1f80;
}
static bool answer(struct kwin_crttrans *s,struct kwin_process *p,struct regs *r,u32 width,u64 raw,
                   u32 error) {
    if ((width!=4 && width!=8) || (error && !kwin_crtstrings_error(s->crt,p,(i32)error)))
        return false;
    memcpy(s->fx+160,&raw,width);
    return kwin_enter_restore_xmm(r,s->fx+160);
}
static bool returned(void *ctx,struct kwin_process *p,struct regs *r,u32 i,u32 status) {
    struct kwin_crttrans *s=ctx;
    if (!active(s,p,r) || i>=KWIN_CRTINIT_DEPTH || i+1!=s->depth || r->rax!=s->stack[i].op ||
        !snapshot(s,r) || memcmp(s->fx+160+96,s->stack[i].xmm+96,160)) return false;
    const u64 guest=KWIN_CRT_EXCEPTIONS+64u*i;
    u64 wide;
    /* retval is the only mutable field read. name, arguments, type and
     * surrounding guest bytes confer no authority on return. */
    if (!kwin_vm_read(s->owner,&wide,guest+32,8) ||
        !kwin_vm_write(s->owner,guest,&(struct math_record){0},64)) return false;
    const u32 width=s->stack[i].width,error=status?0:s->stack[i].error;
    const u64 raw=width==4?kwin_crtcompute_narrow(wide):wide;
    memcpy(s->fx+160,s->stack[i].xmm,256);
    memset(&s->stack[i],0,sizeof s->stack[i]); --s->depth;
    return answer(s,p,r,width,raw,error);
}
static bool finish(struct kwin_crttrans *s,struct kwin_process *p,struct regs *r,
                   const char *name,const struct kwin_crtvalue *v) {
    if (!v->type || !s->handler) return answer(s,p,r,v->width,v->raw,v->error);
    const u32 i=s->depth;
    if (i>=KWIN_CRTINIT_DEPTH || !kwin_crtinit_approves(s->init,s->handler)) return false;
    const u64 guest=KWIN_CRT_EXCEPTIONS+64u*i;
    struct math_record data={.type=v->type,.name=guest+40,.arg1=v->x,.arg2=v->y,.retval=v->wide};
    const size_t n=strlen(name);
    if (n>=sizeof data.label) return false;
    memcpy(data.label,name,n+1);
    if (!kwin_vm_write(s->owner,guest,&data,64)) return false;
    s->stack[i].op=(u32)r->rax; s->stack[i].width=v->width; s->stack[i].error=v->error;
    memcpy(s->stack[i].xmm,s->fx+160,256);
    if (!kwin_crtinit_callback(s->init,p,r,s->handler,guest,returned,s,i)) return false;
    ++s->depth;
    return true;
}
static bool range(void *ctx,struct kwin_process *p,struct kwin_crtstrings *crt,struct regs *r,
                  u64 x,i32 power,u64 result) {
    struct kwin_crttrans *s=ctx;
    if (!active(s,p,r) || s->crt!=crt || r->rax!=KMATH_ldexp || !snapshot(s,r))
        return false;
    const struct kwin_crtvalue v={.x=x,.y=kwin_crtcompute_power(power),.wide=result,.raw=result,
                                  .type=KTRANS_OVERFLOW,.error=34,.width=8};
    return finish(s,p,r,"ldexp",&v);
}
bool kwin_crttrans_call(struct kwin_crttrans *s,struct kwin_process *p,struct regs *r) {
    if (!active(s,p,r)) return false;
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12];
    if (!e || !kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    if (e->op==KTRANS___setusermatherr) {
        if (a[0] && !kwin_crtinit_approves(s->init,a[0])) return false;
        s->handler=a[0]; r->rax=0;
        return true;
    }
    if (!snapshot(s,r)) return false;
    u64 x,y;
    memcpy(&x,s->fx+160,8); memcpy(&y,s->fx+176,8);
    struct kwin_crtvalue v;
    return kwin_crtcompute_value(e->op,x,y,&v) && finish(s,p,r,e->name,&v);
}
