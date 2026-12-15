/* Microsoft Learn /cpp/c-runtime-library/reference/set-new-handler,
 * /reference/callnewh, /reference/set-new-mode. No host allocation and
 * no invocation of a guest-supplied pointer in privileged mode. */
#include "kwin_crtpolicy.h"
#include "kwin_crtbytes.h"
#define RUNTIME "api-ms-win-crt-runtime-l1-1-0.dll"
#define DEF(name,id,count,lib) {#name,lib,id,count},
static const struct kcrt_contract ops[]={ KWIN_CRTPOLICY_APIS(DEF) };
#undef DEF
bool kwin_crtpolicy_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_crtpolicy_import(const struct kwin_crtpolicy *s,const char *dll,const char *name,u16 ordinal) {
    return s?kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal):0;
}
bool kwin_crtpolicy_enable(struct kwin_crtpolicy *s,kwin_vm *vm,
                            struct kwin_crtinit *init,struct kwin_crtstrings *crt,
                            struct kwin_crtpath *path,const struct kwin_ff_identity *files) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm) || !init || init->owner!=vm ||
        !crt || crt->owner!=vm || !path || path->owner!=vm || !files || files->owner!=vm)
        return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(vm,ops[j].op)) return false;
    *s=(struct kwin_crtpolicy){.owner=vm,.init=init,.crt=crt,.path=path,.files=files};
    return true;
}
void kwin_crtpolicy_release(struct kwin_crtpolicy *s) {
    if (s) memset(s,0,sizeof *s);
}
static bool owned(const struct kwin_crtpolicy *s,const struct kwin_process *p,
                  const struct kwin_memory *m,const struct regs *r) {
    return s && s->owner && p && p->vm==s->owner && kwin_process_ready(p) &&
           s->init && s->init->owner==s->owner && s->crt && s->crt->owner==s->owner &&
           s->path && s->path->owner==s->owner && s->files && s->files->owner==s->owner &&
           (!s->memory || s->memory==m) && kwin_memory_owned_by(m,p) &&
           r && r->cs==0x23 && r->ss==0x1b && r->vec==0x80 && !r->err;
}
static bool again(struct kwin_crtpolicy *,struct kwin_process *,struct regs *,u32);
static bool returned(void *ctx,struct kwin_process *p,struct regs *r,u32 count,u32 status) {
    struct kwin_crtpolicy *s=ctx;
    if (!s || !owned(s,p,s->memory,r)) return false;
    if (r->rax==KCRT__callnewh) {
        r->rax=status?1u:0u; return true;
    }
    if (!status) {
        r->rax=0;
        return kwin_crtstrings_error(s->crt,p,12);
    }
    /* A handler may have freed memory, changed mode or replaced itself.
     * Re-run the actual allocator from the authenticated, restored call
     * frame. Re-read all guest strings and handles rather than reusing a
     * pointer, count, path or allocation from the suspended attempt. */
    return again(s,p,r,count);
}
static bool again(struct kwin_crtpolicy *s,struct kwin_process *p,struct regs *r,u32 count) {
    const u64 op=r->rax;
    u64 bytes=0,*retry=s->newh?&bytes:NULL;
    if (kwin_crtpath_op(op)) {
        if (!kwin_crtpath_attempt(s->path,p,s->memory,s->crt,s->files,r,retry)) return false;
    } else {
        if (!kwin_crtstrings_attempt(s->crt,p,s->memory,r,retry)) return false;
    }
    if (op==KCRT__callnewh && s->newh) bytes=r->rcx;
    else if (!bytes) return true;
    if (count>=KWIN_CRT_RETRIES || !s->newh || r->rax) return false;
    r->rax=op;
    return kwin_crtinit_callback(s->init,p,r,s->newh,bytes,returned,s,count+1u);
}
bool kwin_crtpolicy_call(struct kwin_crtpolicy *s,struct kwin_process *p,
                          struct kwin_memory *m,struct regs *r) {
    if (!owned(s,p,m,r)) return false;
    s->memory=m;
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    if (!e) return again(s,p,r,0);
    u64 a[12];
    if (!kcrt_exact(p->vm,e->op) || !kwin_invoke_args(p->vm,r,e->argc,a) ||
        (a[0] && !kwin_crtinit_approves(s->init,a[0]))) return false;
    if (e->op!=KPOLICY__set_new_handler) return false;
    const u64 prev=s->newh;
    s->newh=a[0]; r->rax=prev;
    return true;
}
