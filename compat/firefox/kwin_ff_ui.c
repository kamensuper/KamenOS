/* Post-desktop Win64 provider. Only one admitted UI process owns KWU at
 * a time. Every frame runs through the actual compositor and VM helpers;
 * pre-desktop use, unmatched HWND dispatch and fabricated input are not
 * represented as a successful GUI operation. */
#include "kwin_ff_ui.h"
#include "kwin_enter.h"
#include "desk.h"
#ifndef KWIN_FF_GUI_ENABLED
#error Compile only in the optional post-wm_init profile.
#endif
#ifdef KWIN_FF_GDI_ENABLED
#include "kwin_ff_gdi.h"
#endif

struct entry { const char *name; u32 op,argc; };
#define ENTRY(name,argc) {#name,KWU_##name,argc},
static const struct entry entries[]={KWU_OPS(ENTRY)};
#undef ENTRY
_Static_assert(KWU_PeekMessageW==0x107 && KWU_DefWindowProcW==0x10a,"mozglue USER32 ABI");
_Static_assert(ARRAY_LEN(entries)==KWU_END-KWU_BASE && KWU_END<=0x16c,"reserved GUI thunks");
static struct kwin_ff_ui *current;
static const struct entry *lookup(u64 op) {
    return op<KWU_BASE || op>=KWU_END?NULL:entries+(op-KWU_BASE);
}
static bool startup(u64 op) {
    return op==KWU_PeekMessageW || op==KWU_DefWindowProcW;
}
static bool rx(const kwin_vm *vm,u64 pc,u64 bytes) {
    return kwin_vm_check(vm,pc,bytes,KWIN_VM_R|KWIN_VM_X) && !kwin_vm_check(vm,pc,bytes,KWIN_VM_W);
}
static u64 target(const kwin_vm *vm,const struct entry *e) {
    if (!vm || !e || lookup(e->op)!=e || e->argc>12) return 0;
    const u32 op=e->op;
    const u64 va=kwin_invoke_address(op);
    const u8 want[]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
    u8 got[sizeof want];
    return va && rx(vm,va,sizeof want) && kwin_vm_read(vm,got,va,sizeof got) &&
        !memcmp(got,want,sizeof got)?va:0;
}
static bool gate(const kwin_vm *vm) {
    extern const u8 kwu_guest_gate[KWIN_VM_PAGE_SIZE];
    u8 body[KWU_GATE_AFTER+2];
    return rx(vm,KWU_GATE_VA,KWIN_VM_PAGE_SIZE) &&
        kwin_vm_read(vm,body,KWU_GATE_VA,sizeof body) && !memcmp(body,kwu_guest_gate,sizeof body);
}
bool kwin_ff_ui_prepare(struct kwin_ff_ui *s,kwin_vm *vm) {
    if (!s || s->owner || s->process || s->guard || s->approved || s->failed ||
        !vm || kwin_vm_cr3(vm) || current || !wm_initialized()) return false;
    for (u32 j=0;j<ARRAY_LEN(entries);++j) if (!target(vm,entries+j)) return false;
    if (!kwu_map_callbacks(vm) ||
        !kwin_vm_map(vm,KWU_SCRATCH_VA,KWIN_VM_PAGE_SIZE,KWIN_VM_R|KWIN_VM_W,NULL,0) ||
        !gate(vm)) return false;
#ifdef KWIN_FF_GDI_ENABLED
    if (!kwg_map_bitmap_pool(vm)) return false;
#endif
    *s=(struct kwin_ff_ui){.owner=vm};
    return true;
}
bool kwin_ff_ui_bound(const struct kwin_ff_ui *s) {
    return s && s==current && !s->failed && s->owner && s->process &&
        s->process->vm==s->owner && s->cr3 && kwin_vm_cr3(s->owner)==s->cr3 &&
        s->approved && s->guard && wm_initialized();
}
bool kwin_ff_ui_idle(const struct kwin_ff_ui *s) {
    if (!kwin_ff_ui_bound(s)) return false;
    kwu_counters c={0};
    kwu_stats(s->owner,&c);
    return !c.depth;
}
bool kwin_ff_ui_bind(struct kwin_ff_ui *s,const struct kwin_process *p,
                     kwu_target_fn approved,void *guard) {
    if (!s || !s->owner || s->process || s->guard || s->approved || s->failed ||
        current || !wm_initialized() || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !p->tid || !approved || !guard || !gate(s->owner) || !kwin_vm_code_locked(s->owner) ||
        !kwu_open_guarded(s->owner,approved,guard)) return false;
    s->process=p;
    s->approved=approved;
    s->guard=guard;
    s->cr3=kwin_vm_cr3(s->owner);
    current=s;
    return true;
}
void kwin_ff_ui_release(struct kwin_ff_ui *s) {
    if (!s) return;
    if (s==current) {
        kwu_close(s->owner);
        current=NULL;
    }
    *s=(struct kwin_ff_ui){0};
}
bool kwin_ff_ui_op(u64 op) {
#ifdef KWIN_FF_GDI_ENABLED
    if (kwin_ff_gdi_op(op)) return true;
#endif
    return op==KWU_COMPLETE || lookup(op)!=NULL;
}
u64 kwin_ff_ui_import(const struct kwin_ff_ui *s,const char *dll,const char *name,u16 ordinal) {
    if (!s || !s->owner || s->failed || !wm_initialized() || !dll || !name || ordinal ||
        (kwin_vm_cr3(s->owner) && !kwin_ff_ui_bound(s))) return 0;
    if (!strcmp(dll,"user32.dll"))
        for (u32 j=0;j<ARRAY_LEN(entries);j++)
            if (!strcmp(name,entries[j].name)) return target(s->owner,entries+j);
#ifdef KWIN_FF_GDI_ENABLED
    return kwin_ff_gdi_import(s->owner,dll,name,ordinal);
#else
    return 0;
#endif
}
u64 kwin_ff_ui_startup_import(void *ctx,const char *dll,const char *name,u16 ordinal) {
    if (!name || (strcmp(name,"PeekMessageW") && strcmp(name,"DefWindowProcW"))) return 0;
    return kwin_ff_ui_import(ctx,dll,name,ordinal);
}
static bool primary(const struct kwin_ff_ui *s,const struct kwin_process *p,const struct regs *r) {
    if (!kwin_ff_ui_bound(s) || s->process!=p || !kwin_process_ready(p) ||
        !r || r->cs!=0x23 || r->ss!=0x1b || r->vec!=0x80 || r->err ||
        r->rsp<p->stack_limit || r->rsp>=p->stack_top) return false;
    const struct kwin_thread_view *t=p->active;
    if (t && (t->tid!=p->tid || t->teb!=p->layout.teb ||
        t->stack_limit!=p->stack_limit || t->stack_top!=p->stack_top)) return false;
    /* SWAPGS has already exchanged the interrupted guest's TEB. The
     * supervisor never obtains an address space or lane from user memory. */
    u64 cr3;
    u32 lo,hi;
    __asm__ volatile ("mov %%cr3,%0" : "=r"(cr3));
    __asm__ volatile ("rdmsr" : "=a"(lo),"=d"(hi) : "c"(0xc0000102u));
    return cr3==s->cr3 && (((u64)hi<<32)|lo)==p->layout.teb;
}
static bool dispatch(struct kwin_ff_ui *s,struct kwin_process *p,struct regs *r) {
    const u64 op=r->rax;
    if (op==KWU_COMPLETE) {
        if (!gate(s->owner) || !kwu_complete(s->owner,r)) return false;
        ++s->completions;
        return true;
    }
#ifdef KWIN_FF_GDI_ENABLED
    if (kwin_ff_gdi_op(op)) return kwin_ff_gdi_call(s->owner,p,r);
#endif
    const struct entry *e=lookup(op);
    if (!target(s->owner,e)) return false;
    u64 a[12],ret;
    const u64 span=40+(e->argc>4?8*(e->argc-4):0);
    if (p->stack_top-r->rsp<span || !kwin_invoke_args(s->owner,r,e->argc,a) ||
        !kwin_vm_read(s->owner,&ret,r->rsp,8) || !rx(s->owner,ret,1)) return false;
    /* A scheduled owner cannot sleep its entire process inside a UI wait.
     * Only the two non-blocking services are in the startup profile. */
    kwu_result out;
    do {
        if (!kwu_call(s->owner,e->op,a,&out)) return false;
        if (out.wait && p->active) return false;
    } while (out.wait && kwin_wait_tick());
    if (out.wait || (out.error && !kwin_process_write_error(p,out.error))) return false;
    r->rax=out.value;
    if (out.sync) {
        if (r->rsp-p->stack_limit<48 || !kwu_arm(s->owner,r,&out)) return false;
    } else if (out.proc) {
        if (!s->approved(s->guard,s->owner,out.proc) ||
            !kwin_invoke_callback(s->owner,r,out.proc,out.hwnd,out.msg,out.wp,out.lp)) return false;
    }
    if (op==KWU_PeekMessageW) ++s->peeks;
    if (op==KWU_DefWindowProcW) ++s->defaults;
    return true;
}
bool kwin_ff_ui_call(struct kwin_ff_ui *s,struct kwin_process *p,struct regs *r) {
    if (!primary(s,p,r)) return false;
    if (!dispatch(s,p,r)) { s->failed=true; return false; }
    ++s->calls;
    return true;
}
bool kwin_ff_ui_startup_call(void *ctx,struct kwin_process *p,struct regs *r) {
    return r && startup(r->rax) && kwin_ff_ui_call(ctx,p,r);
}
