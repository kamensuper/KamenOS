/* Host-independent raster bridge; no UI singleton or new CPU selector.
 * The upstream owner validates module, held import, caller and live desktop.
 * Here recheck the sealed private thunk/ABI and use the real GDI VM binding.
 * No pending callback, implicit WM startup, fake framebuffer or drawing by
 * a detached worker. */
#include "kwin_ff_gdi.h"
#if !defined(KWIN_FF_GUI_ENABLED) || !defined(KWIN_FF_GDI_ENABLED)
#error "This bridge is only for the optional Win32 GUI + GDI profile"
#endif

struct entry { const char *dll,*name; u32 op,argc; };
#define G(n,op,argc) {"gdi32.dll",#n,op,argc},
#define U(n,op,argc) {"user32.dll",#n,op,argc},
static const struct entry entries[]={ KWIN_GDI_APIS(G) KWIN_GDI_USER_APIS(U) };
#undef G
#undef U
_Static_assert(ARRAY_LEN(entries)==68,"audit new graphics selectors");
static const struct entry *lookup(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(entries);++j) if (entries[j].op==op) return entries+j;
    return NULL;
}
static u64 target(const kwin_vm *vm,const struct entry *e) {
    if (!vm || !e || e->argc>13) return 0;
    const u64 va=kwin_invoke_address(e->op);
    const u8 want[KWIN_THUNK_LEN]={0xb8,(u8)e->op,(u8)(e->op>>8),0,0,0xcd,0x80,0xc3};
    u8 actual[sizeof want];
    if (!va || !kwin_vm_check(vm,va,sizeof want,KWIN_VM_R|KWIN_VM_X) ||
        kwin_vm_check(vm,va,sizeof want,KWIN_VM_W) || !kwin_vm_read(vm,actual,va,sizeof actual) ||
        memcmp(actual,want,sizeof want)) return 0;
    if (e->op==KWG_CreateDIBSection) {
        if (!kwin_vm_check(vm,KWG_DIB_BASE,KWG_DIB_BYTES,KWIN_VM_R|KWIN_VM_W)) return 0;
        if (kwin_vm_cr3(vm)) {
            struct kwin_vm_view v;
            if (!kwin_vm_query(vm,KWG_DIB_BASE,&v) || v.allocation!=KWG_DIB_BASE ||
                v.limit!=KWG_DIB_BASE+KWG_DIB_BYTES || v.arena || v.section ||
                v.access!=(KWIN_VM_R|KWIN_VM_W)) return 0;
        }
    }
    return va;
}
bool kwin_ff_gdi_op(u64 op) { return lookup(op)!=NULL; }
u64 kwin_ff_gdi_import(const kwin_vm *vm,const char *dll,const char *name,u16 ordinal) {
    if (!vm || !dll || !name || ordinal) return 0;
    for (u32 j=0;j<ARRAY_LEN(entries);++j)
        if (!strcmp(entries[j].dll,dll) && !strcmp(entries[j].name,name))
            return target(vm,entries+j);
    return 0;
}
bool kwin_ff_gdi_call(kwin_vm *vm,struct kwin_process *p,struct regs *r) {
    if (!vm || !p || p->vm!=vm || !kwin_process_ready(p) ||
        !r || r->cs!=0x23 || r->ss!=0x1b || r->vec!=0x80 || r->err ||
        r->rsp<p->stack_limit || r->rsp>=p->stack_top) return false;
    const struct kwin_thread_view *t=p->active;
    if (t && (t->tid!=p->tid || t->teb!=p->layout.teb ||
              t->stack_limit!=p->stack_limit || t->stack_top!=p->stack_top)) return false;
    const struct entry *e=lookup(r->rax);
    if (!target(vm,e)) return false;
    u64 args[13]={0},ret=0;
    const u64 span=40+(e->argc>4?8*(e->argc-4):0);
    if (p->stack_top-r->rsp<span || !kwin_invoke_args13(vm,r,e->argc,args) ||
        !kwin_vm_read(vm,&ret,r->rsp,8) ||
        !kwin_vm_check(vm,ret,1,KWIN_VM_R|KWIN_VM_X) ||
        kwin_vm_check(vm,ret,1,KWIN_VM_W)) return false;
    kwu_result out={0};
    if (!kwg_call(vm,e->op,args,&out) || out.wait || out.sync || out.proc ||
        (out.error && !kwin_process_write_error(p,out.error))) return false;
    r->rax=out.value;
    return true;
}
