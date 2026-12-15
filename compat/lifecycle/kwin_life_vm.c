/* All DLL code executes with the original sealed process CR3, GS/TEB,
 * caller-provided restricted services, bounded time and fresh CPU state. */
#include "kwin_life_vm.h"
#include "../dll/kwin_bytes.h"
extern const u8 kwin_life_page[4096],kwin_life_return[];

bool kwin_life_map(kwin_vm *vm) {
    return kwin_vm_map(vm,KWIN_LIFE_CODE_VA,KWIN_VM_PAGE_SIZE,
                       KWIN_VM_R|KWIN_VM_X,kwin_life_page,sizeof kwin_life_page);
}

static enum kwin_life_status invoke(struct kwin_life_vm *g,u64 base,
    const struct kwin_pe_plan *plan,u64 fn,enum kwin_life_notice event,bool tls) {
    if (!g || (unsigned)event>KWIN_LIFE_ROLLBACK || !kwin_process_ready(g->process) ||
        !plan || !kdvalid(plan,plan->image_size) || base<KWIN_VM_LOW ||
        base>KWIN_VM_END-plan->image_size || fn<base || fn-base>=plan->image_size ||
        !kdrun(plan,(u32)(fn-base),KWIN_PE_R|KWIN_PE_X,KWIN_PE_W))
        return KWIN_LIFE_INVALID;
    kwin_vm *vm=g->process->vm;
    const u64 rsp=g->process->layout.rsp;
    const u64 offset=(uintptr_t)kwin_life_return-(uintptr_t)kwin_life_page;
    if (offset>=KWIN_VM_PAGE_SIZE ||
        !kwin_vm_check(vm,KWIN_LIFE_CODE_VA,KWIN_VM_PAGE_SIZE,KWIN_VM_R|KWIN_VM_X) ||
        !kwin_vm_check(vm,fn,1,KWIN_VM_R|KWIN_VM_X) ||
        kwin_vm_check(vm,fn,1,KWIN_VM_W) ||
        !kwin_vm_check(vm,rsp-48,88,KWIN_VM_R|KWIN_VM_W)) return KWIN_LIFE_INVALID;
    /* Non-NULL reserved identifies normal static startup or process exit.
     * Rollback and TLS receive NULL. All values live in this same guest address space. */
    const u64 frame[5]={0,fn,base,event==KWIN_LIFE_ATTACH,
                        (tls || event==KWIN_LIFE_ROLLBACK)?0:g->process->layout.peb};
    if (!kwin_vm_write(vm,rsp,frame,sizeof frame)) return KWIN_LIFE_INVALID;
    struct kwin_enter_options opt={
        .service=g->service,.teb=g->process->layout.teb,.tick_limit=250,.call_limit=128
    };
    g->last_status=kwin_enter_ex(kwin_vm_cr3(vm),KWIN_LIFE_CODE_VA,rsp,g->write,
                                 g->ctx,&g->last,&opt);
    const u64 empty[5]={0};
    if (!kwin_vm_write(vm,rsp,empty,sizeof empty) || g->last_status!=KWIN_EXIT ||
        (g->last.cs&3)!=3 || g->last.rip!=KWIN_LIFE_CODE_VA+offset)
        return KWIN_LIFE_FAULT;
    ++g->returned;
    return (tls || (u32)g->last.exit_code)?KWIN_LIFE_OK:KWIN_LIFE_REJECTED;
}

enum kwin_life_status kwin_life_invoke(void *ctx,
    const struct kwin_dll_module *m,enum kwin_life_notice event) {
    if (!m || m->kind!=KWIN_DLL_PRIVATE || !m->plan ||
        !m->entry_rva || m->entry_rva!=m->plan->entry_rva ||
        m->image_size!=m->plan->image_size) return KWIN_LIFE_INVALID;
    return invoke(ctx,m->base,m->plan,m->base+m->entry_rva,event,false);
}

enum kwin_life_status kwin_life_invoke_tls(struct kwin_life_vm *g,u64 base,
    const struct kwin_pe_plan *plan,u64 fn,enum kwin_life_notice event) {
    if (!plan || !(plan->directory_mask&(1u<<9))) return KWIN_LIFE_INVALID;
    return invoke(g,base,plan,fn,event,true);
}
