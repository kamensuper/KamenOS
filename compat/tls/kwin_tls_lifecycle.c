/* Win64 static TLS notifications for the bounded KamenOS startup adapter.
 * https://learn.microsoft.com/windows/win32/debug/pe-format#tls-callback-functions
 * Callback ordering is per module, preserving the PE array for both events. */
#include "kwin_tls_lifecycle.h"
#include "../dll/kwin_bytes.h"

#define TLS_BIT (1u<<9)

bool kwin_tls_main(const struct kwin_pe_plan *p) {
    const u32 allowed=(1u<<0)|(1u<<1)|(1u<<2)|(1u<<3)|(1u<<4)|
                      (1u<<5)|(1u<<6)|TLS_BIT|(1u<<12);
    return p && kdvalid(p,p->image_size) && (p->directory_mask&TLS_BIT) &&
           !(p->directory_mask&~allowed) && !(p->characteristics&0x2000u) &&
           p->entry_rva && !!p->import_size==!!p->iat_size &&
           kdrun(p,p->entry_rva,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W);
}

/* Avoid even a first callback if validation has failed for a later module.
 * No table is reread via guest pointers during shutdown or rollback. */
static bool valid_snapshot(const struct kwin_tls_lifecycle *s) {
    if (!s || !s->count || s->count>KWIN_DLL_MAX_MODULES ||
        s->callbacks.count>KWIN_TLS_MAX_CALLBACKS) return false;
    u32 i=0;
    for (u32 j=0;j<s->callbacks.count;j++) {
        const struct kwin_tls_callback *c=&s->callbacks.entries[j];
        while (i<s->count && c->image_base!=s->modules[i].image_base) ++i;
        if (i>=s->count || c->callback<c->image_base) return false;
        const struct kwin_pe_plan *p=s->modules[i].plan;
        u64 rva=c->callback-c->image_base;
        if (!p || !kdvalid(p,p->image_size) || !(p->directory_mask&TLS_BIT) ||
            rva>=p->image_size || !kdrun(p,(u32)rva,KWIN_PE_R|KWIN_PE_X,KWIN_PE_W))
            return false;
    }
    return true;
}

bool kwin_tls_prepare(struct kwin_tls_lifecycle *s,struct kwin_life_vm *guest,
    struct kwin_dll_registry *r,const struct kwin_pe_plan *main_plan) {
    if (!s || s->count || s->prepared || !guest || !guest->process ||
        !guest->process->vm || kwin_vm_cr3(guest->process->vm) ||
        !r || !r->linked || r->failed || r->initializing || r->lifecycle_used ||
        !r->count || r->count>KWIN_DLL_MAX_MODULES || r->order_count>=r->count ||
        !kwin_tls_main(main_plan)) return false;
    const struct kwin_dll_module *exe=&r->modules[0];
    if (exe->kind!=KWIN_DLL_MAIN || exe->base!=guest->process->image_base ||
        exe->image_size!=main_plan->image_size || exe->entry_rva!=main_plan->entry_rva)
        return false;
    u32 seen=0;
    for (u32 j=0;j<r->order_count;j++) {
        u32 i=r->order[j];
        if (i>=r->count || (seen&(1u<<i))) return false;
        const struct kwin_dll_module *m=&r->modules[i];
        if (m->kind!=KWIN_DLL_PRIVATE || !m->plan || m->image_size!=m->plan->image_size ||
            (m->dependencies&~seen)) return false;
        seen|=1u<<i;
        if (m->plan->directory_mask&TLS_BIT)
            s->modules[s->count++]=(struct kwin_tls_module){m->base,m->plan};
    }
    for (u32 i=0;i<r->count;i++)
        if ((r->modules[i].kind==KWIN_DLL_PRIVATE)!=!!(seen&(1u<<i))) return false;
    s->modules[s->count++]=(struct kwin_tls_module){exe->base,main_plan};
    if (!kwin_tls_install(guest->process,s->modules,s->count,&s->callbacks) ||
        !valid_snapshot(s)) return false;
    s->guest=guest;
    s->registry=r;
    s->prepared=true;
    return true;
}

static enum kwin_life_status dll_entry(void *ctx,const struct kwin_dll_module *m,
                                        enum kwin_life_notice event) {
    struct kwin_tls_lifecycle *s=ctx;
    return kwin_life_invoke(s->guest,m,event);
}

static enum kwin_life_status notify(void *ctx,const struct kwin_dll_module *m,
                                    enum kwin_life_notice event) {
    struct kwin_tls_lifecycle *s=ctx;
    if (!s || !s->prepared || !m || !s->registry->initializing ||
        !valid_snapshot(s)) return KWIN_LIFE_INVALID;
    if (m->kind==KWIN_DLL_PRIVATE && m->plan && !(m->plan->directory_mask&TLS_BIT))
        return KWIN_LIFE_OK;
    u32 i=0;
    while (i<s->count && s->modules[i].image_base!=m->base) ++i;
    if (i>=s->count) return KWIN_LIFE_INVALID;
    for (u32 j=0;j<s->callbacks.count;j++) {
        const struct kwin_tls_callback *c=&s->callbacks.entries[j];
        if (c->image_base!=m->base) continue;
        if (kwin_life_invoke_tls(s->guest,m->base,s->modules[i].plan,
                                 c->callback,event)!=KWIN_LIFE_OK)
            return KWIN_LIFE_FAULT;
        ++s->notifications;
    }
    return KWIN_LIFE_OK;
}

enum kwin_life_status kwin_tls_attach(struct kwin_tls_lifecycle *s) {
    if (!s || !s->prepared || !s->guest || !kwin_process_ready(s->guest->process) ||
        !valid_snapshot(s)) return KWIN_LIFE_INVALID;
    return kwin_life_attach_tls(&s->session,s->registry,dll_entry,notify,s);
}
