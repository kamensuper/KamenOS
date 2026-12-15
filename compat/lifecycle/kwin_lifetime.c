/* Startup and rollback are synchronous on the single guest primary thread.
 * Source semantics: https://learn.microsoft.com/windows/win32/dlls/dllmain */
#include "kwin_lifetime.h"

static bool valid_order(const struct kwin_dll_registry *r) {
    if (!r || !r->count || r->count>KWIN_DLL_MAX_MODULES || !r->linked || r->failed ||
        r->initializing || r->order_count>=r->count || r->modules[0].kind!=KWIN_DLL_MAIN)
        return false;
    uint32_t done=0;
    for (uint32_t j=0;j<r->order_count;++j) {
        uint32_t i=r->order[j];
        if (i>=r->count) return false;
        uint32_t bit=UINT32_C(1)<<i;
        const struct kwin_dll_module *m=&r->modules[i];
        if ((done&bit) || m->kind!=KWIN_DLL_PRIVATE || (m->dependencies & ~done)) return false;
        done|=bit;
    }
    for (uint32_t i=0;i<r->count;i++)
        if ((r->modules[i].kind==KWIN_DLL_PRIVATE) != !!(done&(UINT32_C(1)<<i))) return false;
    return true;
}

static enum kwin_life_status abort_session(struct kwin_lifetime *s,enum kwin_life_status rc) {
    s->registry->initializing=false;
    s->registry->failed=true;
    s->state=KWIN_LIFE_FAILED;
    return rc;
}

static enum kwin_life_status unwind(struct kwin_lifetime *s,enum kwin_life_notice event) {
    struct kwin_dll_registry *r=s->registry;
    while (s->started) {
        const struct kwin_dll_module *m=&r->modules[r->order[--s->started]];
        if (s->tls && s->tls(s->ctx,m,event)!=KWIN_LIFE_OK)
            return abort_session(s,KWIN_LIFE_FAULT);
        if (!m->entry_rva) continue;
        ++s->detachments;
        enum kwin_life_status rc=s->function(s->ctx,m,event);
        /* Windows ignores a DllMain FALSE return on detach, not an actual
         * exception, invalid return path, or exhausted execution budget. */
        if (rc!=KWIN_LIFE_OK && rc!=KWIN_LIFE_REJECTED)
            return abort_session(s,KWIN_LIFE_FAULT);
    }
    if (event==KWIN_LIFE_ROLLBACK) return abort_session(s,KWIN_LIFE_REJECTED);
    if (s->tls && s->tls(s->ctx,&r->modules[0],event)!=KWIN_LIFE_OK)
        return abort_session(s,KWIN_LIFE_FAULT);
    r->initializing=false;
    s->state=KWIN_LIFE_CLOSED;
    return KWIN_LIFE_OK;
}

static enum kwin_life_status attach(struct kwin_lifetime *s,
    struct kwin_dll_registry *r,kwin_life_fn fn,kwin_life_fn tls,void *ctx) {
    if (!s || s->state!=KWIN_LIFE_NEW || !fn || !valid_order(r) || r->lifecycle_used)
        return KWIN_LIFE_INVALID;
    if (!tls) {
        for (uint32_t j=0;j<r->order_count;j++) {
            const struct kwin_pe_plan *p=r->modules[r->order[j]].plan;
            if (p && (p->directory_mask&(1u<<9))) return KWIN_LIFE_INVALID;
        }
    }
    r->lifecycle_used=true;
    *s=(struct kwin_lifetime){.registry=r,.function=fn,.tls=tls,.ctx=ctx,.state=KWIN_LIFE_BUSY};
    r->initializing=true;
    while (s->started<r->order_count) {
        const struct kwin_dll_module *m=&r->modules[r->order[s->started++]];
        if (tls && tls(ctx,m,KWIN_LIFE_ATTACH)!=KWIN_LIFE_OK)
            return abort_session(s,KWIN_LIFE_FAULT);
        if (!m->entry_rva) continue;
        ++s->attempts;
        enum kwin_life_status rc=fn(ctx,m,KWIN_LIFE_ATTACH);
        if (rc==KWIN_LIFE_REJECTED) return unwind(s,KWIN_LIFE_ROLLBACK);
        if (rc!=KWIN_LIFE_OK) return abort_session(s,KWIN_LIFE_FAULT);
    }
    if (tls && tls(ctx,&r->modules[0],KWIN_LIFE_ATTACH)!=KWIN_LIFE_OK)
        return abort_session(s,KWIN_LIFE_FAULT);
    s->state=KWIN_LIFE_READY;
    r->initializing=false;
    return KWIN_LIFE_OK;
}

enum kwin_life_status kwin_life_attach(struct kwin_lifetime *s,
    struct kwin_dll_registry *r,kwin_life_fn fn,void *ctx) {
    return attach(s,r,fn,NULL,ctx);
}

enum kwin_life_status kwin_life_attach_tls(struct kwin_lifetime *s,
    struct kwin_dll_registry *r,kwin_life_fn fn,kwin_life_fn tls,void *ctx) {
    return tls ? attach(s,r,fn,tls,ctx) : KWIN_LIFE_INVALID;
}

enum kwin_life_status kwin_life_detach(struct kwin_lifetime *s) {
    if (!s || s->state!=KWIN_LIFE_READY || !s->function ||
        !valid_order(s->registry) || s->started!=s->registry->order_count)
        return KWIN_LIFE_INVALID;
    s->state=KWIN_LIFE_BUSY;
    s->registry->initializing=true;
    return unwind(s,KWIN_LIFE_TERMINATE);
}
