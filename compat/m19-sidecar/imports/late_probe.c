/* Inspect the real late provider selector as a candidate only.
 * Never create a delay plan, write an IAT, or grant a caller permission. */
#include "compat/firefox/kwin_ff_namespace.h"
#include "compat/firefox/kwin_ff_late.c"

static struct kwin_ff_late_bank bank;
bool m19_late_init(struct kwin_ff_namespace *n) {
    bank.providers=(struct kwin_ff_late_providers){
        .token=&n->token,.keys=&n->registry,.objects=&n->userobjects,
        .com=&n->winrt,.files=&n->identity
    };
    bank.clock.owner=n->owner;
    bank.clock.resolution=KFFD_DEFAULT;
#ifdef KWIN_FF_EVENTLOG_ENABLED
    bank.log.owner=n->owner;
#endif
    return providers(&bank.providers,n->owner) &&
           kwin_ff_folders_enable(&bank.folders,n->owner,&n->identity);
}
u32 m19_late_candidate(kwin_vm *vm,const char *dll,const char *name,u16 ordinal) {
    if (!name || ordinal) return 0;
    for (unsigned j=0;j<UNAVAILABLE;j++) if (!strcmp(vault[j].name,dll)) {
        u32 kind=0;
        u64 va=target(&bank,j,name,&kind);
        if (!va) return 0;
        u32 op=selector(vm,va);
        return (kind && op)?op:UINT32_MAX;
    }
    return 0;
}
void m19_late_close(void) {
#ifdef KWIN_FF_EVENTLOG_ENABLED
    kfe_release(&bank.log);
#endif
    kwin_ff_folders_release(&bank.folders);
}
