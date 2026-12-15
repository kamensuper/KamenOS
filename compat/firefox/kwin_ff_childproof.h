#pragma once
#include "kwin_ff_child.h"
struct kwin_ff_namespace;
struct kwin_ff_childproof {
    struct kwin_process child,*parent;
    struct kwin_ff_namespace *n;
    kwin_vm *vm;
    struct kwin_ff_child *slot;
    u32 stage[2];
    u8 page[4096];
};
bool kwin_ff_childproof_prepare(struct kwin_ff_childproof *,struct kwin_process *,
          struct kwin_ff_namespace *,const struct kwin_startup_request *);
bool kwin_ff_childproof_run(struct kwin_ff_childproof *);
void kwin_ff_childproof_release(struct kwin_ff_childproof *);
