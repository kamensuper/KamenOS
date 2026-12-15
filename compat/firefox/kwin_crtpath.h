/* CRT paths resolve within this startup profile; never host filenames. */
#pragma once
#include "kwin_crtstrings.h"
#include "kwin_ff_identity.h"
#define KWIN_CRTPATH_APIS(X) \
    X(_wfullpath,0x1e0,3,FILESYSTEM) \
    X(_wgetcwd  ,0x1e1,2,ENVIRONMENT) \
    X(_wchdir   ,0x1e2,1,FILESYSTEM) \
    X(_wremove  ,0x1e3,1,FILESYSTEM) \
    X(_wrmdir   ,0x1e4,1,FILESYSTEM) \
    X(_wrename  ,0x1e5,2,FILESYSTEM)
#define KPATH_ID(name,id,argc,provider) KPATH_##name=id,
enum kwin_crtpath_op { KWIN_CRTPATH_APIS(KPATH_ID) };
#undef KPATH_ID
struct kwin_crtpath {
    kwin_vm *owner;
    u16 cwd[261],input[261],result[261];
    u32 count,length;
};
bool kwin_crtpath_enable(struct kwin_crtpath *s,kwin_vm *vm);
void kwin_crtpath_release(struct kwin_crtpath *s);
u64 kwin_crtpath_import(const struct kwin_crtpath *s,const char *dll,const char *name,u16 ordinal);
bool kwin_crtpath_op(u64 op);
bool kwin_crtpath_call(struct kwin_crtpath *s,struct kwin_process *p,
                       struct kwin_memory *memory,struct kwin_crtstrings *crt,
                       const struct kwin_ff_identity *files,struct regs *r);
/* Same deferred, retryable OOM contract as kwin_crtstrings_attempt. */
bool kwin_crtpath_attempt(struct kwin_crtpath *s,struct kwin_process *p,
                          struct kwin_memory *memory,struct kwin_crtstrings *crt,
                          const struct kwin_ff_identity *files,struct regs *r,u64 *retry);
