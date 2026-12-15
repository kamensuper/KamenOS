/* UCRT process policy. Trusted state never comes from guest pointers. */
#pragma once
#include "kwin_crtinit.h"
#include "kwin_crtpath.h"
#define KWIN_CRTPOLICY_APIS(X) \
    X(_set_new_handler,0x1e9,1,RUNTIME)
#define KPOLICY_ID(name,id,argc,provider) KPOLICY_##name=id,
enum kwin_crtpolicy_op { KWIN_CRTPOLICY_APIS(KPOLICY_ID) };
#undef KPOLICY_ID
#define KWIN_CRT_RETRIES 16u
struct kwin_crtpolicy {
    kwin_vm *owner;
    struct kwin_crtinit *init;
    struct kwin_crtstrings *crt;
    struct kwin_crtpath *path;
    const struct kwin_ff_identity *files;
    struct kwin_memory *memory;
    u64 newh;
};
bool kwin_crtpolicy_enable(struct kwin_crtpolicy *s,kwin_vm *vm,
                            struct kwin_crtinit *init,struct kwin_crtstrings *crt,
                            struct kwin_crtpath *path,const struct kwin_ff_identity *files);
void kwin_crtpolicy_release(struct kwin_crtpolicy *s);
u64 kwin_crtpolicy_import(const struct kwin_crtpolicy *s,const char *dll,const char *name,u16 ordinal);
bool kwin_crtpolicy_op(u64 op);
/* Route own policy services, the CRT strings and path providers here.
 * Each named underlying service still does its original owner/origin
 * checks. true can mean a pending guest call rather than final return. */
bool kwin_crtpolicy_call(struct kwin_crtpolicy *s,struct kwin_process *p,
                          struct kwin_memory *memory,struct regs *r);
