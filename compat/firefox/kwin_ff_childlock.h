/* Private EXE role only; never export through the ordinary namespace.
 * The parent profile may be changed only by the trusted supervisor. */
#pragma once
#include "kwin_ff_child.h"
enum kwin_ff_child_role { KFC_ROLE_NONE=0, KFC_ROLE_EXE_NO_CHILD=1 };
/* Return value = protocol handled. This role cannot launch a child:
 * guest return value FALSE, plus a specific LastError in its own TEB. */
bool kwin_ff_child_restricted(struct kwin_ff_job *job,struct kwin_process *p,
                              struct regs *r,enum kwin_ff_child_role role);

/* Policy endpoints only. No operation on a remote object is ever issued. */
#define KFX_DENY_WRITE 0x32fu
#define KFX_DENY_THREAD 0x338u
bool kwin_ff_no_remote(const struct kwin_ff_job *job,struct kwin_process *p,
                       struct regs *r,enum kwin_ff_child_role role);
