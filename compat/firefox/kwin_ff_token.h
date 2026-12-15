/* Private primary identity and Win64 descriptor serialization only.
 * No host principals, privilege grants or token mutation APIs. */
#pragma once
#include "kwin_ff_handles.h"
enum kwin_ff_token_op {
    KFT_OpenProcessToken=0x2e0, KFT_GetTokenInformation, KFT_CreateWellKnownSid,
    KFT_InitializeAcl, KFT_AddAccessAllowedAce, KFT_InitializeSecurityDescriptor,
    KFT_SetSecurityDescriptorDacl, KFT_SetSecurityDescriptorOwner, KFT_SetSecurityDescriptorGroup
};
struct kwin_ff_token { kwin_vm *owner; struct kwin_ff_handles *handles; };
bool kwin_ff_token_enable(struct kwin_ff_token *s,struct kwin_ff_handles *h);
bool kwin_ff_token_op(u64 op);
u64 kwin_ff_token_import(const struct kwin_ff_token *s,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_token_call(struct kwin_ff_token *s,struct kwin_process *p,struct regs *r);
