/* Private Win64 file metadata requests. Never accepts a host descriptor. */
#pragma once
#include "kwin_ff_identity.h"
#define KWIN_FF_FILEMETA_APIS(X) \
    X(SetFileInformationByHandle,0x2f5,4) \
    X(SetFileTime,               0x2f6,4)
#define KFM_ENUM(name,id,n) KFM_##name=id,
enum kwin_ff_filemeta_op { KWIN_FF_FILEMETA_APIS(KFM_ENUM) };
#undef KFM_ENUM
struct kwin_ff_filemeta {
    const kwin_vm *owner;
    const struct kwin_ff_identity *identity;
};
bool kwin_ff_filemeta_enable(struct kwin_ff_filemeta *,const struct kwin_ff_identity *);
bool kwin_ff_filemeta_op(u64 op);
u64 kwin_ff_filemeta_import(const struct kwin_ff_filemeta *,const char *dll,const char *name,u16 ordinal);
/* Input validation only. Zero is not authority to change a file. */
u32 kwin_ff_filemeta_validate(const kwin_vm *,u32 op,const u64 a[12]);
bool kwin_ff_filemeta_call(const struct kwin_ff_filemeta *,struct kwin_process *,struct regs *);
