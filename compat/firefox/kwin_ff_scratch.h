/* Process-private memory-backed profile files. Never mounted for executable
 * image lookup and never backed by a host directory, device or network. */
#pragma once
#include "kwin_ff_find.h"
#define KFS_NODES 256u
#define KFS_BYTES (16u*1024u*1024u)
#define KFS_FILE_LIMIT (8u*1024u*1024u)
#define KFS_OPERATIONS(X) \
    X(WriteFile,       0x330,5) \
    X(SetEndOfFile,    0x331,1) \
    X(FlushFileBuffers,0x332,1) \
    X(MoveFileExW,     0x333,3)
#define KFS_ITEM(n,id,c) KFS_##n=id,
enum kwin_ff_scratch_op { KFS_OPERATIONS(KFS_ITEM) };
#undef KFS_ITEM

struct kfs_bank;
struct kwin_ff_scratch {
    kwin_vm *owner;
    struct kwin_ff_identity *identity;
    struct kfs_bank *bank;
    struct kwin_ff_scratch_api api;
};
bool kwin_ff_scratch_enable(struct kwin_ff_scratch *,struct kwin_ff_identity *);
void kwin_ff_scratch_release(struct kwin_ff_scratch *);
bool kwin_ff_scratch_op(u64 op);
u64 kwin_ff_scratch_import(const struct kwin_ff_scratch *,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_scratch_call(struct kwin_ff_scratch *,struct kwin_process *,struct regs *);
