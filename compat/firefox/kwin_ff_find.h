/* Private signed installer namespace, no host files or index creation.
 * Search cursors require FindClose; they are not file or kernel handles. */
#pragma once
#include "kwin_ff_identity.h"

#define KWIN_FF_FIND_APIS(X) \
    X(FindFirstFileExW,  0x294,6) \
    X(FindNextFileW,     0x295,2) \
    X(FindClose,         0x296,1) \
    X(GetDiskFreeSpaceExW,0x297,4) \
    X(CreateFile2,       0x298,5) \
    X(CreateDirectoryW,  0x299,2) \
    X(RemoveDirectoryW,  0x29a,1) \
    X(DeleteFileW,       0x29b,1) \
    X(SetFileAttributesW,0x29c,2) \
    X(CreateHardLinkW,   0x29d,3) \
    X(CreateSymbolicLinkW,0x29e,3) \
    X(CopyFile2,         0x29f,3)
#define KFFD_OP(name,id,count) KFFD_##name=id,
enum kwin_ff_find_op { KWIN_FF_FIND_APIS(KFFD_OP) };
#undef KFFD_OP
struct kwin_ff_cursor { u32 number,remaining; };
struct kwin_ff_find {
    const kwin_vm *owner;
    const struct kwin_ff_identity *identity;
    struct kwin_ff_cursor cursors[32];
};
bool kwin_ff_find_enable(struct kwin_ff_find *s,const struct kwin_ff_identity *identity);
bool kwin_ff_find_op(u64 op);
u64 kwin_ff_find_import(const struct kwin_ff_find *s,const char *dll,const char *name,u16 ordinal);
bool kwin_ff_find_call(struct kwin_ff_find *s,struct kwin_process *p,struct regs *r);
