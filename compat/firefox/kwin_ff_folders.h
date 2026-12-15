/* One bounded, private COM task allocator for the launcher's known-folder
 * strings only. Its ownership map never lives on guest-writable pages. */
#pragma once
#include "kwin_ff_identity.h"
#define KFF_FOLDERS_BASE UINT64_C(0x4e140000)
#define KFF_FOLDERS_BLOCK 128u
#define KFF_FOLDERS_COUNT 256u
#define KFF_FOLDERS_BYTES (KFF_FOLDERS_COUNT*KFF_FOLDERS_BLOCK)
#define KFF_FOLDERS_APIS(X) \
    X("shell32.dll",SHGetKnownFolderPath,0x1ee,4) \
    X("shell32.dll",SHGetFolderPathW,0x1ef,5) \
    X("ole32.dll",CoTaskMemFree,0x1f4,1)
#define KFFD_ID(dll,name,id,n) KFFD_##name=id,
enum kwin_ff_folders_op { KFF_FOLDERS_APIS(KFFD_ID) };
#undef KFFD_ID
struct kwin_ff_folders {
    kwin_vm *owner;
    const struct kwin_ff_identity *files;
    const struct kwin_ff_scratch_api *volume;
    u64 live[KFF_FOLDERS_COUNT/64];
};
bool kwin_ff_folders_enable(struct kwin_ff_folders *s,kwin_vm *vm,
                            const struct kwin_ff_identity *files);
void kwin_ff_folders_release(struct kwin_ff_folders *s);
bool kwin_ff_folders_op(u64 op);
u64 kwin_ff_folders_import(const struct kwin_ff_folders *s,const char *dll,
                           const char *name,u16 ordinal);
bool kwin_ff_folders_call(struct kwin_ff_folders *s,struct kwin_process *p,struct regs *r);
