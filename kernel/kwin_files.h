/* KamenOS: synchronous, bounded read-only subset. The launcher supplies a
 * verified RAM boot device; no host filesystem or user paths reach VFS. */
#pragma once
#include "kwin_vm.h"

#define KWIN_FILE_APIS(X)               \
    X(CreateFileW,      0x360, 7)       \
    X(ReadFile,         0x361, 5)       \
    X(GetFileSizeEx,    0x362, 2)       \
    X(SetFilePointerEx, 0x363, 4)       \
    X(CloseHandle,      0x364, 1)       \
    X(GetFileType,      0x365, 1)       \
    X(GetFileAttributesW,0x366,1)       \
    X(GetFileSize,      0x367, 2)
#define KWIN_FILE_ENUM(name,id,argc) KWF_##name=id,
enum kwin_file_ops { KWIN_FILE_APIS(KWIN_FILE_ENUM) };
#undef KWIN_FILE_ENUM

enum { KWF_DOCS=2, KWF_SLOTS=8, KWF_BYTES=16*1024 };
struct blkdev;
struct kwin_document { u8 *bytes; u32 length; };
struct kwin_file_slot { u64 handle,position; u32 index; bool share_read; };
struct kwin_file_stats { u32 opened,closed,reads,seeks,denied; u64 bytes; };
struct kwin_files {
    kwin_vm *owner;
    struct kwin_document docs[KWF_DOCS];
    struct kwin_file_slot slots[KWF_SLOTS];
    struct kwin_file_stats stats;
};

/* Call before guest entry, after sealing; struct must be zero-initialized.
 * No disk I/O or VFS operations ever run on the syscall stack. */
bool kwin_files_snapshot(struct kwin_files *files,kwin_vm *vm,const struct blkdev *boot_ram);
void kwin_files_release(struct kwin_files *files);
/* A range discriminator only, NOT authorization. The owner and live slot
 * are checked again by the consuming operation, including CloseHandle. */
bool kwin_files_handle_kind(u64 handle);
/* False rejects an unknown operation or invalid call context. API failures
 * return true, write the Win32 failure sentinel and supply nonzero error.
 * On success error=0 (caller leaves the existing TEB last-error alone). */
bool kwin_files_dispatch(struct kwin_files *files,kwin_vm *vm,u32 op,const u64 args[13],
                         u64 *value,u32 *error);
