/* Per-process, immutable installation reads. This service does not open a
 * host file, map a PE, or claim any parent process exists. The caller verifies
 * each exact source before registration and retains it during VM lifetime. */
#pragma once
#include "kwin_ff_handles.h"
#include "kwin_ff_scratch_api.h"

#define KWIN_FF_IDENTITY_APIS(X)                \
    X(GetStdHandle,                 0x355, 1)    \
    X(SetStdHandle,                 0x3bc, 2)    \
    X(GetFileType,                  0x365, 1)    \
    X(CreateFileW,                  0x360, 7)    \
    X(ReadFile,                     0x361, 5)    \
    X(SetFilePointerEx,             0x363, 4)    \
    X(GetFileAttributesW,           0x366, 1)    \
    X(GetFileAttributesExW,         0x3c7, 3)    \
    X(SearchPathW,                  0x3c8, 6)    \
    X(GetFileInformationByHandleEx, 0x37a, 4)    \
    X(GetFileInformationByHandle,   0x37b, 2)    \
    X(NtOpenFile,                   0x37e, 6)
#define KFI_ID(name,id,count) KFI_##name=id,
enum kwin_ff_identity_op { KWIN_FF_IDENTITY_APIS(KFI_ID) };
#undef KFI_ID
#define KFI_FILE_CONTRACT "api-ms-win-core-file-l1-1-0.dll"
#define KFI_SEARCH_CONTRACT "api-ms-win-core-processenvironment-l1-1-0.dll"
enum { KFI_MAX = 5 };
struct kwin_ff_identity {
    struct kwin_ff_handles *broker;
    const kwin_vm *owner;
    const u8 *source[KFI_MAX];
    u16 count;
    const struct kwin_ff_scratch_api *scratch;
};
/* Start zeroed. Register in signed input order after verify_source(): a
 * contiguous two-image input or complete five-image launcher closure. */
bool kwin_ff_identity_add(struct kwin_ff_identity *s, unsigned index,
                          const char *name, const u8 *source, size_t bytes,
                          const char *verified_sha256);
/* Call once after the handle broker and thunk gate, before VM seal. Discard
 * together with that broker; registration is immutable once enabled. */
bool kwin_ff_identity_enable(struct kwin_ff_identity *s,struct kwin_ff_handles *broker);
u64 kwin_ff_identity_import(const struct kwin_ff_identity *s,const char *dll,
                            const char *name,u16 ordinal);
bool kwin_ff_identity_op(u64 op);
bool kwin_ff_identity_call(const struct kwin_ff_identity *s,struct kwin_process *p,struct regs *r);

/* Internal CRT path resolution, without opening an OS file. Match an exact,
 * NUL-terminated ASCII install path (UTF-16LE if wide) in this sealed VM. */
u32 kwin_ffi_lookup_path(const struct kwin_ff_identity *s,u64 path,u16 *index,bool wide);
