/* Private, read-only, file-backed views for a single Win64 process. */
#pragma once
#include "kwin_files.h"
#define KWIN_MAPPING_APIS(X)              \
    X(CreateFileMappingW, 0x369, 6)       \
    X(CreateFileMappingA, 0x36a, 6)       \
    X(MapViewOfFile,      0x36b, 5)       \
    X(UnmapViewOfFile,    0x36c, 1)
#define KWIN_MAPPING_ENUM(name,id,argc) KWM_##name=id,
enum kwin_mapping_op { KWIN_MAPPING_APIS(KWIN_MAPPING_ENUM) };
#undef KWIN_MAPPING_ENUM

#define KWM_BASE   0x63000000ULL
#define KWM_STRIDE 0x10000ULL
#define KWM_SLOTS 8u
#define KWM_LIMIT (KWM_BASE+KWM_SLOTS*KWM_STRIDE)
struct kwin_section { u64 handle; u32 doc,bytes; };
struct kwin_view { u32 pages; };
struct kwin_mapping_stats { u32 created,closed,mapped,unmapped,queries,denied; u64 bytes; };
struct kwin_mapping {
    kwin_vm *owner;
    const struct kwin_files *files;
    struct kwin_section sections[KWM_SLOTS];
    struct kwin_view views[KWM_SLOTS];
    struct kwin_mapping_stats stats;
    u32 next;
};

/* The caller owns zeroed storage. Reserve before the VM is sealed; populate
 * the ordinary read-only file snapshot after sealing and before guest entry.
 * Release after exit and before dropping the snapshot or destroying the VM. */
bool kwin_mapping_reserve(struct kwin_mapping *m,kwin_vm *vm,const struct kwin_files *files);
bool kwin_mapping_release(struct kwin_mapping *m);
bool kwin_mapping_handle_kind(u64 handle);
bool kwin_mapping_address(u64 address);
/* Routes: KWIN_MAPPING_APIS, KWF_CloseHandle for file-mapping handles and
 * the existing VirtualQuery selector for the file arena ONLY. False is a
 * protocol/integrity failure: never resume the guest if this occurs. */
bool kwin_mapping_dispatch(struct kwin_mapping *m,kwin_vm *vm,u32 op,const u64 args[13],
                           u64 *value,u32 *error);
