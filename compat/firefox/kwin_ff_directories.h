/* Per-process logical directory services for the Win64 launch adapter.
 * Not host filesystem paths. Unsealed preflight and sealed dispatch are
 * intentionally distinct, as in the other Firefox service providers. */
#pragma once
#include "../dll/kwin_dll.h"
#include "../profile/kwin_profile.h"

#define KWIN_FF_DIRECTORY_APIS(X)        \
    X(GetWindowsDirectoryW,0x218,2)      \
    X(GetSystemDirectoryW, 0x219,2)      \
    X(GetTempPathW,        0x21a,2)
#define KFD_ID(name,id,argc) KFD_##name = id,
enum { KWIN_FF_DIRECTORY_APIS(KFD_ID) };
#undef KFD_ID

struct kwin_ff_directories {
    const kwin_vm *owner;
    const struct kwin_dll_registry *registry;
    u16 system[KWIN_DLL_MAX_PATH + 1];
    u32 system_len, windows_len;
};

/* Zero-initialize once in the same private state as the registry and VM.
 * After kwin_invoke_map and registering virtual kernel32, before link/seal.
 * Holds no allocations. Discard with that registry; never share across VMs. */
bool kwin_ff_directories_open(struct kwin_ff_directories *dirs,
                              struct kwin_dll_registry *reg,const kwin_vm *vm);
u64 kwin_ff_directories_import(const struct kwin_ff_directories *dirs,
                               const char *dll,const char *name,u16 ordinal);
/* Only for an admitted, linked guest. Returns false on an untrusted
 * service frame or invalid binding. Win32 errors update the caller TEB. */
bool kwin_ff_directories_call(const struct kwin_ff_directories *dirs,
                             struct kwin_process *process,const struct kwin_profile *profile,
                             struct regs *r);
