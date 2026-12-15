#pragma once
#include "kwin_dll.h"
#include "kwin_vm.h"
#define KWIN_DLL_APIS(X)                \
    X(GetModuleHandleA,   0x240, 1)     \
    X(GetModuleHandleW,   0x241, 1)     \
    X(GetProcAddress,     0x242, 2)     \
    X(LoadLibraryA,       0x243, 1)     \
    X(LoadLibraryW,       0x244, 1)     \
    X(FreeLibrary,        0x245, 1)     \
    X(GetModuleFileNameA, 0x246, 3)     \
    X(GetModuleFileNameW, 0x247, 3)     \
    X(GetModuleHandleExA, 0x248, 3)     \
    X(GetModuleHandleExW, 0x249, 3)     \
    X(LoadLibraryExA,     0x24a, 3)     \
    X(LoadLibraryExW,     0x24b, 3)

/* Must be called on a fresh VM before sealing. On ANY failure discard the VM.
 * The caller separately maps the main image, bridge/thunks and stack. */
bool kwin_dll_map(const struct kwin_dll_registry *reg, kwin_vm *vm);
/* After validating thunk origin/argument count via kwin_invoke_args.
 * last_error is IN/OUT: unmodified unless the API requires an update.
 * False means an unknown service or invalid bridge state; the caller stops. */
bool kwin_dll_call(struct kwin_dll_registry *reg, kwin_vm *vm, u32 op,
                   const u64 args[12], u64 *value, u32 *last_error);
