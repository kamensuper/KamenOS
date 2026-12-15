/*
 * Restricted provider set for the unpublished Firefox loader. Do not bind a
 * missing import to an error stub, assume a contract version, or enter an
 * image before the complete graph, runtime and image policy are validated.
 *
 * Includes the stable 37-function contract list, six direct services and
 * the mutable-environment/UTF-8 profile from the 157.0 startup path. The
 * latter adds four direct imports and exactly two versioned mozglue aliases.
 * It never broadens the ordinary API-set table for other programs. A service
 * name resolving is not a claim that every possible option is implemented.
 */
#pragma once
#include "../apiset/kwin_apiset.h"
#include "../dll/kwin_dll_vm.h"
#include "../profile/kwin_profile.h"
#include "kwin_invoke.h"
#include "kwin_memory.h"
#include "kwin_time.h"

#define KWF_ID(name,id) KWF_ID_##name = id,
enum { KWIN_PROCESS_APIS(KWF_ID) KWIN_MEMORY_APIS(KWF_ID) KWIN_PROFILE_APIS(KWF_ID) };
#undef KWF_ID

static const struct kwin_contract_function kwf_direct[] = {
#define KWF_EXPORT(name) { NULL, #name, KWF_ID_##name }
    KWF_EXPORT(FreeEnvironmentStringsW),
    KWF_EXPORT(GetCurrentDirectoryW),
    KWF_EXPORT(GetEnvironmentStringsW),
    KWF_EXPORT(GetEnvironmentVariableW),
    KWF_EXPORT(GetProcessHeaps),
    KWF_EXPORT(HeapDestroy),
    KWF_EXPORT(ExpandEnvironmentStringsW),
    KWF_EXPORT(MultiByteToWideChar),
    { "api-ms-win-core-processenvironment-l1-1-0.dll",
      "SetEnvironmentVariableW", KWF_ID_SetEnvironmentVariableW },
    { "api-ms-win-core-string-l1-1-0.dll",
      "WideCharToMultiByte", KWF_ID_WideCharToMultiByte }
#undef KWF_EXPORT
};

_Static_assert(KWIN_CONTRACT_FUNCTIONS == 37u,
               "Re-audit the enabled services on every contract table change");

#define KWF_COUNT (KWIN_CONTRACT_FUNCTIONS + ARRAY_LEN(kwf_direct))
static inline const struct kwin_contract_function *kwf_at(u32 j) {
    return j < KWIN_CONTRACT_FUNCTIONS ? &kwin_contracts[j] :
           &kwf_direct[j - KWIN_CONTRACT_FUNCTIONS];
}

/* Both callbacks are private to the same launcher translation unit. The
 * loader first normalizes DLL case, rejects contract ordinals and disallows
 * files that would shadow a virtual contract. NULL means a module query. */
static inline const char *kwf_route(const char *contract, const char *name) {
    if (!contract) return NULL;
    for (u32 j = 0; j < KWF_COUNT; ++j) {
        const struct kwin_contract_function *f = kwf_at(j);
        if (f->contract && !strcmp(contract, f->contract) && (!name || !strcmp(name, f->name)))
            return "kernel32.dll";
    }
    return NULL;
}
static inline u64 kwf_builtin(void *ctx, const char *dll, const char *name, u16 ordinal) {
    (void)ctx;
    if (!dll || strcmp(dll, "kernel32.dll") || !name || ordinal) return 0;
    for (u32 j = 0; j < KWF_COUNT; ++j) {
        const struct kwin_contract_function *f = kwf_at(j);
        if (!strcmp(name, f->name)) return kwin_invoke_address(f->op);
    }
    return 0;
}

/* Once per unsealed VM, after kwin_invoke_map and kwin_dll_builtin. Verify
 * every approved address and instruction before installing this process-only
 * exact-pair router, once. Discard on failure; never replace an active router. */
static inline bool kwf_enable(struct kwin_dll_registry *reg, const kwin_vm *vm) {
    if (!reg || !vm || kwin_vm_cr3(vm) || reg->route || reg->linked || reg->failed ||
        reg->builtin != kwf_builtin) return false;
    struct kwin_dll_module *host = kwin_dll_find(reg, "kernel32.dll");
    if (!host || host->kind != KWIN_DLL_BUILTIN || host->image_size < KWIN_THUNK_LEN)
        return false;
    for (u32 j = 0; j < KWF_COUNT; ++j) {
        const struct kwin_contract_function *f = kwf_at(j);
        const u32 op = f->op;
        const u64 va = kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN] = {0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 bytes[KWIN_THUNK_LEN];
        if (!va || va < host->base || va - host->base > host->image_size - sizeof bytes ||
            kwin_dll_resolve(reg, "kernel32.dll", f->name, 0) != va ||
            !kwin_vm_check(vm, va, sizeof bytes, KWIN_VM_R | KWIN_VM_X) ||
            kwin_vm_check(vm, va, sizeof bytes, KWIN_VM_W) ||
            !kwin_vm_read(vm, bytes, va, sizeof bytes) || memcmp(bytes, expected, sizeof bytes))
            return false;
    }
    return kwin_dll_route(reg, kwf_route);
}

static inline bool kwf_service_op(u64 op) {
    for (u32 j = 0; j < KWF_COUNT; ++j)
        if (op == kwf_at(j)->op) return true;
    return false;
}

/* For a future fully linked process ONLY. Supervisor must pair this
 * process with its own registry, memory arena and mutable profile. Open the
 * profile with the original request after process mapping, before VM seal.
 * No CurrentThread context, raw GPR, or guest pointer authorizes a service. */
static inline bool kwf_service(struct kwin_dll_registry *reg, struct kwin_process *process,
                               struct kwin_memory *memory, struct kwin_profile *profile,
                               struct regs *r) {
    if (!reg || !reg->linked || reg->failed || reg->route != kwf_route || reg->builtin != kwf_builtin ||
        !process || !process->vm || !process->snapshot || !kwin_vm_cr3(process->vm) ||
        !memory || !profile || !r || (r->cs & 3) != 3 || !kwf_service_op(r->rax)) return false;
    const u32 op = (u32)r->rax;
    /* The profile validates the actual 6- and 8-argument conversion frames,
     * and dispatches all earlier process operations against the same snapshot. */
    if (op < 0x240) return kwin_profile_call(profile, r);
    u64 args[12];
    if (!kwin_invoke_args(process->vm, r, 4, args)) return false;
    if (op >= 0x280 && op < 0x300) return kwin_memory_call(memory, r);
    u32 before;
    if (!kwin_process_read_error(process, &before)) return false;
    u32 error = before;
    if (op >= 0x300) {
        if (!kwin_time_dispatch(process->vm, r, &error)) return false;
    } else if (!kwin_dll_call(reg, process->vm, op, args, &r->rax, &error)) return false;
    return error == before || kwin_process_write_error(process, error);
}
