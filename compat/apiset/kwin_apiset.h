/* Explicit, versioned subset of Windows API-set function routing.
 * Contracts are neither modules on disk nor wildcard redirects. */
#pragma once
#include "../dll/kwin_dll.h"
#include "kwin_vm.h"

struct kwin_contract_function {
    const char *contract, *name;
    u32 op;
};
#define KWIN_CONTRACT_COUNT 9u
#define KWIN_CONTRACT_FUNCTIONS 37u
extern const struct kwin_contract_function kwin_contracts[KWIN_CONTRACT_FUNCTIONS];

/* Opt in once, after mapping the builtin RX thunks but before DLL binding.
 * All 37 symbols must already resolve to the matching immutable guest
 * service entry. Refuse missing services, data addresses and name shadows. */
bool kwin_apiset_enable(struct kwin_dll_registry *r,const kwin_vm *vm);
