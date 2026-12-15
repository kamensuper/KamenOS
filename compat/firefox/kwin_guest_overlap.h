/* Legacy M9 owns disjoint physical pages for distinct virtual mappings.
 * Section-aware builds must compare actual backing slices as well. A range
 * check never replaces the independent read/write permission preflight. */
#pragma once
#include "kwin_vm.h"
#include "../dll/kwin_bytes.h"

static inline bool kwin_guest_intersects(const kwin_vm *vm,u64 a,u64 na,u64 b,u64 nb) {
#ifdef KWIN_VM_SEC_BASE
    return kwin_vm_overlap(vm,a,na,b,nb);
#else
    (void)vm;
    return kdintersects(a,na,b,nb);
#endif
}
