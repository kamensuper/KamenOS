/* Private launcher pagefile-section objects. No file descriptors or host
 * mappings cross into the guest. The handle table and VM own all state. */
#pragma once
#include "kwin_ff_handles.h"

#define KWIN_FF_SECTION_APIS(X)                 \
    X(CreateFileMappingW,  0x369, 6)             \
    X(CreateFileMappingA,  0x36a, 6)             \
    X(MapViewOfFile,       0x36b, 5)             \
    X(UnmapViewOfFile,     0x36c, 1)             \
    X(NtMapViewOfSection,  0x37c,10)             \
    X(NtUnmapViewOfSection,0x37d, 2)
#define KSEC_ID(name,id,count) KSEC_##name=id,
enum kwin_ff_section_op { KWIN_FF_SECTION_APIS(KSEC_ID) };
#undef KSEC_ID
struct kwin_ff_sections {
    kwin_vm *owner;
    struct kwin_ff_handles *handles;
    struct kwin_ff_section {
        u32 bytes;
        bool writable;
    } object[KWIN_VM_SEC_COUNT];
    struct kwin_ff_view {
        u32 bytes;
        u16 backing;
    } view[KWIN_VM_SEC_COUNT];
};
/* Open exactly once on zeroed trusted state after handle enable, pre-seal.
 * State survives all views and handles. Stop services, destroy VM to scrub. */
bool kwin_ff_sections_enable(struct kwin_ff_sections *s,struct kwin_ff_handles *handles);
u64 kwin_ff_sections_import(const struct kwin_ff_sections *s,const char *dll,
                            const char *name,u16 ordinal);
bool kwin_ff_sections_op(u64 op);
bool kwin_ff_sections_call(struct kwin_ff_sections *s,struct kwin_process *p,struct regs *r);
