/* Exact NT exports for the Windows x64 Firefox launcher. This adapter does
 * not authorize an image launch. One zeroed record per authoritative VM. */
#pragma once
#include "kwin_invoke.h"
#include "kwin_process.h"

#define KWIN_NTSTR_APIS(X)                       \
    X(RtlInitAnsiString,            0x380,2)      \
    X(RtlInitUnicodeString,         0x381,2)      \
    X(RtlCompareUnicodeString,      0x382,3)      \
    X(RtlEqualUnicodeString,        0x383,3)      \
    X(RtlDuplicateUnicodeString,    0x384,3)      \
    X(RtlFreeUnicodeString,         0x385,1)      \
    X(RtlAnsiStringToUnicodeString, 0x386,3)      \
    X(RtlCompareMemory,             0x387,3)      \
    X(RtlGetLastWin32Error,         0x388,0)      \
    X(RtlSetLastWin32Error,         0x389,1)      \
    X(memcmp,                       0x38a,3)      \
    X(memcpy,                       0x38b,3)      \
    X(memmove,                      0x38c,3)      \
    X(memset,                       0x38d,3)
#define KNTSTR_ID(name,id,count) KNTSTR_##name=id,
enum kwin_ntstr_op { KWIN_NTSTR_APIS(KNTSTR_ID) };
#undef KNTSTR_ID
#define KWIN_NTSTR_BASE UINT64_C(0x4e000000)
#define KWIN_NTSTR_BYTES (512u<<10)
#define KWIN_NTSTR_BLOCKS 128u
struct kwin_ntstrings {
    kwin_vm *owner;
    u32 count;
#ifdef KWIN_VM_SEC_BASE
    /* Bounded, supervisor-only alias snapshot; keep this record off stack. */
    u8 move_snapshot[KWIN_VM_SEC_BYTES];
#endif
    struct kwin_ntstr_block { u32 at, bytes; } block[KWIN_NTSTR_BLOCKS];
};
/* Enable on a fresh VM after kwin_invoke_map and before sealing. The VM
 * owns the private RW/NX allocation pool; discard the record at VM teardown.
 * The kernel must serialize calls from all threads of the same process. */
bool kwin_ntstrings_enable(struct kwin_ntstrings *s,kwin_vm *vm);
u64 kwin_ntstrings_import(const struct kwin_ntstrings *s,const char *dll,
                           const char *name,u16 ordinal);
/* Call ONLY on a real, sealed guest process and a trusted trap frame.
 * False is a stop (unsupported mode, bad service gate, fault or bad owner).
 * On true use rax as returned, including NTSTATUS; do not set LastError. */
bool kwin_ntstrings_call(struct kwin_ntstrings *s,struct kwin_process *p,
                         struct regs *r);
