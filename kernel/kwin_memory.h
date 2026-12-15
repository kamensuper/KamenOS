/* Privately backed, explicitly bounded data memory for one Win64 process. */
#pragma once
#include "kwin_process.h"

#define KWIN_MEMORY_APIS(X)                 \
    X(GetProcessHeap,      0x280)           \
    X(GetProcessHeaps,     0x281)           \
    X(HeapCreate,          0x282)           \
    X(HeapDestroy,         0x283)           \
    X(HeapAlloc,           0x284)           \
    X(HeapReAlloc,         0x285)           \
    X(HeapFree,            0x286)           \
    X(HeapSize,            0x287)           \
    X(HeapValidate,        0x288)           \
    X(VirtualAlloc,        0x290)           \
    X(VirtualFree,         0x291)           \
    X(VirtualProtect,      0x292)           \
    X(VirtualQuery,        0x293)

#define KWIN_MEMORY_VA 0x40000000ull
#define KWIN_MEMORY_BYTES (8u << 20)
#define KWIN_HEAP_VA 0x44000000ull
#define KWIN_HEAP_BYTES (2u << 20)
#define KWIN_HEAP_COUNT 8u
#define KWIN_HEAP_BLOCKS 2048u

struct kwin_memory;
/* Open after startup mapping but before sealing. On failure abandon the VM.
 * Its memory belongs to the one process only. Close the memory record
 * after returning to the kernel and before releasing the process/VM.
 * The caller validates the service thunk and user ABI frame first. */
struct kwin_memory *kwin_memory_open(struct kwin_process *process, u32 image_size);
bool kwin_memory_call(struct kwin_memory *memory, struct regs *r);
void kwin_memory_close(struct kwin_memory *memory);

/* Trusted callers only. Prevent mixing memory metadata across processes. */
bool kwin_memory_owned_by(const struct kwin_memory *memory,const struct kwin_process *process);

/* Supervisor-only, current process. The trusted startup inventory, never
 * guest Ldr links or host memory, supplies loaded image identities. */
struct kwin_memory_basic {
    u64 base, allocation;
    u32 initial, partition_and_padding;
    u64 region;
    u32 state, protect, type, padding;
};
bool kwin_memory_query_basic(const struct kwin_memory *memory,u64 address,
                             struct kwin_memory_basic *out);

/* Trusted opt-in, irreversible for this process. On corruption the service
 * aborts (false), never reports ordinary allocation failure to the guest. */
bool kwin_memory_heap_harden(struct kwin_memory *memory,const struct kwin_process *process);
bool kwin_memory_heap_failed(const struct kwin_memory *memory);
