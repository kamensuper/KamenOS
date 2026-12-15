/* Private four-level address space for the synchronous Win64 diagnostic.
 * Single CPU / single owner. Never alias kernel, DMA, or caller pages into user space. */
#pragma once
#include "k.h"

typedef struct kwin_vm kwin_vm;
enum { KWIN_VM_R = 1u, KWIN_VM_W = 2u, KWIN_VM_X = 4u };
#define KWIN_VM_PAGE_SIZE 4096ULL
#define KWIN_VM_LOW       0x10000ULL
#define KWIN_VM_END       (1ULL << 47)       /* exclusive */
#define KWIN_VM_MAX_PAGES 8192u
#define KWIN_VM_MAX_TABLES 512u             /* including PML4 */
#define KWIN_VM_MAX_RANGES 256u

/* Fails closed if the platform cannot enforce the requested page permissions. */
kwin_vm *kwin_vm_create(void);

/* Private zero-filled pages, optionally seeded from a trusted kernel buffer.
 * va must be 4 KiB aligned. bytes > 0 rounds UP to a page boundary. Only R,
 * RW, RX are representable. Any failure leaves the existing mappings intact. */
bool kwin_vm_map(kwin_vm *vm, u64 va, u64 bytes, u32 perms,
                 const void *initial, u64 initial_len);

/* Validate ALL pages first, including across adjacent mappings. No partial
 * copy on error; trusted kernel buffers must not alias VM backing. Even a
 * zero-length request needs a valid address with the requested permission. */
bool kwin_vm_check(const kwin_vm *vm, u64 va, u64 bytes, u32 perms);
bool kwin_vm_read(const kwin_vm *vm, void *dst, u64 va, u64 bytes);
bool kwin_vm_write(kwin_vm *vm, u64 va, const void *src, u64 bytes);

/* Seal once before entry: no more mappings, normal writes still require W.
 * The CPU gate owns both CR3 transitions. No CR3 is exposed until sealed. */
bool kwin_vm_seal(kwin_vm *vm);
u64 kwin_vm_cr3(const kwin_vm *vm);

/* Call after restoring the kernel CR3. NULL is harmless. */
void kwin_vm_destroy(kwin_vm *vm);

/* Bounded anonymous data arena. Pre-seal only, immutable backing, initially
 * all pages absent. After sealing the sole owner may change individual
 * arena pages to 0 (absent), R or RW, never executable. Never use to
 * change PE/bridge/stack/TEB mappings. The kernel alone owns permissions
 * and storage. Single CPU, no concurrent accesses or nested user contexts. */
bool kwin_vm_arena_map(kwin_vm *vm, u64 base, u64 bytes);
bool kwin_vm_arena_set(kwin_vm *vm, u64 base, u32 pages,
                       const u8 *kernel_modes, bool clear);
struct kwin_vm_view {
    u64 base, limit, allocation;
    u32 access;
    bool arena, section;
};
/* Report a contiguous span starting at the page containing addr. Gaps
 * have allocation=0. Only virtual addresses may leave this interface. */
bool kwin_vm_query(const kwin_vm *vm, u64 addr, struct kwin_vm_view *view);

/* A dedicated, initially absent window for private pagefile-backed sections.
 * No general PTE manipulation, outside frames, executable views, file backing,
 * cross-VM aliases or guest pointers. All operations except reserve require
 * the sealed owner; changing permissions via kwin_vm_arena_set is forbidden.
 * A fresh definition scrubs the slot and is refused if any alias still exists.
 * Windows file mapping offsets are multiples of 64 KiB. */
#define KWIN_VM_SEC_BASE UINT64_C(0x63800000)
#define KWIN_VM_SEC_COUNT 8u
#define KWIN_VM_SEC_BYTES (128u * 1024u)
#define KWIN_VM_SEC_END (KWIN_VM_SEC_BASE + KWIN_VM_SEC_COUNT * KWIN_VM_SEC_BYTES)
bool kwin_vm_sections_reserve(kwin_vm *vm);
bool kwin_vm_section_init(kwin_vm *vm,u32 section,u32 pages,bool writable);
bool kwin_vm_section_bind(kwin_vm *vm,u32 view,u32 section,u32 offset,u32 pages,u32 perms);
bool kwin_vm_section_unbind(kwin_vm *vm,u32 view);

/* Check two guest ranges for backing overlap, including virtual aliases.
 * Not a permissions check. Callers must preflight permissions independently.
 * A nonempty invalid or uncheckable range is conservatively overlapping. */
bool kwin_vm_overlap(const kwin_vm *vm,u64 a,u64 na,u64 b,u64 nb);

/* Live read-only audit of a sealed VM's immutable-code policy. The only
 * permitted mutable mappings are private R/RW data or absent pages. */
bool kwin_vm_code_locked(const kwin_vm *vm);
