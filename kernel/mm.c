/* KamenOS kernel - memory: heap allocator, page pool, device mappings */
#include "k.h"
#include <limine.h>

#define PAGE 4096ULL
#define POOL_BYTES (24ULL << 20)          /* page pool carved from the top of the heap region */
#define BLK_MAGIC 0xFA15105B10C0FFEEULL

typedef struct blk { u64 size; struct blk *prev; u64 free; u64 magic; } blk_t;

static u64 hhdm_off;
static blk_t *heap_first, *rover;
static u8 *heap_end, *pool_ptr, *pool_end;
u64 mm_ram_bytes, mm_total_bytes, mm_heap_bytes, mm_used_bytes;
#ifdef LIMINE_MEMMAP_EXECUTABLE_AND_MODULES
#define MEMMAP_IMAGE LIMINE_MEMMAP_EXECUTABLE_AND_MODULES
#else
#define MEMMAP_IMAGE LIMINE_MEMMAP_KERNEL_AND_MODULES
#endif

void *phys_to_virt(u64 p) { return (void *)(p + hhdm_off); }
u64 virt_to_phys(void *v) { return (u64)v - hhdm_off; }

void mm_init(struct limine_memmap_response *mm, u64 hhdm) {
    u64 best_base = 0, best_len = 0;
    hhdm_off = hhdm;
    for (u64 i = 0; i < mm->entry_count; i++) {
        struct limine_memmap_entry *e = mm->entries[i];
        /* why: the kernel image, the RAM disk and what the boot loader and firmware hold are RAM too; leaving them out made a 512 MiB machine report 400 */
        if (e->type == LIMINE_MEMMAP_USABLE || e->type == LIMINE_MEMMAP_BOOTLOADER_RECLAIMABLE || e->type == MEMMAP_IMAGE ||
            e->type == LIMINE_MEMMAP_ACPI_RECLAIMABLE || e->type == LIMINE_MEMMAP_ACPI_NVS) mm_ram_bytes += e->length;
        if (e->type != LIMINE_MEMMAP_USABLE) continue;
        mm_total_bytes += e->length;
        u64 base = e->base, end = e->base + e->length;
        if (base < 0x100000) base = 0x100000;
        if (end > 0x100000000ULL) end = 0x100000000ULL;      /* keep everything DMA-reachable */
        if (end > base && end - base > best_len) { best_base = base; best_len = end - base; }
    }
    best_base = (best_base + PAGE - 1) & ~(PAGE - 1);
    best_len &= ~(PAGE - 1);
    if (best_len < (96ULL << 20)) panic("not enough memory: largest region is %lu MiB (need 96)", best_len >> 20);
    u8 *base = phys_to_virt(best_base);
    pool_end = base + best_len;
    pool_ptr = pool_end - POOL_BYTES;
    heap_end = pool_ptr;
    heap_first = (blk_t *)base;
    heap_first->size = (u64)(heap_end - base) - sizeof(blk_t);
    heap_first->prev = NULL; heap_first->free = 1; heap_first->magic = BLK_MAGIC;
    rover = heap_first;
    mm_heap_bytes = heap_first->size;
}

static inline blk_t *blk_next(blk_t *b) {
    u8 *n = (u8 *)(b + 1) + b->size;
    return n >= heap_end ? NULL : (blk_t *)n;
}

void *kmalloc_try(size_t n) {
    n = (n + 15) & ~15ULL;
    if (n < 32) n = 32;
    u64 fl = irq_save();
    blk_t *b = rover;
    for (int pass = 0; pass < 2; pass++) {
        for (; b; b = blk_next(b)) {
            if (!b->free || b->size < n) continue;
            if (b->size >= n + sizeof(blk_t) + 64) {
                blk_t *nb = (blk_t *)((u8 *)(b + 1) + n);
                nb->size = b->size - n - sizeof(blk_t);
                nb->prev = b; nb->free = 1; nb->magic = BLK_MAGIC;
                b->size = n;
                blk_t *nn = blk_next(nb);
                if (nn) nn->prev = nb;
            }
            b->free = 0;
            mm_used_bytes += b->size + sizeof(blk_t);
            rover = b;
            irq_restore(fl);
            return b + 1;
        }
        b = heap_first;
    }
    irq_restore(fl);
    return NULL;
}
void *kmalloc(size_t n) {
    void *p = kmalloc_try(n);
    if (!p) panic("out of memory allocating %lu bytes (heap %lu MiB, used %lu MiB)", (u64)n, mm_heap_bytes >> 20, mm_used_bytes >> 20);
    return p;
}
void *kzalloc(size_t n) { void *p = kmalloc(n); memset(p, 0, n); return p; }
void kfree(void *p) {
    if (!p) return;
    blk_t *b = (blk_t *)p - 1;
    if (b->magic != BLK_MAGIC || b->free) panic("kfree: bad or double free at %p", p);
    u64 fl = irq_save();
    b->free = 1;
    mm_used_bytes -= b->size + sizeof(blk_t);
    blk_t *n = blk_next(b);
    if (n && n->free) {
        b->size += sizeof(blk_t) + n->size;
        if (rover == n) rover = b;
        blk_t *nn = blk_next(b);
        if (nn) nn->prev = b;
    }
    blk_t *pv = b->prev;
    if (pv && pv->free) {
        pv->size += sizeof(blk_t) + b->size;
        if (rover == b) rover = pv;
        blk_t *nn = blk_next(pv);
        if (nn) nn->prev = pv;
    }
    irq_restore(fl);
}
void *krealloc(void *p, size_t n) {
    if (!p) return kmalloc(n);
    blk_t *b = (blk_t *)p - 1;
    if (b->size >= n) return p;
    void *q = kmalloc(n);
    memcpy(q, p, b->size);
    kfree(p);
    return q;
}
void *kalloc_pages(int n) {
    if (pool_ptr + (u64)n * PAGE > pool_end) panic("page pool exhausted");
    void *p = pool_ptr;
    pool_ptr += (u64)n * PAGE;
    memset(p, 0, (u64)n * PAGE);
    return p;
}

/* ---- device mappings: a private 1 GiB window at the top of the address space ---- */
#define MAP_BASE 0xffffffffc0000000ULL
static u64 map_next = MAP_BASE;
static u64 *table_for(u64 *tbl, int idx) {
    if (!(tbl[idx] & 1)) tbl[idx] = virt_to_phys(kalloc_pages(1)) | 3;
    return phys_to_virt(tbl[idx] & 0x000ffffffffff000ULL);
}
void *phys_map(u64 phys, u64 len) {
    u64 cr3; __asm__ volatile("mov %%cr3,%0" : "=r"(cr3));
    u64 *pml4 = phys_to_virt(cr3 & 0x000ffffffffff000ULL);
    u64 off = phys & (PAGE - 1), start = phys - off;
    u64 pages = (off + len + PAGE - 1) / PAGE;
    u64 va = map_next;
    if (va + pages * PAGE < va || va + pages * PAGE > 0xfffffffffff00000ULL) panic("device mapping window exhausted");
    for (u64 i = 0; i < pages; i++) {
        u64 v = va + i * PAGE;
        u64 *pdpt = table_for(pml4, (v >> 39) & 511);
        u64 *pd = table_for(pdpt, (v >> 30) & 511);
        u64 *pt = table_for(pd, (v >> 21) & 511);
        pt[(v >> 12) & 511] = (start + i * PAGE) | 0x13;       /* present, writable, cache-disabled */
        __asm__ volatile("invlpg (%0)" : : "r"(v) : "memory");
    }
    map_next += (pages + 1) * PAGE;                            /* guard page between mappings */
    return (void *)(va + off);
}
