/* KamenOS: owned user mappings for one synchronous Win64 process. */
#include "kwin_vm.h"

#define PAGE KWIN_VM_PAGE_SIZE
#define PA_MASK 0x000ffffffffff000ULL
#define FLAG_P  (1ULL << 0)
#define FLAG_RW (1ULL << 1)
#define FLAG_US (1ULL << 2)
#define FLAG_A  (1ULL << 5)
#define FLAG_D  (1ULL << 6)
#define FLAG_NX (1ULL << 63)
#define TABLE_FLAGS (FLAG_P | FLAG_RW | FLAG_US)
#define ALL_PERMS ((u32)(KWIN_VM_R | KWIN_VM_W | KWIN_VM_X))
#define CR4_PGE (1ULL << 7)
#define CR4_LA57 (1ULL << 12)
#define CR4_PCIDE (1ULL << 17)
#define EFER_MSR 0xc0000080u
#define EFER_NXE (1ULL << 11)

struct live_page {
    u64 *slot;                  /* pinned private PTE, never user-controlled */
    u32 frame;                  /* section-only, relative to this mapping */
    u8 access;
};
struct mapping {
    struct live_page *arena;    /* NULL: ordinary immutable mapping */
    struct mapping *next;      /* sorted by virtual address */
    u64 va, length, data_pa;
    u32 perms, tables;
};
struct kwin_vm {
    u64 *pml4;
    u64 root_pa, kernel_pa;
    struct mapping *head, *sections;
    struct { u32 pages; bool writable; } section[KWIN_VM_SEC_COUNT];
    u32 data_pages, table_pages, ranges;
    bool sealed;
};

#ifdef KWIN_VM_HOST_TEST
#if !__STDC_HOSTED__
#error KWIN_VM_HOST_TEST must never be defined for a kernel build
#endif
extern u64 kwin_vm_test_cr3, kwin_vm_test_cr4, kwin_vm_test_efer;
extern bool kwin_vm_test_nx;
static u64 read_cr3(void) { return kwin_vm_test_cr3; }
static u64 read_cr4(void) { return kwin_vm_test_cr4; }
static bool nx_supported(void) { return kwin_vm_test_nx; }
static u64 read_efer(void) { return kwin_vm_test_efer; }
static void write_efer(u64 val) { kwin_vm_test_efer = val; }
#else
static u64 read_cr3(void) {
    u64 cr3;
    __asm__ volatile("mov %%cr3,%0" : "=r"(cr3));
    return cr3;
}
static u64 read_cr4(void) {
    u64 cr4;
    __asm__ volatile("mov %%cr4,%0" : "=r"(cr4));
    return cr4;
}
static bool nx_supported(void) {
    u32 a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x80000000u), "c"(0u));
    if (a < 0x80000001u) return false;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0x80000001u), "c"(0u));
    return (d & (1u << 20)) != 0;
}
static u64 read_efer(void) {
    u32 lo, hi;
    __asm__ volatile("rdmsr" : "=a"(lo), "=d"(hi) : "c"(EFER_MSR));
    return ((u64)hi << 32) | lo;
}
static void write_efer(u64 val) {
    __asm__ volatile("wrmsr" : : "a"((u32)val), "d"((u32)(val >> 32)), "c"(EFER_MSR) : "memory");
}
#endif

static bool platform_ready(void) {
    if ((read_cr4() & (CR4_LA57 | CR4_PCIDE)) || !nx_supported()) return false;
    u64 efer = read_efer();
    if (!(efer & EFER_NXE)) write_efer(efer | EFER_NXE);
    return (read_efer() & EFER_NXE) != 0;
}

/* KamenOS kmalloc_try is a physically contiguous HHDM allocator. One owned
 * allocation holds metadata, alignment padding, then page-aligned frames.
 * A range and all its new tables are reserved together, before any PTE
 * changes. Unlike the permanent boot page pool, this memory is reclaimable. */
static void *new_block(size_t meta, u32 pages, u64 *pa) {
    u64 length = (u64)pages * PAGE;
    u8 *block = kmalloc_try(meta + PAGE - 1 + length);
    if (!block) return NULL;
    u64 phys = virt_to_phys(block + meta);
    u64 pad = (0ULL - phys) & (PAGE - 1);
    u64 start = phys + pad;
    if (!start || start < phys || (start & ~PA_MASK) ||
        length > (1ULL << 52) - start ||
        phys_to_virt(start) != block + meta + pad ||
        virt_to_phys(block + meta + pad + length - 1) != start + length - 1) {
        kfree(block);
        return NULL;
    }
    memset(block, 0, meta + pad + length);
    *pa = start;
    return block;
}

/* No user permission at the top level, even for an inherited huge page.
 * CR3 reloads do not evict global translations. With PGE, refuse a boot
 * map that could already cache a user or low-half translation. We never
 * create global mappings or modify shared high-half page tables. */
static bool inherit_kernel(kwin_vm *vm) {
    if ((read_cr3() & PA_MASK) != vm->kernel_pa) return false;
    const u64 *kernel = phys_to_virt(vm->kernel_pa);
    bool global = (read_cr4() & CR4_PGE) != 0;
    for (u32 i = 0; i < 512; i++) {
        u64 entry = kernel[i];
        if (global && (entry & FLAG_P) && (i < 256 || (entry & FLAG_US))) return false;
        if (i >= 256) vm->pml4[i] = entry & ~FLAG_US;
    }
    return true;
}

kwin_vm *kwin_vm_create(void) {
    if (!platform_ready()) return NULL;
    u64 kernel_pa = read_cr3() & PA_MASK, root_pa;
    if (!kernel_pa) return NULL;
    kwin_vm *vm = new_block(sizeof(*vm), 1, &root_pa);
    if (!vm) return NULL;
    vm->root_pa = root_pa;
    vm->kernel_pa = kernel_pa;
    vm->pml4 = phys_to_virt(root_pa);
    vm->table_pages = 1;
    if (!inherit_kernel(vm)) {
        kwin_vm_destroy(vm);
        return NULL;
    }
    return vm;
}

static bool valid_range(u64 va, u64 bytes) {
    return va >= KWIN_VM_LOW && va < KWIN_VM_END && bytes <= KWIN_VM_END - va;
}

static u64 index_for(u64 va, unsigned shift) { return (va >> shift) & 511u; }
static u64 leaf_flags(u32 perms) {
    return FLAG_P | FLAG_US | ((perms & KWIN_VM_W) ? FLAG_RW : 0) |
           ((perms & KWIN_VM_X) ? 0 : FLAG_NX);
}

/* Never follow an arbitrary physical address in a non-leaf entry. It must
 * point into this VM's dedicated table frames, not its root, a data page,
 * or another VM. A table frame allocation is always page-aligned. */
static bool valid_table(const kwin_vm *vm, u64 entry) {
    if ((entry & ~(PA_MASK | FLAG_A)) != TABLE_FLAGS) return false;
    u64 pa = entry & PA_MASK;
    for (const struct mapping *m = vm->head; m; m = m->next) {
        u64 first = m->data_pa + m->length;
        if (pa >= first && pa - first < (u64)m->tables * PAGE) return true;
    }
    return false;
}

/* Count one missing child table per distinct virtual prefix. Existing
 * mappings are never overwritten, even if the overlap is on the last page. */
static bool plan(const kwin_vm *vm, u64 start, u64 end, u32 *needed) {
    *needed = 0;
    for (u64 va = start; va < end; va += PAGE) {
        const u64 *table = vm->pml4;
        for (unsigned shift = 39; shift > 12; shift -= 9) {
            u64 entry = table ? table[index_for(va, shift)] : 0;
            if (!entry) {
                if (va == start || (va >> shift) != ((va - PAGE) >> shift)) ++*needed;
                table = NULL;
            } else {
                if (!valid_table(vm, entry)) return false;
                table = phys_to_virt(entry & PA_MASK);
            }
        }
        if (table && table[index_for(va, 12)]) return false;
    }
    return *needed <= KWIN_VM_MAX_TABLES - vm->table_pages;
}

static bool map_owned(kwin_vm *vm, u64 va, u64 bytes, u32 perms,
                      const void *initial, u64 initial_len, bool arena) {
    if (!vm || vm->sealed || vm->ranges >= KWIN_VM_MAX_RANGES ||
        (va & (PAGE - 1)) || !bytes || !valid_range(va, bytes) ||
        initial_len > bytes || (!initial && initial_len) ||
        (arena ? (perms || initial_len) :
                 ((perms & ~ALL_PERMS) || !(perms & KWIN_VM_R) || perms == ALL_PERMS)))
        return false;
    u64 pages = (bytes + PAGE - 1) / PAGE;
    if (pages > KWIN_VM_MAX_PAGES - vm->data_pages) return false;
    u64 end = va + pages * PAGE;
    /* Reserved arena PTEs are absent, but their address space is owned. */
    for (const struct mapping *cur = vm->head; cur; cur = cur->next)
        if (va < cur->va + cur->length && cur->va < end) return false;
    u32 tables;
    if (!plan(vm, va, end, &tables)) return false;
    u64 data_pa;
    size_t meta = sizeof(struct mapping) + (arena ? pages * sizeof(struct live_page) : 0);
    struct mapping *m = new_block(meta, (u32)pages + tables, &data_pa);
    if (!m) return false;
    if (arena) m->arena = (struct live_page *)(m + 1);
    m->va = va;
    m->length = end - va;
    m->data_pa = data_pa;
    m->perms = perms;
    m->tables = tables;
    if (initial_len) memcpy(phys_to_virt(data_pa), initial, initial_len);

    /* Single inactive builder: no reentrant map, no allocation after here.
     * Tables are always private and outside every mapped data span. */
    u64 next_table = data_pa + m->length;
    for (u64 at = va; at < end; at += PAGE) {
        u64 *table = vm->pml4;
        for (unsigned shift = 39; shift > 12; shift -= 9) {
            u64 *entry = &table[index_for(at, shift)];
            if (!*entry) {
                *entry = next_table | TABLE_FLAGS;
                next_table += PAGE;
            }
            table = phys_to_virt(*entry & PA_MASK);
        }
        u64 *slot = &table[index_for(at, 12)];
        if (arena) m->arena[(at - va) / PAGE].slot = slot;
        else *slot = (data_pa + (at - va)) | leaf_flags(perms);
    }
    struct mapping **link = &vm->head;
    while (*link && (*link)->va < va) link = &(*link)->next;
    m->next = *link;
    *link = m;
    vm->data_pages += (u32)pages;
    vm->table_pages += tables;
    ++vm->ranges;
    return true;
}

bool kwin_vm_map(kwin_vm *vm, u64 va, u64 bytes, u32 perms,
                 const void *initial, u64 initial_len) {
    return map_owned(vm, va, bytes, perms, initial, initial_len, false);
}

bool kwin_vm_arena_map(kwin_vm *vm, u64 base, u64 bytes) {
    return !(bytes & (PAGE - 1)) && map_owned(vm, base, bytes, 0, NULL, 0, true);
}

static u32 mapped_perms(const struct mapping *m, u64 page) {
    return m->arena ? m->arena[(page - m->va) / PAGE].access : m->perms;
}

/* A section view may select only backing frames owned by this single VM
 * reservation. Ordinary mappings and arenas never use this indirection. */
static u64 physical(const kwin_vm *vm,const struct mapping *m,u64 va) {
    u64 offset=va-m->va;
    if (m!=vm->sections) return m->data_pa+offset;
    u32 frame=m->arena[offset/PAGE].frame;
    if (frame>=m->length/PAGE) return 0;
    return m->data_pa+frame*PAGE+(offset&(PAGE-1));
}

/* Check both the owned backing range and each effective leaf. Permission
 * checks do not trust a user pointer or assume contiguous virtual mappings
 * are physically adjacent. Hardware A/D bits may change after first entry. */
static bool owned_page(const kwin_vm *vm, const struct mapping *m, u64 va) {
    const u64 *table = vm->pml4;
    for (unsigned shift = 39; shift > 12; shift -= 9) {
        u64 entry = table[index_for(va, shift)];
        if (!valid_table(vm, entry)) return false;
        table = phys_to_virt(entry & PA_MASK);
    }
    const u64 *slot = &table[index_for(va, 12)];
    if (m->arena && slot != m->arena[(va - m->va) / PAGE].slot) return false;
    u32 access = mapped_perms(m, va);
    if (!access) return *slot == 0;
    u64 leaf = *slot & ~(FLAG_A | FLAG_D);
    u64 pa=physical(vm,m,va);
    return pa && leaf==(pa | leaf_flags(access));
}

bool kwin_vm_check(const kwin_vm *vm, u64 va, u64 bytes, u32 perms) {
    if (!vm || !valid_range(va, bytes) || !perms || (perms & ~ALL_PERMS)) return false;
    u64 end = va + (bytes ? bytes : 1);
    const struct mapping *m = vm->head;
    for (u64 page = va & ~(PAGE - 1); page < end; page += PAGE) {
        while (m && m->va + m->length <= page) m = m->next;
        if (!m || m->va > page || (mapped_perms(m, page) & perms) != perms ||
            !owned_page(vm, m, page)) return false;
    }
    return true;
}

/* A checked mutation is legal only on the VM's own private arena.
 * Page-table frames never become arena data. Absent pages have a literal
 * zero PTE, not a physical address with a cleared Present bit. */
bool kwin_vm_arena_set(kwin_vm *vm, u64 base, u32 pages,
                       const u8 *modes, bool clear) {
    u64 bytes = (u64)pages * PAGE;
    if (!vm || !vm->sealed || !modes || !pages || (base & (PAGE - 1)) ||
        !valid_range(base, bytes)) return false;
    u64 cr3 = read_cr3() & PA_MASK;
    if (cr3 != vm->root_pa && cr3 != vm->kernel_pa) return false;
#ifndef KWIN_VM_HOST_TEST
    if (cr3 == vm->root_pa) {
        u64 flags;
        __asm__ volatile ("pushfq; popq %0" : "=r"(flags));
        if (flags & 0x200u) return false; /* only in a masked service gate */
    }
#endif
    struct mapping *m = vm->head;
    while (m && m->va + m->length <= base) m = m->next;
    if (!m || !m->arena || m==vm->sections || m->va > base || base + bytes > m->va + m->length)
        return false;
    for (u32 i = 0; i < pages; ++i) {
        u8 mode = modes[i];
        if ((mode && mode != KWIN_VM_R && mode != (KWIN_VM_R | KWIN_VM_W)) ||
            !owned_page(vm, m, base + i * PAGE)) return false;
    }

    /* No further fallible operations. The trusted permission vector is
     * independent of the owned arena, stable throughout both passes. */
    u64 offset = base - m->va;
    if (clear) memset(phys_to_virt(m->data_pa + offset), 0, bytes);
    for (u32 i = 0; i < pages; ++i) {
        struct live_page *entry = &m->arena[offset / PAGE + i];
        if (entry->access == modes[i]) continue;
        entry->access = modes[i];
        *entry->slot = modes[i] ? (m->data_pa + offset + i * PAGE) | leaf_flags(modes[i]) : 0;
#ifndef KWIN_VM_HOST_TEST
        if (cr3 == vm->root_pa) {
            u64 va = base + i * PAGE;
            __asm__ volatile ("invlpg (%0)" :: "r"(va) : "memory");
        }
#endif
    }
    return true;
}


#define SECPAGES (KWIN_VM_SEC_BYTES / 4096u)
_Static_assert(PAGE==4096 && KWIN_VM_SEC_BYTES%65536u==0,"section granularity");
_Static_assert(KWIN_VM_SEC_END<=KWIN_VM_END,"section user range");
bool kwin_vm_sections_reserve(kwin_vm *vm) {
    if (!vm || vm->sections || !kwin_vm_arena_map(vm,KWIN_VM_SEC_BASE,
                                             KWIN_VM_SEC_END-KWIN_VM_SEC_BASE)) return false;
    struct mapping *m=vm->head;
    while (m && m->va<KWIN_VM_SEC_BASE) m=m->next;
    if (!m || m->va!=KWIN_VM_SEC_BASE || !m->arena ||
        m->length!=KWIN_VM_SEC_END-KWIN_VM_SEC_BASE) return false;
    vm->sections=m;
    return true;
}

/* Only the single masked service gate or the owning kernel CR3 may change
 * a view. No partially validated table edits, no user-selected host frames. */
static bool section_owner(const kwin_vm *vm) {
    if (!vm || !vm->sealed || !vm->sections) return false;
    u64 cr3=read_cr3() & PA_MASK;
    if (cr3!=vm->root_pa && cr3!=vm->kernel_pa) return false;
#ifndef KWIN_VM_HOST_TEST
    if (cr3==vm->root_pa) {
        u64 flags;
        __asm__ volatile ("pushfq; popq %0" : "=r"(flags));
        if (flags & 0x200u) return false;
    }
#endif
    return true;
}
static void section_flush(const kwin_vm *vm,u32 index) {
#ifndef KWIN_VM_HOST_TEST
    if ((read_cr3()&PA_MASK)==vm->root_pa) {
        u64 va=KWIN_VM_SEC_BASE+index*PAGE;
        __asm__ volatile ("invlpg (%0)" :: "r"(va) : "memory");
    }
#else
    (void)vm; (void)index;
#endif
}
bool kwin_vm_section_init(kwin_vm *vm,u32 section,u32 pages,bool writable) {
    if (!section_owner(vm) || section>=KWIN_VM_SEC_COUNT || !pages || pages>SECPAGES)
        return false;
    struct mapping *m=vm->sections;
    for (u32 j=0;j<KWIN_VM_SEC_COUNT*SECPAGES;++j) {
        if (!owned_page(vm,m,m->va+j*PAGE)) return false;
        if (m->arena[j].access && m->arena[j].frame/SECPAGES==section) return false;
    }
    memset(phys_to_virt(m->data_pa+section*KWIN_VM_SEC_BYTES),0,KWIN_VM_SEC_BYTES);
    vm->section[section].pages=pages;
    vm->section[section].writable=writable;
    return true;
}
bool kwin_vm_section_bind(kwin_vm *vm,u32 view,u32 section,u32 offset,u32 pages,u32 perms) {
    if (!section_owner(vm) || view>=KWIN_VM_SEC_COUNT || section>=KWIN_VM_SEC_COUNT ||
        !pages || pages>SECPAGES || (offset&65535u) || offset>=KWIN_VM_SEC_BYTES ||
        (perms!=KWIN_VM_R && perms!=(KWIN_VM_R|KWIN_VM_W)) ||
        ((perms&KWIN_VM_W) && !vm->section[section].writable) ||
        offset/PAGE+pages>vm->section[section].pages) return false;
    struct mapping *m=vm->sections;
    const u32 at=view*SECPAGES, first=section*SECPAGES+offset/4096u;
    for (u32 j=at;j<at+SECPAGES;++j)
        if (m->arena[j].access || !owned_page(vm,m,m->va+j*PAGE)) return false;
    for (u32 i=0;i<pages;++i) {
        struct live_page *entry=m->arena+at+i;
        entry->frame=first+i;
        entry->access=(u8)perms;
        *entry->slot=(m->data_pa+entry->frame*PAGE)|leaf_flags(perms);
        section_flush(vm,at+i);
    }
    return true;
}
bool kwin_vm_section_unbind(kwin_vm *vm,u32 view) {
    if (!section_owner(vm) || view>=KWIN_VM_SEC_COUNT) return false;
    struct mapping *m=vm->sections;
    u32 at=view*SECPAGES;
    if (!m->arena[at].access) return false;
    for (u32 i=at;i<at+SECPAGES;++i)
        if (!owned_page(vm,m,m->va+i*PAGE)) return false;
    for (u32 i=at;i<at+SECPAGES;++i) {
        struct live_page *entry=m->arena+i;
        if (!entry->access) continue;
        *entry->slot=0;
        entry->access=0;
        entry->frame=0;
        section_flush(vm,i);
    }
    return true;
}
#undef SECPAGES

bool kwin_vm_query(const kwin_vm *vm, u64 addr, struct kwin_vm_view *view) {
    if (!vm || !view || !vm->sealed || addr >= KWIN_VM_END) return false;
    u64 start = addr & ~(PAGE - 1);
    const struct mapping *m = vm->head;
    while (m && m->va + m->length <= start) m = m->next;
    if (!m || m->va > start) {
        *view = (struct kwin_vm_view){.base=start, .limit=m ? m->va : KWIN_VM_END};
        return true;
    }
    u32 access = mapped_perms(m, start);
    u64 end = start, limit=m->va+m->length, allocation=m->va;
    bool section=(m==vm->sections);
    if (section) {
        u64 slot=m->va+((start-m->va)/KWIN_VM_SEC_BYTES)*KWIN_VM_SEC_BYTES;
        if (access) limit=slot+KWIN_VM_SEC_BYTES;
        allocation=access?slot:0;
    }
    while (end < limit && mapped_perms(m, end) == access) {
        if (!owned_page(vm, m, end)) return false;
        end += PAGE;
    }
    *view = (struct kwin_vm_view){ .base=start, .limit=end, .allocation=allocation,
                                   .access=access, .arena=m->arena && !section,
                                   .section=section && access };
    return true;
}


static bool shares(u64 a,u64 na,u64 b,u64 nb) {
    return a<=b?b-a<na:a-b<nb;
}
bool kwin_vm_overlap(const kwin_vm *vm,u64 a,u64 na,u64 b,u64 nb) {
    if (!na || !nb) return false;
    if (!vm || !valid_range(a,na) || !valid_range(b,nb)) return true;
    if (shares(a,na,b,nb)) return true;
    const struct mapping *m=vm->sections;
    if (!m || !shares(a,na,m->va,m->length) || !shares(b,nb,m->va,m->length)) return false;
    /* All other mappings have private disjoint frames. Clamp the two ranges
     * to the one alias-capable reservation, then compare exact page slices.
     * Each comparison is bounded even when the caller supplied a huge span. */
    u64 enda=MIN(a+na,KWIN_VM_SEC_END),endb=MIN(b+nb,KWIN_VM_SEC_END);
    if (a<m->va) a=m->va;
    if (b<m->va) b=m->va;
    if (!kwin_vm_check(vm,a,enda-a,KWIN_VM_R) ||
        !kwin_vm_check(vm,b,endb-b,KWIN_VM_R)) return true;
    while (a<enda) {
        u64 alen=MIN(enda-a,PAGE-(a&(PAGE-1)));
        u64 pa=physical(vm,m,a);
        for (u64 y=b;y<endb;) {
            u64 blen=MIN(endb-y,PAGE-(y&(PAGE-1)));
            if (shares(pa,alen,physical(vm,m,y),blen)) return true;
            y+=blen;
        }
        a+=alen;
    }
    return false;
}

static void copy_checked(const kwin_vm *vm, u64 va, void *buf, u64 bytes, bool write) {
    const struct mapping *m = vm->head;
    u8 *buffer = buf;
    while (bytes) {
        while (m->va + m->length <= va) m = m->next;
        u64 offset = va - m->va;
        u64 n = MIN(bytes, m->length - offset);
        if (m==vm->sections) n=MIN(n,PAGE-(offset&(PAGE-1)));
        void *owned = phys_to_virt(physical(vm,m,va));
        if (write) memcpy(owned, buffer, n);
        else memcpy(buffer, owned, n);
        bytes -= n;
        va += n;
        buffer += n;
    }
}

bool kwin_vm_read(const kwin_vm *vm, void *dst, u64 va, u64 bytes) {
    if ((!dst && bytes) || !kwin_vm_check(vm, va, bytes, KWIN_VM_R)) return false;
    copy_checked(vm, va, dst, bytes, false);
    return true;
}

bool kwin_vm_write(kwin_vm *vm, u64 va, const void *src, u64 bytes) {
    if ((!src && bytes) || !kwin_vm_check(vm, va, bytes, KWIN_VM_W)) return false;
    copy_checked(vm, va, (void *)src, bytes, true);
    return true;
}

bool kwin_vm_seal(kwin_vm *vm) {
    if (!vm || vm->sealed || !vm->head || !platform_ready() || !inherit_kernel(vm)) return false;
    for (const struct mapping *m = vm->head; m; m = m->next) {
        if (!m->arena) {
            if (!kwin_vm_check(vm, m->va, m->length, m->perms)) return false;
        } else {
            for (u64 page = m->va; page < m->va + m->length; page += PAGE)
                if (mapped_perms(m, page) || !owned_page(vm, m, page)) return false;
        }
    }
    vm->sealed = true;
    return true;
}

u64 kwin_vm_cr3(const kwin_vm *vm) {
    return vm && vm->sealed ? vm->root_pa : 0;
}

void kwin_vm_destroy(kwin_vm *vm) {
    if (!vm) return;
    if ((read_cr3() & PA_MASK) == vm->root_pa) {
        klog("kwin: refusing to free the active address space");
        return;
    }
    while (vm->head) {
        struct mapping *m = vm->head;
        vm->head = m->next;
        memset(phys_to_virt(m->data_pa), 0, m->length + (u64)m->tables * PAGE);
        kfree(m);
    }
    memset(vm->pml4, 0, PAGE);
    kfree(vm);
}

bool kwin_vm_code_locked(const kwin_vm *vm) {
    if (!vm || !vm->sealed || !vm->head || !nx_supported() || !(read_efer()&EFER_NXE))
        return false;
    const u64 current=read_cr3()&PA_MASK;
    if (current!=vm->root_pa && current!=vm->kernel_pa) return false;
    /* map_owned rejects all additions after seal. arena_set and section_bind
     * only accept absent/R/RW. Check the actual leaves, not a PEB flag or a
     * boolean copied from an API request. No kernel mappings are exported. */
    for (const struct mapping *m=vm->head;m;m=m->next) {
        for (u64 page=m->va;page<m->va+m->length;page+=PAGE) {
            const u32 access=mapped_perms(m,page);
            if ((access&KWIN_VM_X) && (m->arena || access!=(KWIN_VM_R|KWIN_VM_X)))
                return false;
            if (!owned_page(vm,m,page)) return false;
        }
    }
    return true;
}
