/* A bounded anonymous Win64 memory model. There is no host handle, no
 * executable allocator and no guest-to-kernel pointer conversion. All
 * control metadata remains outside guest mappings. */
#include "kwin_memory.h"

#define MEM_ID(name,id) M_##name = id,
enum memory_id { KWIN_MEMORY_APIS(MEM_ID) };
#undef MEM_ID

#define PG KWIN_VM_PAGE_SIZE
#define GRAN UINT64_C(65536)
#define NPAGES (KWIN_MEMORY_BYTES / PG)
#define REGION_END (KWIN_MEMORY_VA + KWIN_MEMORY_BYTES)
#define RW (KWIN_VM_R | KWIN_VM_W)
#define HEAP_PREFIX 65536u
#define HEAP_CAP (KWIN_HEAP_BYTES - HEAP_PREFIX)
#define HEAP_END (KWIN_HEAP_VA + KWIN_HEAP_BYTES)
#define MISSING UINT32_MAX

_Static_assert(NPAGES < UINT16_MAX, "allocation id must fit");
_Static_assert(!(KWIN_MEMORY_VA % GRAN) && !(KWIN_HEAP_VA % GRAN), "allocation alignment");
_Static_assert(REGION_END <= KWIN_HEAP_VA && HEAP_END < KWIN_VM_END, "private data spans");
enum {
    NO_ACCESS = 1, READ_ONLY = 2, READ_WRITE = 4, EXECUTE_READ = 0x20,
    COMMIT = 0x1000, RESERVE = 0x2000, DECOMMIT = 0x4000, RELEASE = 0x8000,
    FREE = 0x10000, PRIVATE = 0x20000, MAPPED = 0x40000, IMAGE = 0x1000000,
    NO_SERIALIZE = 1, ZERO_MEMORY = 8, IN_PLACE = 0x10,
    INVALID_HANDLE = 6, NO_MEMORY = 8, BAD_ARGUMENT = 87, BAD_ADDRESS = 487,
    ACCESS_ERROR = 998
};
struct heap {
    u64 token;                   /* opaque guest identity; never dereferenced */
    u32 cap, used;
};
struct block { u32 at, requested, owner; };
struct kwin_memory {
    struct kwin_process *process;
    kwin_vm *vm;
    u32 image_size;
    /* owner: first page plus one, or 0 = free. protect: 0 = reserved
     * but not committed. PAGE_NOACCESS is committed, with a zero PTE. */
    u16 owner[NPAGES];
    u8 protect[NPAGES], initial[NPAGES], modes[NPAGES];
    struct heap heaps[KWIN_HEAP_COUNT];
    struct block blocks[KWIN_HEAP_BLOCKS];  /* sorted, nonoverlapping extents */
    u32 block_count, next_id;
    bool harden,corrupt;
};

static bool api_error(struct kwin_memory *m, struct regs *r, u32 error) {
    r->rax = 0;
    return kwin_process_write_error(m->process, error);
}
static bool returns(struct regs *r, u64 value) { r->rax = value; return true; }
static bool intersects(u64 a, u64 n, u64 b, u64 m) {
    return a < b + m && b < a + n; /* only validated ranges */
}
static u64 align_up(u64 size) { return (size + PG - 1) & ~(PG - 1); }
static bool supported(u32 p) { return p == NO_ACCESS || p == READ_ONLY || p == READ_WRITE; }
static u8 access_for(u32 p) {
    return p == READ_WRITE ? RW : p == READ_ONLY ? KWIN_VM_R : 0;
}

struct kwin_memory *kwin_memory_open(struct kwin_process *p, u32 image_size) {
    if (!p || !p->vm || !p->snapshot || !image_size || kwin_vm_cr3(p->vm) ||
        p->image_base >= KWIN_VM_END || image_size > KWIN_VM_END - p->image_base ||
        intersects(p->image_base, image_size, KWIN_MEMORY_VA, KWIN_MEMORY_BYTES) ||
        intersects(p->image_base, image_size, KWIN_HEAP_VA, KWIN_HEAP_BYTES) ||
        intersects(p->stack_limit - PG, PG, KWIN_MEMORY_VA, KWIN_MEMORY_BYTES) ||
        intersects(p->stack_limit - PG, PG, KWIN_HEAP_VA, KWIN_HEAP_BYTES)) return NULL;
    struct kwin_memory *m = kmalloc_try(sizeof *m);
    if (!m) return NULL;
    memset(m, 0, sizeof *m);
    m->process = p;
    m->vm = p->vm;
    m->image_size = image_size;
    m->heaps[0] = (struct heap){ KWIN_HEAP_VA, HEAP_CAP, 0 };
    m->next_id = 1;
    if (!kwin_vm_arena_map(p->vm, KWIN_MEMORY_VA, KWIN_MEMORY_BYTES) ||
        !kwin_vm_map(p->vm, KWIN_HEAP_VA, KWIN_HEAP_BYTES, RW, NULL, 0) ||
        !kwin_vm_write(p->vm, p->layout.peb + 0x30, &m->heaps[0].token, 8)) {
        kwin_memory_close(m);
        return NULL;
    }
    return m;
}
void kwin_memory_close(struct kwin_memory *m) {
    if (!m) return;
    memset(m, 0, sizeof *m);
    kfree(m);
}

struct span { u32 begin, end; }; /* exclusive end in arena-relative pages */
static u64 va_for(u32 i) { return KWIN_MEMORY_VA + (u64)i * PG; }
static bool span_for(u64 addr, u64 size, bool reserve, struct span *s) {
    if (!size || addr < KWIN_MEMORY_VA || addr >= REGION_END || size > REGION_END - addr)
        return false;
    u64 start = addr & ~((reserve ? GRAN : PG) - 1);
    s->begin = (u32)((start - KWIN_MEMORY_VA) / PG);
    s->end = (u32)((align_up(addr + size) - KWIN_MEMORY_VA) / PG);
    return true;
}
static bool has_owner(const struct kwin_memory *m, struct span s, u16 owner) {
    for (u32 i = s.begin; i < s.end; ++i)
        if (m->owner[i] != owner) return false;
    return true;
}
static bool find_space(const struct kwin_memory *m, u64 size, struct span *s) {
    if (!size || size > KWIN_MEMORY_BYTES) return false;
    u32 pages = (u32)(align_up(size) / PG);
    for (u32 i = 0; i + pages <= NPAGES; i += (u32)(GRAN / PG)) {
        *s = (struct span){i, i + pages};
        if (has_owner(m, *s, 0)) return true;
    }
    return false;
}
static bool apply(struct kwin_memory *m, struct span s, bool clear) {
    return kwin_vm_arena_set(m->vm, va_for(s.begin), s.end - s.begin,
                             m->modes + s.begin, clear);
}

static bool allocate_virtual(struct kwin_memory *m, struct regs *r) {
    const u64 requested = r->rcx, size = r->rdx;
    const u32 flags = (u32)r->r8, perm = (u32)r->r9;
    if (!size || !flags || (flags & ~(u32)(COMMIT | RESERVE)) || !supported(perm))
        return api_error(m, r, BAD_ARGUMENT);
    /* Windows accepts MEM_COMMIT with NULL as a reserve+commit request. */
    bool reserve = !requested || (flags & RESERVE);
    struct span s;
    if (!requested) {
        if (!find_space(m, size, &s)) return api_error(m, r, NO_MEMORY);
    } else if (!span_for(requested, size, reserve, &s)) {
        return api_error(m, r, BAD_ADDRESS);
    }
    u16 id = m->owner[s.begin];
    if ((reserve ? id != 0 : id == 0) || !has_owner(m, s, id))
        return api_error(m, r, BAD_ADDRESS);
    if (flags & COMMIT) {
        /* Recommitting a live page is not a data-reset operation. Keep
         * its original protection; VirtualProtect performs changes. */
        for (u32 i = s.begin; i < s.end; ++i)
            m->modes[i] = access_for(m->protect[i] ? m->protect[i] : perm);
        if (!apply(m, s, false)) return false;
    }
    for (u32 i = s.begin; i < s.end; ++i) {
        if (reserve) {
            m->owner[i] = (u16)(s.begin + 1);
            m->initial[i] = (u8)perm;
        }
        if ((flags & COMMIT) && !m->protect[i]) m->protect[i] = (u8)perm;
    }
    return returns(r, va_for(s.begin));
}

static bool free_virtual(struct kwin_memory *m, struct regs *r) {
    const u64 addr = r->rcx, size = r->rdx;
    const u32 flags = (u32)r->r8;
    if ((flags != RELEASE && flags != DECOMMIT) || (flags == RELEASE && size))
        return api_error(m, r, BAD_ARGUMENT);
    struct span s;
    if (!span_for(addr, size ? size : 1, false, &s))
        return api_error(m, r, BAD_ADDRESS);
    u16 id = m->owner[s.begin];
    if (!id) return api_error(m, r, BAD_ADDRESS);
    if (!size) {
        if (addr != va_for((u32)id - 1)) return api_error(m, r, BAD_ADDRESS);
        while (s.end < NPAGES && m->owner[s.end] == id) ++s.end;
    }
    if (!has_owner(m, s, id)) return api_error(m, r, BAD_ADDRESS);
    for (u32 i = s.begin; i < s.end; ++i) m->modes[i] = 0;
    if (!apply(m, s, true)) return false;
    for (u32 i = s.begin; i < s.end; ++i) {
        m->protect[i] = 0;
        if (flags == RELEASE) { m->owner[i] = 0; m->initial[i] = 0; }
    }
    return returns(r, 1);
}

static bool protect_virtual(struct kwin_memory *m, struct regs *r) {
    u32 perm = (u32)r->r8;
    struct span s;
    if (!supported(perm) || !r->rdx) return api_error(m, r, BAD_ARGUMENT);
    if (!span_for(r->rcx, r->rdx, false, &s) || !m->owner[s.begin] ||
        !has_owner(m, s, m->owner[s.begin])) return api_error(m, r, BAD_ADDRESS);
    for (u32 i = s.begin; i < s.end; ++i) {
        if (!m->protect[i]) return api_error(m, r, BAD_ADDRESS);
        m->modes[i] = access_for(perm);
    }
    if (!kwin_vm_check(m->vm, r->r9, 4, KWIN_VM_W))
        return api_error(m, r, ACCESS_ERROR);
    /* May alias the target itself. Write the old protection while the
     * original permissions still apply, after all argument validation. */
    const u32 previous = m->protect[s.begin];
    if (!kwin_vm_write(m->vm, r->r9, &previous, sizeof previous) ||
        !apply(m, s, false)) return false;
    for (u32 i = s.begin; i < s.end; ++i) m->protect[i] = (u8)perm;
    return returns(r, 1);
}

_Static_assert(sizeof(struct kwin_memory_basic) == 48 &&
               offsetof(struct kwin_memory_basic, region) == 24, "Win64 MEMORY_BASIC_INFORMATION");
/* The startup packer retains a private, immutable LDR byte image. Read
 * only checked record fields, never a guest-written list or pointer. */
static bool image_at(const struct kwin_memory *m,u64 addr,u64 *image) {
    enum { HEADER=0x58, ENTRY=0x120 };
    const struct kwin_process *p=m->process;
    const struct kwin_startup_layout *l=&p->layout;
    *image=0;
    if (addr>=p->image_base && addr-p->image_base<m->image_size) {
        *image=p->image_base;
        return true;
    }
    if (l->module_count<2) return true;
    if (l->module_count>KWIN_STARTUP_MAX_MODULES || !p->snapshot ||
        l->ldr<l->teb || l->bytes>KWIN_STARTUP_MAX_BYTES ||
        l->ldr-l->teb>l->bytes || HEADER+ENTRY*l->module_count>l->bytes-(l->ldr-l->teb))
        return false;
    const u8 *record=p->snapshot+(l->ldr-l->teb)+HEADER+ENTRY;
    for (u32 j=1;j<l->module_count;++j,record+=ENTRY) {
        u64 base;
        u32 bytes;
        memcpy(&base,record+0x30,sizeof base);
        memcpy(&bytes,record+0x40,sizeof bytes);
        if (addr>=base && addr-base<bytes) {
            if (!kwin_vm_check(m->vm,base,1,KWIN_VM_R) ||
                kwin_vm_check(m->vm,base,1,KWIN_VM_W)) return false;
            *image=base;
            break;
        }
    }
    return true;
}
bool kwin_memory_query_basic(const struct kwin_memory *m,u64 addr,
                             struct kwin_memory_basic *out) {
    if (!m || !out || !m->vm || !m->process || m->vm!=m->process->vm ||
        !kwin_vm_cr3(m->vm) || addr>=KWIN_VM_END) return false;
    struct kwin_vm_view v;
    if (!kwin_vm_query(m->vm, addr, &v)) return false;
    struct kwin_memory_basic info = {
        .base = v.base, .allocation = v.allocation, .region = v.limit - v.base,
        .state = FREE, .protect = NO_ACCESS,
    };
    if (v.arena) {
        if (v.allocation != KWIN_MEMORY_VA || v.base < KWIN_MEMORY_VA ||
            v.base >= REGION_END) return false;
        u32 first = (u32)((v.base - KWIN_MEMORY_VA) / PG), last = first + 1;
        u16 id = m->owner[first];
        while (last < NPAGES && m->owner[last] == id &&
               m->protect[last] == m->protect[first]) ++last;
        if (va_for(last) > v.limit || access_for(m->protect[first]) != v.access) return false;
        info.allocation = id ? va_for((u32)id - 1) : 0;
        info.region = va_for(last) - v.base;
        if (id) {
            info.initial = m->initial[first];
            info.state = m->protect[first] ? COMMIT : RESERVE;
            info.protect = m->protect[first];
            info.type = PRIVATE;
        }
    } else if (v.allocation) {
        info.state = COMMIT;
        info.type = v.section ? MAPPED : PRIVATE;
        info.initial = info.protect = (v.access & KWIN_VM_X) ? EXECUTE_READ :
                                      (v.access & KWIN_VM_W) ? READ_WRITE : READ_ONLY;
        u64 image;
        if (!v.section && !image_at(m,v.base,&image)) return false;
        if (!v.section && image) {
            info.allocation = image;
            info.type = IMAGE;
        }
    }
    *out=info;
    return true;
}
static bool query_virtual(struct kwin_memory *m, struct regs *r) {
    struct kwin_memory_basic info;
    if (r->r8<sizeof info || r->rcx>=KWIN_VM_END)
        return api_error(m,r,BAD_ARGUMENT);
    if (!kwin_memory_query_basic(m,r->rcx,&info)) return false;
    if (!kwin_vm_write(m->vm, r->rdx, &info, sizeof(info)))
        return api_error(m, r, ACCESS_ERROR);
    return returns(r, sizeof(info));
}

/* Guest heap bookkeeping stays out of the memory pages the app can write.
 * All heaps share a bounded arena and use distinct, never reused opaque
 * tokens. A block always occupies a unique 16-byte aligned interval, even
 * for a zero-byte request. Gaps are implicit; freeing coalesces them. */
static u32 rounded(u32 n) { return n ? (n + 15u) & ~15u : 16u; }
static u32 heap_id(const struct kwin_memory *m, u64 token) {
    if (token) for (u32 i = 0; i < KWIN_HEAP_COUNT; ++i)
        if (m->heaps[i].token == token) return i;
    return MISSING;
}
static u32 block_id(const struct kwin_memory *m, u32 owner, u64 va) {
    if (va < KWIN_HEAP_VA + HEAP_PREFIX || va >= HEAP_END || (va & 15u)) return MISSING;
    for (u32 i = 0; i < m->block_count; ++i)
        if (m->blocks[i].owner == owner && KWIN_HEAP_VA + m->blocks[i].at == va)
            return i;
    return MISSING;
}
static u32 find_gap(const struct kwin_memory *m, u32 need) {
    u32 start = HEAP_PREFIX;
    for (u32 i = 0; i < m->block_count; ++i) {
        const struct block *b = &m->blocks[i];
        if (b->at - start >= need) return start;
        start = b->at + rounded(b->requested);
    }
    return KWIN_HEAP_BYTES - start >= need ? start : MISSING;
}
static void insert_block(struct kwin_memory *m, struct block b) {
    u32 i = m->block_count++;
    while (i && m->blocks[i - 1].at > b.at) { m->blocks[i] = m->blocks[i - 1]; --i; }
    m->blocks[i] = b;
    m->heaps[b.owner].used += rounded(b.requested);
}
static void remove_block(struct kwin_memory *m, u32 i) {
    struct block b = m->blocks[i];
    m->heaps[b.owner].used -= rounded(b.requested);
    --m->block_count;
    for (; i < m->block_count; ++i) m->blocks[i] = m->blocks[i + 1];
    m->blocks[m->block_count] = (struct block){0};
}

static bool zero_guest(kwin_vm *vm, u64 va, u32 len) {
    static const u8 zeros[4096] = {0};
    while (len) {
        u32 n = MIN(len, (u32)sizeof(zeros));
        if (!kwin_vm_write(vm, va, zeros, n)) return false;
        va += n;
        len -= n;
    }
    return true;
}
static bool copy_guest(kwin_vm *vm, u64 to, u64 from, u32 len) {
    /* Only disjoint owned heap allocations. No untrusted address is
     * used as a kernel pointer, even for an in-process copy. */
    u8 data[2048];
    while (len) {
        u32 n = MIN(len, (u32)sizeof(data));
        if (!kwin_vm_read(vm, data, from, n) || !kwin_vm_write(vm, to, data, n)) return false;
        to += n;
        from += n;
        len -= n;
    }
    return true;
}
static bool enumerate_heaps(struct kwin_memory *m, struct regs *r) {
    u64 handles[KWIN_HEAP_COUNT];
    u32 count = 0;
    for (u32 i = 0; i < KWIN_HEAP_COUNT; ++i)
        if (m->heaps[i].token) handles[count++] = m->heaps[i].token;
    if ((u32)r->rcx >= count && !kwin_vm_write(m->vm, r->rdx, handles, 8 * count))
        return api_error(m, r, ACCESS_ERROR);
    return returns(r, count);
}
static bool create_heap(struct kwin_memory *m, struct regs *r) {
    if (((u32)r->rcx & ~(u32)NO_SERIALIZE) || (r->r8 && r->rdx > r->r8))
        return api_error(m, r, BAD_ARGUMENT);
    if (r->r8 > HEAP_CAP || r->rdx > HEAP_CAP || m->next_id >= HEAP_PREFIX / 16)
        return api_error(m, r, NO_MEMORY);
    for (u32 i = 1; i < KWIN_HEAP_COUNT; ++i) {
        if (m->heaps[i].token) continue;
        u64 token = KWIN_HEAP_VA + 16 * m->next_id++;
        m->heaps[i] = (struct heap){ token, r->r8 ? (u32)align_up(r->r8) : HEAP_CAP, 0 };
        return returns(r, token);
    }
    return api_error(m, r, NO_MEMORY);
}
static bool destroy_heap(struct kwin_memory *m, struct regs *r) {
    u32 owner = heap_id(m, r->rcx);
    if (!owner || owner == MISSING) return api_error(m, r, INVALID_HANDLE);
    /* Compact in one pass so a populated heap cannot cause quadratic
     * array movement while the service gate has interrupts masked. */
    u32 out = 0;
    for (u32 i = 0; i < m->block_count; ++i) {
        struct block b = m->blocks[i];
        if (b.owner != owner) m->blocks[out++] = b;
        else if (!zero_guest(m->vm, KWIN_HEAP_VA + b.at, rounded(b.requested))) return false;
    }
    memset(m->blocks + out, 0, (m->block_count - out) * sizeof(*m->blocks));
    m->block_count = out;
    m->heaps[owner] = (struct heap){0};
    return returns(r, 1);
}
static bool heap_valid(const struct kwin_memory *m, u32 owner) {
    u32 next = HEAP_PREFIX, total = 0;
    if (owner == MISSING || m->block_count > KWIN_HEAP_BLOCKS) return false;
    for (u32 i = 0; i < m->block_count; ++i) {
        const struct block *b = &m->blocks[i];
        if (b->owner >= KWIN_HEAP_COUNT || !m->heaps[b->owner].token ||
            (b->at & 15u) || b->at < next || b->at >= KWIN_HEAP_BYTES ||
            b->requested > HEAP_CAP || rounded(b->requested) > KWIN_HEAP_BYTES - b->at)
            return false;
        next = b->at + rounded(b->requested);
        if (b->owner == owner) total += rounded(b->requested);
    }
    return total == m->heaps[owner].used && total <= m->heaps[owner].cap;
}
static bool allocate_heap(struct kwin_memory *m, struct regs *r, bool resize) {
    const u32 owner = heap_id(m, r->rcx);
    const u32 flags = (u32)r->rdx;
    const u64 requested = resize ? r->r9 : r->r8;
    const u32 allowed = NO_SERIALIZE | ZERO_MEMORY | (resize ? IN_PLACE : 0);
    /* HeapAlloc and HeapReAlloc don't set a last-error value on failure.
     * Unsupported exception flags fail rather than pretending to raise. */
    if (owner == MISSING || requested > HEAP_CAP || (flags & ~allowed))
        return returns(r, 0);
    struct heap *h = &m->heaps[owner];
    const u32 bytes = (u32)requested, need = rounded(bytes);
    u32 old_id = MISSING;
    struct block old = {0};
    if (resize) {
        old_id = block_id(m, owner, r->r8);
        if (old_id == MISSING) return returns(r, 0);
        old = m->blocks[old_id];
    }
    const u32 previous = resize ? rounded(old.requested) : 0;
    if (need > h->cap - h->used + previous) return returns(r, 0);
    if (resize) {
        u32 end = old_id + 1 < m->block_count ? m->blocks[old_id + 1].at : KWIN_HEAP_BYTES;
        if (need <= end - old.at) {
            /* Clear growth, including the slack of the previous block.
             * Clear also on shrink so reuse never observes discarded data. */
            u32 begin = MIN(old.requested, bytes);
            if (!zero_guest(m->vm, r->r8 + begin, MAX(need, previous) - begin)) return false;
            m->blocks[old_id].requested = bytes;
            h->used = h->used - previous + need;
            return returns(r, r->r8);
        }
        if (flags & IN_PLACE) return returns(r, 0);
    } else if (m->block_count == KWIN_HEAP_BLOCKS) return returns(r, 0);
    const u32 at = find_gap(m, need);
    if (at == MISSING) return returns(r, 0);
    const u64 address = KWIN_HEAP_VA + at;
    if (!zero_guest(m->vm, address, need)) return false;
    if (resize) {
        if (!copy_guest(m->vm, address, r->r8, MIN(old.requested, bytes)) ||
            !zero_guest(m->vm, r->r8, previous)) return false;
        remove_block(m, old_id);
    }
    insert_block(m, (struct block){at, bytes, owner});
    return returns(r, address);
}
static bool existing_block(struct kwin_memory *m, struct regs *r) {
    const u32 owner = heap_id(m, r->rcx);
    const u32 i = block_id(m, owner, r->r8);
    bool flags = !((u32)r->rdx & ~(u32)NO_SERIALIZE);
    if (r->rax == M_HeapSize)
        return returns(r, flags && i != MISSING ? m->blocks[i].requested : UINT64_MAX);
    if (r->rax == M_HeapValidate)
        return returns(r, flags && (!r->r8 || i != MISSING) && heap_valid(m, owner));
    if (!flags || i == MISSING) return api_error(m, r, owner == MISSING ? INVALID_HANDLE : BAD_ARGUMENT);
    if (!zero_guest(m->vm, r->r8, rounded(m->blocks[i].requested))) return false;
    remove_block(m, i);
    return returns(r, 1);
}
static bool dispatch_memory(struct kwin_memory *m, struct regs *r) {
    if (!m || !r || !m->vm || !m->process || m->process->vm != m->vm || !kwin_vm_cr3(m->vm))
        return false;
    switch (r->rax) {
    case M_GetProcessHeap: return returns(r, m->heaps[0].token);
    case M_GetProcessHeaps: return enumerate_heaps(m, r);
    case M_HeapCreate: return create_heap(m, r);
    case M_HeapDestroy: return destroy_heap(m, r);
    case M_HeapAlloc: return allocate_heap(m, r, false);
    case M_HeapReAlloc: return allocate_heap(m, r, true);
    case M_HeapFree: case M_HeapSize: case M_HeapValidate: return existing_block(m, r);
    case M_VirtualAlloc: return allocate_virtual(m, r);
    case M_VirtualFree: return free_virtual(m, r);
    case M_VirtualProtect: return protect_virtual(m, r);
    case M_VirtualQuery: return query_virtual(m, r);
    default: return false;
    }
}

bool kwin_memory_owned_by(const struct kwin_memory *m,const struct kwin_process *p) {
    return m && p && p->vm && m->process==p && m->vm==p->vm;
}

/* Validate the sorted ownership metadata in one bounded pass. Heap bytes
 * are always guest data, never read back as allocator control records. */
static bool metadata_valid(const struct kwin_memory *m) {
    if (m->block_count>KWIN_HEAP_BLOCKS || !m->next_id || m->next_id>HEAP_PREFIX/16 ||
        m->heaps[0].token!=KWIN_HEAP_VA || m->heaps[0].cap!=HEAP_CAP) return false;
    u32 totals[KWIN_HEAP_COUNT]={0},next=HEAP_PREFIX;
    for (u32 i=0;i<m->block_count;++i) {
        const struct block *b=m->blocks+i;
        if (b->owner>=KWIN_HEAP_COUNT || !m->heaps[b->owner].token ||
            (b->at&15u) || b->at<next || b->at>=KWIN_HEAP_BYTES ||
            b->requested>HEAP_CAP || rounded(b->requested)>KWIN_HEAP_BYTES-b->at)
            return false;
        const u32 extent=rounded(b->requested);
        totals[b->owner]+=extent;
        next=b->at+extent;
    }
    for (u32 i=0;i<KWIN_HEAP_COUNT;++i) {
        const struct heap *h=m->heaps+i;
        if (totals[i]!=h->used || h->used>h->cap || h->cap>HEAP_CAP) return false;
        if (!h->token) { if (h->cap) return false; continue; }
        if (!h->cap || (h->cap&(PG-1)) || (h->token&15u) ||
            h->token<KWIN_HEAP_VA || h->token>=KWIN_HEAP_VA+16u*m->next_id) return false;
        for (u32 k=0;k<i;++k) if (m->heaps[k].token==h->token) return false;
    }
    return true;
}
bool kwin_memory_heap_harden(struct kwin_memory *m,const struct kwin_process *p) {
    if (!kwin_memory_owned_by(m,p) || !kwin_process_ready(p) || m->corrupt) return false;
    if (!metadata_valid(m)) { m->corrupt=true; return false; }
    m->harden=true;
    return true;
}
bool kwin_memory_heap_failed(const struct kwin_memory *m) {
    return m && m->corrupt;
}
bool kwin_memory_call(struct kwin_memory *m,struct regs *r) {
    if (!m || !r || !m->vm || !m->process || m->process->vm!=m->vm ||
        !kwin_vm_cr3(m->vm) || m->corrupt) return false;
    if (!m->harden || r->rax<M_GetProcessHeap || r->rax>M_HeapValidate)
        return dispatch_memory(m,r);
    if (!metadata_valid(m)) { m->corrupt=true; return false; }
    /* A double free, interior pointer or cross-heap release of private heap
     * storage is corruption. Exhaustion and unsupported flags stay ordinary
     * failures. HeapValidate remains a non-destructive probe. */
    if ((r->rax==M_HeapFree || r->rax==M_HeapReAlloc) &&
        r->r8>=KWIN_HEAP_VA+HEAP_PREFIX && r->r8<HEAP_END) {
        const u32 owner=heap_id(m,r->rcx);
        if (owner!=MISSING && block_id(m,owner,r->r8)==MISSING) {
            m->corrupt=true;
            return false;
        }
    }
    const bool ok=dispatch_memory(m,r);
    if (!metadata_valid(m)) { m->corrupt=true; return false; }
    return ok;
}
