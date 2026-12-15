/* Explicit static PE TLS installation. No user pointer is followed natively,
 * nor do callbacks ever execute here. The ordinary PE start gate still rejects
 * TLS. The dedicated loader supplies parsed, relocated, already mapped images
 * and owns the whole inactive VM throughout these two passes. */
#include "kwin_static_tls.h"

enum { TLS_DIR = 9, TLS_DIRECTORY_BYTES = 40, TEB_TLS = 0x58, DIR_OFFSET = 24 + 112 };
struct block {
    u64 raw, index;
    u32 bytes, offset;
};
struct tls_plan {
    struct kwin_tls_callbacks calls;
    struct block slots[KWIN_TLS_MAX_MODULES];
    u32 count, bytes;
};

static u16 read16(const u8 *p) { return (u16)(p[0] | ((u16)p[1] << 8)); }
static u32 read32(const u8 *p) { return (u32)read16(p) | ((u32)read16(p+2) << 16); }
static u64 read64(const u8 *p) { return (u64)read32(p) | ((u64)read32(p+4) << 32); }
static bool fits(u64 off, u64 n, u64 bound) { return off <= bound && n <= bound-off; }
static bool overlaps(u64 a, u64 an, u64 b, u64 bn) {
    return an && bn && (a <= b ? b-a < an : a-b < bn);
}

/* Both the loader's original PE plan and the VM's effective permissions
 * must allow this access. Never accept a header, an adjacent module, a
 * section gap, or zero-fill as the source of initialized data or code. */
static bool span(const kwin_vm *vm, const struct kwin_tls_module *m,
                 u64 va, u64 n, u32 need, bool raw, u64 section_table) {
    const struct kwin_pe_plan *p = m->plan;
    if (va < m->image_base || !n || !fits(va-m->image_base, n, p->image_size))
        return false;
    u64 rva = va-m->image_base;
    for (u32 i=0; i<p->section_count; ++i) {
        const struct kwin_pe_section *s = &p->sections[i];
        if (rva < s->rva) break;
        if (!fits(rva-s->rva, n, raw ? s->file_size : s->size)) continue;
        if (!(s->flags & KWIN_PE_R) ||
            ((need & KWIN_VM_W) && !(s->flags & KWIN_PE_W)) ||
            ((need & KWIN_VM_X) && !(s->flags & KWIN_PE_X))) return false;
        /* Reject callback targets in file alignment padding, even when the
         * entire leaf page is executable. */
        if (need & KWIN_VM_X) {
            u32 vs;
            if (!kwin_vm_read(vm, &vs, section_table + i*40u + 8u, 4) ||
                (vs && !fits(rva-s->rva, n, vs))) return false;
        }
        return kwin_vm_check(vm, va, n, need | KWIN_VM_R);
    }
    return false;
}

static bool inspect(const kwin_vm *vm, const struct kwin_tls_module *m,
                    struct tls_plan *plan) {
    const struct kwin_pe_plan *p = m->plan;
    const u64 base = m->image_base;
    u8 dos[64], nt[DIR_OFFSET + 16*8];
    if (!kwin_vm_read(vm, dos, base, sizeof(dos)) || read16(dos)!=0x5a4d ||
        kwin_vm_check(vm, base, 1, KWIN_VM_W) || kwin_vm_check(vm, base, 1, KWIN_VM_X))
        return false;
    u32 off = read32(dos+60);
    if (off < sizeof(dos) || !fits(off, DIR_OFFSET, p->headers_size) ||
        !kwin_vm_read(vm, nt, base+off, DIR_OFFSET) ||
        read32(nt)!=0x4550 || read16(nt+4)!=0x8664 || read16(nt+6)!=p->section_count ||
        read16(nt+24)!=0x20b || read32(nt+24+56)!=p->image_size ||
        read32(nt+24+60)!=p->headers_size) return false;
    u32 num = read32(nt+24+108), opt = read16(nt+20);
    if (num > 16 || opt < 112 + num*8 ||
        !fits(off, 24 + opt + p->section_count*40, p->headers_size) ||
        !kwin_vm_read(vm, nt+DIR_OFFSET, base+off+DIR_OFFSET, num*8)) return false;
    const u64 sections = base+off+24+opt;
    const u8 *dir = nt + DIR_OFFSET + TLS_DIR*8;
    if (!(p->directory_mask & (1u<<TLS_DIR)))
        return num <= TLS_DIR || !(read32(dir) | read32(dir+4));
    if (num <= TLS_DIR || !read32(dir) || read32(dir+4)!=TLS_DIRECTORY_BYTES)
        return false;
    u64 address = base + read32(dir);
    u8 tls[TLS_DIRECTORY_BYTES];
    if (!span(vm,m,address,sizeof(tls),KWIN_VM_R,true,sections) ||
        !kwin_vm_read(vm, tls, address, sizeof(tls))) return false;
    u64 raw=read64(tls), end=read64(tls+8), index=read64(tls+16), list=read64(tls+24);
    u32 zeros=read32(tls+32), attr=read32(tls+36), bits=attr>>20;
    if ((attr & ~0x00f00000u) || bits>14 ||
        end<raw || (!raw && end) || (index&3u) || (list&7u) ||
        !span(vm,m,index,4,KWIN_VM_W,false,sections)) return false;
    /* Index may be in .bss but must not overwrite any data directory. The
     * certificate directory is a file offset, not a mapped VA. */
    for (u32 i=0; i<num; ++i) {
        const u8 *d = nt+DIR_OFFSET+i*8;
        if (i!=4 && overlaps(index,4,base+read32(d),read32(d+4))) return false;
    }
    u64 bytes=end-raw;
    if (bytes>KWIN_TLS_MAX_BYTES || zeros>KWIN_TLS_MAX_BYTES-bytes ||
        (raw && !span(vm,m,raw,bytes ? bytes : 1,KWIN_VM_R,true,sections)) ||
        overlaps(index,4,raw,bytes)) return false;
    if (list) {
        for (u32 i=0; ; ++i) {
            u64 at=list+(u64)i*8, target;
            if (!span(vm,m,at,8,KWIN_VM_R,true,sections) ||
                overlaps(index,4,at,8) ||
                !kwin_vm_read(vm,&target,at,8)) return false;
            if (!target) break;
            if (plan->calls.count == KWIN_TLS_MAX_CALLBACKS ||
                !span(vm,m,target,1,KWIN_VM_X,true,sections)) return false;
            plan->calls.entries[plan->calls.count++] =
                (struct kwin_tls_callback){base,target};
        }
    }
    const u32 alignment = bits ? 1u << (bits-1u) : 16u;
    u32 offset=(plan->bytes + alignment-1u) & ~(alignment-1u);
    u32 total=(u32)bytes+zeros;
    if (!total) total=1; /* distinct address even for a callback-only module */
    if (!fits(offset,total,KWIN_TLS_MAX_BYTES)) return false;
    plan->slots[plan->count++] = (struct block){raw,index,(u32)bytes,offset};
    plan->bytes=offset+total;
    return true;
}

/* Do not allocate a single guest byte or assign an index until every image
 * has passed the same checks. Reject collisions even in unmapped image gaps
 * and leave the primary stack guard untouched. */
static bool collect(const struct kwin_process *p, const struct kwin_tls_module *mods,
                    u32 count, struct tls_plan *plan) {
    plan->bytes = 8 * KWIN_TLS_MAX_MODULES;
    for (u32 i=0; i<count; ++i) {
        const struct kwin_pe_plan *q=mods[i].plan;
        u64 base=mods[i].image_base;
        if (!q || !q->section_count || q->section_count>KWIN_PE_MAX_SECTIONS ||
            !q->image_size || q->image_size>KWIN_PE_MAX_BYTES ||
            q->headers_size>q->image_size || base<KWIN_VM_LOW || (base&65535u) ||
            !fits(base,q->image_size,KWIN_VM_END) ||
            overlaps(base,q->image_size,KWIN_TLS_BASE,KWIN_TLS_MAX_BYTES) ||
            overlaps(base,q->image_size,p->layout.teb,p->layout.bytes) ||
            overlaps(base,q->image_size,p->stack_limit-KWIN_VM_PAGE_SIZE,
                     p->stack_top-p->stack_limit+KWIN_VM_PAGE_SIZE)) return false;
        for (u32 j=0; j<i; ++j)
            if (overlaps(base,q->image_size,mods[j].image_base,mods[j].plan->image_size))
                return false;
        if (!inspect(p->vm, mods+i, plan)) return false;
    }
    return true;
}

static bool install(struct kwin_process *p, const struct tls_plan *plan) {
    if (!plan->count) return true;
    const u64 base=KWIN_TLS_BASE;
    u8 *data = kmalloc_try(plan->bytes);
    if (!data) return false;
    memset(data,0,plan->bytes);
    bool ok=true;
    for (u32 i=0; i<plan->count; ++i) {
        const struct block *b=plan->slots+i;
        u64 slot = base+b->offset;
        memcpy(data+8*i,&slot,8);
        if (b->bytes && !kwin_vm_read(p->vm,data+b->offset,b->raw,b->bytes)) {
            ok=false;
            break;
        }
    }
    if (ok) ok=kwin_vm_map(p->vm,base,plan->bytes,KWIN_VM_R|KWIN_VM_W,data,plan->bytes);
    memset(data,0,plan->bytes);
    kfree(data);
    if (!ok) return false;
    /* Prevalidated, immutable page tables in an inactive VM. Publish the
     * TEB pointer last. A backend failure still invalidates the whole VM. */
    for (u32 i=0; i<plan->count; ++i)
        if (!kwin_vm_write(p->vm,plan->slots[i].index,&i,4)) return false;
    return kwin_vm_write(p->vm,p->layout.teb+TEB_TLS,&base,8);
}

bool kwin_tls_install(struct kwin_process *p, const struct kwin_tls_module *modules,
                      u32 count, struct kwin_tls_callbacks *out) {
    if (!out) return false;
    memset(out,0,sizeof(*out));
    u64 old;
    if (!p || !p->snapshot || !p->vm || kwin_vm_cr3(p->vm) ||
        !modules || !count || count>KWIN_TLS_MAX_MODULES ||
        p->stack_limit<KWIN_VM_PAGE_SIZE || p->stack_top<=p->stack_limit ||
        overlaps(KWIN_TLS_BASE,KWIN_TLS_MAX_BYTES,p->stack_limit-KWIN_VM_PAGE_SIZE,
                 p->stack_top-p->stack_limit+KWIN_VM_PAGE_SIZE) ||
        !kwin_vm_check(p->vm,p->layout.teb+TEB_TLS,8,KWIN_VM_W) ||
        !kwin_vm_read(p->vm,&old,p->layout.teb+TEB_TLS,8) || old) return false;
    struct tls_plan *plan=kmalloc_try(sizeof(*plan));
    if (!plan) return false;
    memset(plan,0,sizeof(*plan));
    bool ok=collect(p,modules,count,plan) && install(p,plan);
    if (ok) *out=plan->calls;
    memset(plan,0,sizeof(*plan));
    kfree(plan);
    return ok;
}

/* Optional second-thread support. An unsealed VM has never executed guest
 * instructions. Capture pristine data exactly once here, not from either
 * thread's writable storage once the shared address space is live. */
#include "kwin_tls_seed.h"

struct kwin_tls_seed {
    struct kwin_process *owner;
    kwin_vm *vm;
    u64 teb;
    u32 bytes;
    bool started;
    u8 data[];
};

void kwin_tls_seed_close(struct kwin_tls_seed *s) {
    if (!s) return;
    memset(s,0,sizeof(*s)+s->bytes);
    kfree(s);
}

struct kwin_tls_seed *kwin_tls_seed_open(struct kwin_process *p,
                                         const struct kwin_tls_module *modules, u32 count,
                                         u64 teb, u64 stack_limit, u64 stack_top) {
    return kwin_tls_seed_notifications(p,modules,count,teb,stack_limit,stack_top,NULL);
}
struct kwin_tls_seed *kwin_tls_seed_notifications(struct kwin_process *p,
                                  const struct kwin_tls_module *modules, u32 count,
                                  u64 teb,u64 stack_limit,u64 stack_top,
                                  const struct kwin_tls_callbacks *expected) {
    const u64 base=KWIN_TLS_WORKER_BASE, limit=KWIN_TLS_WORKER_BYTES;
    const u32 rw=KWIN_VM_R|KWIN_VM_W;
    const u64 pg=KWIN_VM_PAGE_SIZE;
    struct kwin_tls_seed *s=NULL;
    u64 primary, worker;
    if (!p || !p->snapshot || !p->vm || kwin_vm_cr3(p->vm) ||
        !modules || !count || count>KWIN_TLS_MAX_MODULES ||
        (teb&(pg-1)) || (stack_limit&(pg-1)) || (stack_top&(pg-1)) ||
        teb<KWIN_VM_LOW || !fits(teb,2*pg,KWIN_VM_END) ||
        stack_limit<KWIN_VM_LOW+pg || stack_top<=stack_limit || stack_top>KWIN_VM_END ||
        p->stack_limit<pg || p->stack_top<=p->stack_limit ||
        overlaps(teb,2*pg,p->layout.teb,p->layout.bytes+
                 KWIN_PROCESS_ENV_SLOTS*(u64)p->layout.environment_bytes) ||
        overlaps(teb,2*pg,p->stack_limit-pg,p->stack_top-p->stack_limit+pg) ||
        overlaps(teb,2*pg,KWIN_TLS_BASE,KWIN_TLS_MAX_BYTES) ||
        overlaps(stack_limit-pg,stack_top-stack_limit+pg,p->layout.teb,p->layout.bytes+
                 KWIN_PROCESS_ENV_SLOTS*(u64)p->layout.environment_bytes) ||
        overlaps(stack_limit-pg,stack_top-stack_limit+pg,p->stack_limit-pg,
                 p->stack_top-p->stack_limit+pg) ||
        overlaps(stack_limit-pg,stack_top-stack_limit+pg,KWIN_TLS_BASE,KWIN_TLS_MAX_BYTES) ||
        overlaps(teb,2*pg,stack_limit-pg,stack_top-stack_limit+pg) ||
        overlaps(base,limit,stack_limit-pg,stack_top-stack_limit+pg) ||
        overlaps(base,limit,p->stack_limit-pg,p->stack_top-p->stack_limit+pg) ||
        !kwin_vm_check(p->vm,teb,2*pg,rw) ||
        !kwin_vm_check(p->vm,stack_limit,stack_top-stack_limit,rw) ||
        kwin_vm_check(p->vm,stack_limit-pg,pg,KWIN_VM_R) ||
        !kwin_vm_read(p->vm,&worker,teb+TEB_TLS,8) || worker ||
        !kwin_vm_read(p->vm,&primary,p->layout.teb+TEB_TLS,8) || primary!=KWIN_TLS_BASE)
        return NULL;
    struct tls_plan *plan=kmalloc_try(sizeof(*plan));
    if (!plan) return NULL;
    memset(plan,0,sizeof(*plan));
    if (!collect(p,modules,count,plan) || !plan->count ||
        plan->calls.count!=(expected?expected->count:0) || plan->bytes>limit) goto done;
    for (u32 j=0;j<plan->calls.count;j++) {
        const struct kwin_tls_callback *a=plan->calls.entries+j,*b=expected->entries+j;
        if (a->image_base!=b->image_base || a->callback!=b->callback) goto done;
    }
    for (u32 i=0; i<count; ++i)
        if (overlaps(base,limit,modules[i].image_base,modules[i].plan->image_size) ||
            overlaps(teb,2*pg,modules[i].image_base,modules[i].plan->image_size) ||
            overlaps(stack_limit-pg,stack_top-stack_limit+pg,modules[i].image_base,
                     modules[i].plan->image_size)) goto done;
    u32 bytes=(u32)((plan->bytes+pg-1)&~(pg-1));
    s=kmalloc_try(sizeof(*s)+bytes);
    if (!s) goto done;
    memset(s,0,sizeof(*s)+bytes);
    s->owner=p; s->vm=p->vm; s->teb=teb; s->bytes=bytes;
    for (u32 i=0; i<plan->count; ++i) {
        const struct block *b=plan->slots+i;
        u64 slot=base+b->offset, active;
        u32 index;
        if (!kwin_vm_read(p->vm,&index,b->index,4) || index!=i ||
            !kwin_vm_read(p->vm,&active,primary+8*i,8) || active!=primary+b->offset ||
            (b->bytes && !kwin_vm_read(p->vm,s->data+b->offset,b->raw,b->bytes)))
            goto fail;
        memcpy(s->data+8*i,&slot,8);
    }
    if (!kwin_vm_map(p->vm,base,bytes,rw,NULL,0)) goto fail;
    goto done;
fail:
    kwin_tls_seed_close(s);
    s=NULL;
done:
    memset(plan,0,sizeof(*plan));
    kfree(plan);
    return s;
}

bool kwin_tls_seed_start(struct kwin_tls_seed *s, struct kwin_process *p, u64 teb) {
    const u64 base=KWIN_TLS_WORKER_BASE;
    u64 prior;
    if (!s || s->started || !p || s->owner!=p || p->vm!=s->vm || s->teb!=teb ||
        !kwin_vm_cr3(s->vm) || !kwin_vm_read(s->vm,&prior,teb+TEB_TLS,8) || prior ||
        !kwin_vm_check(s->vm,teb+TEB_TLS,8,KWIN_VM_W) ||
        !kwin_vm_write(s->vm,base,s->data,s->bytes) ||
        !kwin_vm_write(s->vm,teb+TEB_TLS,&base,8)) return false;
    s->started=true;
    return true;
}
