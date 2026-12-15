/* Host contract checks: real page planner/copy code, simulated CPU registers
 * and direct-map allocator. Guest execution is verified separately in QEMU. */
#include "kwin_vm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(c) do { if (!(c)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #c); exit(1); } } while (0)
#define PG KWIN_VM_PAGE_SIZE
#define R  KWIN_VM_R
#define RW (KWIN_VM_R | KWIN_VM_W)
#define RX (KWIN_VM_R | KWIN_VM_X)
#define ADDR 0x000ffffffffff000ULL
#define NX (1ULL << 63)
#define DIRECT 0x200000ULL

u64 kwin_vm_test_cr3, kwin_vm_test_cr4, kwin_vm_test_efer;
bool kwin_vm_test_nx = true;
static _Alignas(4096) u64 kernel_root[512];
static bool fail_next;
static unsigned allocs, logs;
static struct { void *p, *base; size_t len; } pool[1100];

void *phys_to_virt(u64 p) { return (void *)(uintptr_t)(p + DIRECT); }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p - DIRECT; }
void klog(const char *fmt, ...) { CHECK(strstr(fmt, "active") != NULL); ++logs; }

void *kmalloc_try(size_t n) {
    if (fail_next) { fail_next = false; return NULL; }
    CHECK(allocs < sizeof(pool) / sizeof(*pool));
    u8 *base = malloc(n + 64);
    CHECK(base != NULL);
    memset(base, 0xa5, n + 64);
    /* Deliberately sub-page aligned, with sentinels on both sides. */
    pool[allocs].base = base;
    pool[allocs].p = base + 32;
    pool[allocs].len = n;
    return pool[allocs++].p;
}

void kfree(void *p) {
    for (unsigned i = 0; i < allocs; i++) {
        if (p != pool[i].p) continue;
        const u8 *base = pool[i].base;
        for (size_t j = 0; j < 32; j++) {
            CHECK(base[j] == 0xa5);
            CHECK(base[32 + pool[i].len + j] == 0xa5);
        }
        free(pool[i].base);
        pool[i] = pool[--allocs];
        return;
    }
    CHECK(false);
}

static u64 *leaf(u64 cr3, u64 address, bool touch) {
    u64 *table = phys_to_virt(cr3 & ADDR);
    for (unsigned shift = 39; shift > 12; shift -= 9) {
        u64 *entry = &table[(address >> shift) & 511u];
        CHECK((*entry & ~ADDR & ~32ULL) == 7);
        if (touch) *entry |= 32ULL; /* hardware accessed */
        table = phys_to_virt(*entry & ADDR);
    }
    return &table[(address >> 12) & 511u];
}

static void platform(void) {
    kwin_vm_test_cr3 = virt_to_phys(kernel_root) | 24;
    kwin_vm_test_efer = 0x501;
    kwin_vm_test_nx = false;
    CHECK(!kwin_vm_create());
    CHECK(kwin_vm_test_efer == 0x501);
    kwin_vm_test_nx = true;
    kwin_vm_test_cr4 = 1u << 12; /* LA57 */
    CHECK(!kwin_vm_create());
    kwin_vm_test_cr4 = 1u << 17; /* PCID */
    CHECK(!kwin_vm_create());
    kwin_vm_test_cr4 = 1u << 7; /* global + low mapping */
    kernel_root[1] = 0x12345007;
    CHECK(!kwin_vm_create() && !allocs);
    kernel_root[1] = 0;
    kernel_root[256] = 0x300007;
    CHECK(!kwin_vm_create() && !allocs);
    kernel_root[256] &= ~4ULL;
    kwin_vm *vm = kwin_vm_create();
    CHECK(vm && kwin_vm_test_efer == 0xd01);
    kwin_vm_destroy(vm);
    kwin_vm_test_cr4 = 0;
    kernel_root[1] = 0x12345007;
    kernel_root[256] |= 4;
    kernel_root[511] = NX | 0x200003;
    fail_next = true;
    CHECK(!kwin_vm_create());
    kwin_vm_destroy(NULL);
    CHECK(!kwin_vm_cr3(NULL) && !allocs);
}

static void permissions(void) {
    const u64 text = 0x400000, data = text + PG, stack = 0x70000000 - 16 * PG;
    const u8 seed[] = {0x4d, 0x5a, 0, 0x99};
    u8 out[32];
    kwin_vm *vm = kwin_vm_create();
    CHECK(vm && !kwin_vm_cr3(vm) && !kwin_vm_seal(vm));
    CHECK(!kwin_vm_map(vm, text, 0, R, NULL, 0));
    CHECK(!kwin_vm_map(vm, text + 1, PG, R, NULL, 0));
    CHECK(!kwin_vm_map(vm, 0, PG, R, NULL, 0));
    CHECK(!kwin_vm_map(vm, KWIN_VM_LOW - PG, PG, R, NULL, 0));
    CHECK(!kwin_vm_map(vm, KWIN_VM_END, PG, R, NULL, 0));
    CHECK(!kwin_vm_map(vm, KWIN_VM_END - PG, PG + 1, R, NULL, 0));
    CHECK(!kwin_vm_map(vm, 0xffff800000000000ULL, PG, RW, NULL, 0));
    CHECK(!kwin_vm_map(vm, text, UINT64_MAX, RW, NULL, 0));
    CHECK(!kwin_vm_map(vm, text, PG, 0, NULL, 0));
    CHECK(!kwin_vm_map(vm, text, PG, KWIN_VM_W, NULL, 0));
    CHECK(!kwin_vm_map(vm, text, PG, KWIN_VM_X, NULL, 0));
    CHECK(!kwin_vm_map(vm, text, PG, RW | KWIN_VM_X, NULL, 0));
    CHECK(!kwin_vm_map(vm, text, PG, R | 8, NULL, 0));
    CHECK(!kwin_vm_map(vm, text, 1, RX, seed, 2));
    CHECK(!kwin_vm_map(vm, text, PG, RX, NULL, 1));
    CHECK(kwin_vm_map(vm, text, 4, RX, seed, sizeof(seed)));
    CHECK(!kwin_vm_map(vm, text - PG, PG + 1, RW, NULL, 0));
    CHECK(!kwin_vm_check(vm, text - PG, 1, R));
    CHECK(kwin_vm_read(vm, out, text, sizeof(out)));
    CHECK(!memcmp(out, seed, sizeof(seed)));
    for (size_t i = sizeof(seed); i < sizeof(out); i++) CHECK(!out[i]);
    CHECK(!kwin_vm_write(vm, text, seed, 1));
    CHECK(!kwin_vm_write(vm, text, NULL, 0));
    CHECK(kwin_vm_read(vm, NULL, text, 0));
    CHECK(!kwin_vm_read(vm, NULL, text, 1));
    CHECK(!kwin_vm_check(vm, text, 1, 0));
    CHECK(!kwin_vm_check(vm, text, UINT64_MAX, R));
    CHECK(!kwin_vm_check(vm, KWIN_VM_END, 0, R));
    CHECK(!kwin_vm_check(vm, 0xffff800000000000ULL, PG, R));
    CHECK(!kwin_vm_check(vm, 0, 0, R));
    CHECK(!kwin_vm_check(vm, text, 1, UINT32_MAX));
    CHECK(kwin_vm_map(vm, stack, 16 * PG, RW, NULL, 0));
    CHECK(!kwin_vm_check(vm, stack - 1, 1, R));
    CHECK(kwin_vm_check(vm, stack, 16 * PG, RW));
    CHECK(!kwin_vm_check(vm, stack, 16 * PG + 1, R));
    CHECK(!kwin_vm_check(vm, stack, 1, KWIN_VM_X));
    fail_next = true;
    CHECK(!kwin_vm_map(vm, data, PG, RW, NULL, 0));
    CHECK(!kwin_vm_check(vm, data, 1, R));
    CHECK(kwin_vm_map(vm, data + PG, PG, RW, NULL, 0));
    CHECK(kwin_vm_map(vm, data, PG, RW, NULL, 0));
    CHECK(kwin_vm_map(vm, data + 2 * PG, PG, R, NULL, 0));
    CHECK(kwin_vm_check(vm, text, 4 * PG, R));
    CHECK(!kwin_vm_check(vm, text, 4 * PG, RW));
    CHECK(!kwin_vm_write(vm, data, NULL, 1));
    CHECK(kwin_vm_write(vm, data + PG - 2, seed, 4));
    CHECK(kwin_vm_read(vm, out, data + PG - 2, 4) && !memcmp(out, seed, 4));
    CHECK(!kwin_vm_write(vm, data + 2 * PG - 2, seed, 4));
    CHECK(kwin_vm_read(vm, out, data + 2 * PG - 2, 2) && !out[0] && !out[1]);
    memset(out, 0x11, 4);
    CHECK(!kwin_vm_read(vm, out, data + 3 * PG - 2, 4));
    CHECK(out[0] == 0x11 && out[1] == 0x11);
    CHECK(kwin_vm_seal(vm));
    CHECK(!kwin_vm_seal(vm));
    CHECK(!kwin_vm_map(vm, data + 3 * PG, PG, RW, NULL, 0));
    u64 cr3 = kwin_vm_cr3(vm);
    CHECK(cr3 && !(cr3 & (PG - 1)));
    const u64 *root = phys_to_virt(cr3);
    CHECK(!root[1]); /* boot identity/low mapping not inherited */
    CHECK(root[256] == 0x300003 && kernel_root[256] == 0x300007);
    CHECK(root[511] == kernel_root[511]);
    CHECK((*leaf(cr3, text, true) & ~ADDR) == 5);
    CHECK((*leaf(cr3, stack, true) & ~ADDR) == (NX | 7));
    CHECK((*leaf(cr3, data + 2 * PG, true) & ~ADDR) == (NX | 5));
    u64 *slot = leaf(cr3, data, true);
    *slot |= 32 | 64; /* accessed and dirty */
    CHECK(kwin_vm_write(vm, data, seed, 4));
    CHECK(kwin_vm_read(vm, out, data, 4) && !memcmp(out, seed, 4));
    *slot ^= NX;
    CHECK(!kwin_vm_check(vm, data, 1, R)); /* PTE no longer matches */
    *slot ^= NX;
    u64 saved = *slot;
    *slot = (*slot & ~ADDR) | cr3; /* mismatched physical backing */
    CHECK(!kwin_vm_write(vm, data, seed, 4));
    *slot = saved;
    u64 kernel = kwin_vm_test_cr3;
    kwin_vm_test_cr3 = cr3 | 8;
    kwin_vm_destroy(vm);
    CHECK(logs == 1 && allocs);
    kwin_vm_test_cr3 = kernel;
    kwin_vm_destroy(vm);
    CHECK(!allocs);
}

static void boundaries(void) {
    kwin_vm *vm = kwin_vm_create(), *other = kwin_vm_create();
    CHECK(vm && other);
    const u8 first = 41, second = 92;
    CHECK(kwin_vm_map(vm, KWIN_VM_LOW, PG, RW, &first, 1));
    CHECK(kwin_vm_map(other, KWIN_VM_LOW, PG, RW, &second, 1));
    CHECK(kwin_vm_map(vm, KWIN_VM_END - PG, PG, RW, NULL, 0));
    CHECK(kwin_vm_check(vm, KWIN_VM_END - 1, 1, RW));
    for (unsigned shift = 21; shift <= 39; shift += 9) {
        u64 middle = 1ULL << shift;
        CHECK(kwin_vm_map(vm, middle - PG, 2 * PG, RW, NULL, 0));
        CHECK(kwin_vm_check(vm, middle - PG, 2 * PG, RW));
    }
    CHECK(kwin_vm_seal(vm) && kwin_vm_seal(other));
    CHECK(kwin_vm_cr3(vm) != kwin_vm_cr3(other));
    u8 val = 0;
    /* Host-only walk of fake CR3. Unowned table pointers must fail
     * before dereference, even when they have valid non-leaf flags.
     * The sibling maps the same VA with the same permissions. */
    u64 *root = phys_to_virt(kwin_vm_cr3(vm));
    const u64 *sibling = phys_to_virt(kwin_vm_cr3(other));
    u64 keep = root[0], own_data = *leaf(kwin_vm_cr3(vm), KWIN_VM_LOW, false) & ADDR;
    const u64 damaged[] = {
        0x7ULL, 0x0000dead00000007ULL, kwin_vm_cr3(vm) | 7,
        own_data | 7, sibling[0], keep | 128, keep | NX, keep & ~4ULL,
    };
    for (unsigned i = 0; i < sizeof(damaged) / sizeof(*damaged); i++) {
        root[0] = damaged[i];
        CHECK(!kwin_vm_read(vm, &val, KWIN_VM_LOW, 1));
        CHECK(!kwin_vm_write(vm, KWIN_VM_LOW, &second, 1));
        CHECK(!val);
    }
    root[0] = keep;
    u64 *directory = phys_to_virt(keep & ADDR);
    u64 old = directory[0];
    directory[0] = 0x0000dead12345007ULL;
    CHECK(!kwin_vm_check(vm, KWIN_VM_LOW, PG, R));
    directory[0] = old;
    CHECK(kwin_vm_read(vm, &val, KWIN_VM_LOW, 1) && val == first);
    CHECK(kwin_vm_read(other, &val, KWIN_VM_LOW, 1) && val == second);
    kwin_vm_destroy(vm);
    CHECK(kwin_vm_read(other, &val, KWIN_VM_LOW, 1) && val == second);
    kwin_vm_destroy(other);
    CHECK(!allocs);
}

static void caps(void) {
    kwin_vm *vm = kwin_vm_create();
    CHECK(vm);
    u64 size = (u64)KWIN_VM_MAX_PAGES * PG;
    CHECK(!kwin_vm_map(vm, 0x10000000, size + 1, RW, NULL, 0));
    CHECK(kwin_vm_map(vm, 0x10000000, size, RW, NULL, 0));
    CHECK(!kwin_vm_map(vm, KWIN_VM_LOW, PG, R, NULL, 0));
    CHECK(kwin_vm_seal(vm));
    kwin_vm_destroy(vm);
    vm = kwin_vm_create();
    CHECK(vm);
    for (unsigned i = 1; i <= 170; ++i)
        CHECK(kwin_vm_map(vm, (u64)i << 39, PG, R, NULL, 0));
    CHECK(!kwin_vm_map(vm, 171ULL << 39, PG, R, NULL, 0));
    CHECK(kwin_vm_map(vm, (1ULL << 39) + PG, PG, R, NULL, 0));
    CHECK(kwin_vm_seal(vm));
    kwin_vm_destroy(vm);
    vm = kwin_vm_create();
    CHECK(vm);
    for (unsigned i = 0; i < KWIN_VM_MAX_RANGES; ++i)
        CHECK(kwin_vm_map(vm, KWIN_VM_LOW + (u64)i * PG, PG, RW, NULL, 0));
    CHECK(!kwin_vm_map(vm, KWIN_VM_LOW + (u64)KWIN_VM_MAX_RANGES * PG, PG, RW, NULL, 0));
    CHECK(kwin_vm_seal(vm));
    kwin_vm_destroy(vm);
    CHECK(!allocs);
}

#ifdef KWIN_INVOKE_HOST_TEST
#include "kwin_invoke.h"
static void invoke_gate(void) {
    kwin_vm *vm = kwin_vm_create();
    const u64 text = 0x400000, stack = 0x70000000;
    CHECK(vm && kwin_vm_map(vm,text,PG,RX,NULL,0));
    CHECK(kwin_vm_map(vm,stack,2*PG,RW,NULL,0));
    CHECK(kwin_invoke_map(vm) && !kwin_invoke_map(vm) && kwin_vm_seal(vm));
    for (u32 op = KWIN_OP_LOW; op < KWIN_OP_END; ++op) {
        const u64 a = kwin_invoke_address(op);
        const u8 expected[] = {0xb8, (u8)op, (u8)(op >> 8), 0, 0, 0xcd, 0x80, 0xc3};
        u8 buf[8];
        CHECK(kwin_vm_check(vm,a,8,RX) && kwin_vm_read(vm,buf,a,8));
        CHECK(!memcmp(buf,expected,8) && !kwin_vm_check(vm,a,8,RW));
    }
    CHECK(!kwin_invoke_address(KWIN_OP_LOW - 1) && !kwin_invoke_address(KWIN_OP_END));
    struct regs r = {.rax = 0x103, .rsp = stack+PG-56, .rcx = 1, .rdx = 2,
                     .r8 = 3, .r9 = 4, .rip = kwin_invoke_address(0x103) + 7};
    const u64 rest[] = {5,6,7,8,9,10,11,12};
    u64 a[12];
    CHECK(kwin_vm_write(vm,r.rsp+40,rest,sizeof rest));
    CHECK(kwin_invoke_args(vm,&r,12,a));
    for (u32 i=0;i<12;i++) CHECK(a[i] == 1+i);
    CHECK(!kwin_invoke_args(vm,&r,13,a));
    u64 extended[13], last=13;
    CHECK(kwin_vm_write(vm,r.rsp+104,&last,8));
    CHECK(kwin_invoke_args13(vm,&r,13,extended));
    for (u32 i=0;i<13;++i) CHECK(extended[i]==1+i);
    CHECK(kwin_invoke_args13(vm,&r,12,extended) && extended[12]==0);
    CHECK(!kwin_invoke_args13(vm,&r,14,extended));
    struct regs clipped=r; clipped.rsp=stack+2*PG-104;
    CHECK(kwin_invoke_args13(vm,&clipped,12,extended));
    CHECK(!kwin_invoke_args13(vm,&clipped,13,extended));
    CHECK(!kwin_invoke_callback(vm,&r,stack,1,2,3,4));
    CHECK(!kwin_invoke_callback(vm,&r,text,1,2,3,4));
    CHECK(kwin_vm_write(vm,r.rsp,&text,8));
    r.rip--;
    CHECK(!kwin_invoke_args(vm,&r,12,a));
    r.rip++;
    CHECK(kwin_invoke_callback(vm,&r,text,99,88,77,66));
    CHECK(r.rip==text && r.rcx==99 && r.rdx==88 && r.r8==77 && r.r9==66);
    CHECK(!kwin_invoke_args(vm,&r,12,a));
    r.rip = kwin_invoke_address(0x103)+7;
    r.rsp = stack+2*PG-40;
    CHECK(kwin_invoke_args(vm,&r,4,a) && !kwin_invoke_args(vm,&r,5,a));
    r.rsp += 1;
    CHECK(!kwin_invoke_args(vm,&r,4,a));
    kwin_vm_destroy(vm);
    CHECK(!allocs);
    puts("PASS kwin_invoke: immutable thunks, checked origin/stack, RX callback target and return");
}
#endif

int main(void) {
    platform();
    permissions();
    boundaries();
    caps();
#ifdef KWIN_INVOKE_HOST_TEST
    invoke_gate();
#endif
    puts("PASS kwin_vm: private PML4s, NX/RW/RX, guard/overflow, page crossings, atomic copies, caps, ownership");
    return 0;
}
