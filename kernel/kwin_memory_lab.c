/* Explicit, fixed lab EXE only. No path, input or executable bytes are
 * taken from a user-controlled file or from outside the guest. */
#include "kwin_memory_lab.h"
#ifdef KWIN_MEMORY_LAB_ENABLED
#include "kwin_memory.h"
#include "kwin_bind.h"
#include "kwin_enter.h"
#include "kwin_invoke.h"
#include "../compat/dll/kwin_link.h"
#include "kwin-memory/fixture.h"

#define MEM_IMAGE 0x400000ull
#define MEM_STACK_TOP 0x70000000ull
#define MEM_STACK_SIZE 65536ull
#define MEM_STACK_AT (MEM_STACK_TOP - MEM_STACK_SIZE)
#define MEM_PAGE KWIN_VM_PAGE_SIZE
#define MEM_RW (KWIN_VM_R | KWIN_VM_W)
#define MEM_RX (KWIN_VM_R | KWIN_VM_X)
#define MEM_TEST_ADDR (KWIN_MEMORY_VA + MEM_PAGE)
#define MEM_ALL_APIS 0xf01ffu

struct mem_lab {
    struct kwin_process p;
    struct kwin_memory *memory;
    u32 seen;
};

static u64 resolve_memory(void *ctx, const char *dll, const char *name, u16 ordinal) {
    (void)ctx;
    if (!name || ordinal || strcmp(dll, "kernel32.dll")) return 0;
    if (!strcmp(name, "ExitProcess")) return KWIN_BRIDGE_VA + KWIN_EXITPROCESS_OFF;
#define OP(n,id) if (!strcmp(name,#n)) return kwin_invoke_address(id);
    KWIN_PROCESS_APIS(OP)
    KWIN_MEMORY_APIS(OP)
#undef OP
    return 0;
}
static bool memory_service(void *ctx, struct regs *r) {
    struct mem_lab *run = ctx;
    u64 params[12];
    if (!kwin_invoke_args(run->p.vm, r, 4, params)) return false;
    if (r->rax >= 0x200 && r->rax < 0x220) return kwin_process_call(&run->p, r);
    if (r->rax < 0x280 || r->rax >= 0x294) return false;
    u32 mask = 1u << (r->rax - 0x280);
    if (!kwin_memory_call(run->memory, r)) return false;
    run->seen |= mask;
    return true;
}
static bool map_memory_image(kwin_vm *vm, const struct kwin_pe_plan *p, const u8 *staged) {
    if (!kwin_vm_map(vm, p->image_base, p->headers_size, KWIN_VM_R, staged, p->headers_size))
        return false;
    for (u32 i = 0; i < p->section_count; ++i) {
        const struct kwin_pe_section *s = &p->sections[i];
        u32 perms = KWIN_VM_R | (s->flags & KWIN_PE_W ? KWIN_VM_W : 0) |
                               (s->flags & KWIN_PE_X ? KWIN_VM_X : 0);
        if (!kwin_vm_map(vm, p->image_base + s->rva, s->size, perms, staged + s->rva, s->size))
            return false;
    }
    return true;
}

static bool memory_case(u32 n) {
    static const char *const names[] = {"first", "readonly", "noaccess", "decommit", "release", "repeat"};
    const char *path = "C:\\KamenOS\\MemoryTest.exe";
    bool expect_exit = n == 0 || n == 5;
    u64 initial = mm_used_bytes;
    struct kwin_pe_plan plan;
    int pe = kwin_pe_parse(memory_test_pe, sizeof memory_test_pe, &plan);
    if (!pe) pe = kwin_pe_check_start(&plan, true);
    if (pe || plan.image_base != MEM_IMAGE || plan.image_size > (1u << 20) || !plan.import_size)
        return false;
    struct mem_lab run = {0};
    bool ok = false;
    kwin_vm *vm = kwin_vm_create();
    u8 *image = kmalloc_try(plan.image_size);
    struct kwin_link_workspace *scratch = kmalloc_try(sizeof *scratch);
    kwin_result r = {0};
    int rc = KWIN_INVALID;
    if (!vm || !image || !scratch || kwin_pe_stage(memory_test_pe, sizeof memory_test_pe,
        &plan, MEM_IMAGE, image, plan.image_size) ||
        kwin_link_bind(&plan,image,plan.image_size,resolve_memory,NULL,scratch) != KWIN_LINK_OK) goto out;
    const struct kwin_startup_module mod = {path, MEM_IMAGE, plan.image_size, plan.entry_rva};
    const struct kwin_startup_request req = {
        .base = KWIN_PROCESS_BASE, .image_base = MEM_IMAGE, .image_bytes = plan.image_size,
        .stack_limit = MEM_STACK_AT, .stack_top = MEM_STACK_TOP, .pid = 3101 + n, .tid = 4101 + n,
        .image_path = path, .directory = "C:\\KamenOS", .modules = &mod, .module_count = 1
    };
    if (!map_memory_image(vm, &plan, image) ||
        !kwin_vm_map(vm, KWIN_BRIDGE_VA, MEM_PAGE, MEM_RX, kwin_bridge_page, MEM_PAGE) ||
        !kwin_invoke_map(vm) ||
        !kwin_vm_map(vm, MEM_STACK_AT, MEM_STACK_SIZE, MEM_RW, NULL, 0) ||
        !kwin_process_map(&run.p, vm, &req)) goto out;
    run.memory = kwin_memory_open(&run.p,plan.image_size);
    if (!run.memory || !kwin_vm_seal(vm) || !kwin_process_ready(&run.p) ||
        !kwin_vm_check(vm, MEM_IMAGE + plan.entry_rva, 1, MEM_RX) ||
        kwin_vm_check(vm, MEM_TEST_ADDR, 1, KWIN_VM_R) ||
        !kwin_vm_check(vm, KWIN_HEAP_VA, KWIN_HEAP_BYTES, MEM_RW)) goto out;
    const struct kwin_enter_options opt = {
        .service = memory_service, .teb = run.p.layout.teb, .tick_limit = 500, .call_limit = 512
    };
    rc = kwin_enter_ex(kwin_vm_cr3(vm), MEM_IMAGE + plan.entry_rva, run.p.layout.rsp,
                       NULL, &run, &r, &opt);
    ok = (r.cs & 3) == 3 && !kwin_vm_check(vm, MEM_TEST_ADDR, 1, KWIN_VM_X);
    if (expect_exit) {
        ok = ok && rc == KWIN_EXIT && r.exit_code == 42 && run.seen == MEM_ALL_APIS &&
             !kwin_vm_check(vm, MEM_TEST_ADDR, 1, KWIN_VM_R);
    } else {
        ok = ok && rc == KWIN_FAULT && r.vector == 14 && r.cr2 == MEM_TEST_ADDR &&
             r.error == (n == 1 ? 7u : 4u) && r.rip >= MEM_IMAGE &&
             r.rip < MEM_IMAGE + plan.image_size && kwin_vm_check(vm, r.rip, 1, MEM_RX) &&
             !kwin_vm_check(vm, MEM_TEST_ADDR, 1, KWIN_VM_W) &&
             kwin_vm_check(vm, MEM_TEST_ADDR, 1, KWIN_VM_R) == (n == 1);
    }
out:
    kwin_memory_close(run.memory);
    kwin_process_release(&run.p);
    kwin_vm_destroy(vm);
    if (image) kfree(image);
    if (scratch) kfree(scratch);
    bool reclaimed = mm_used_bytes == initial;
    klog("KWIN-MEM: %s %s cpl=%u rc=%d code=%lu vec=%lu err=%lx cr2=%lx mask=%x reclaimed=%u",
         names[n], ok && reclaimed ? "pass" : "FAIL", (unsigned)(r.cs&3), rc, r.exit_code,
         r.vector, r.error, r.cr2, run.seen, (unsigned)reclaimed);
    return ok && reclaimed;
}
void kwin_memory_lab(void) {
    unsigned passed = 0;
    for (u32 i = 0; i < 6; ++i) passed += memory_case(i);
    klog("KWIN-MEM: summary pass=%u fail=%u", passed, 6u-passed);
}
#else
void kwin_memory_lab(void) {}
#endif
