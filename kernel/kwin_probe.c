/* KamenOS: integration gate for the built-in Win64 fixtures.
 * Parsed PE is just data until copied into an isolated, sealed user VM.
 * This is deliberately not a program launcher or a Windows loader DLL. */
#include "k.h"
#include "kwin_pe.h"
#include "kwin_bind.h"
#include "kwin_vm.h"
#include "kwin_enter.h"
#include "kwin_probe.h"
#include "kwin-fixtures/kwin_fixtures.h"
#include "kwin-fixtures/kwin_protections.h"

#define IMAGE_BASE ((u64)0x400000)
#define STACK_TOP ((u64)0x70000000)
#define STACK_BYTES ((u64)65536)
#define STACK_AT (STACK_TOP - STACK_BYTES)
#define IMAGE_CAP ((u32)2 << 20)
#define MARKER_TOKEN ((u64)0x4b57494e)
#define DIAGNOSTIC_EXIT ((u64)42)

enum gate_type { MARKER, FAULT, CONSOLE, PROTECT_NX, PROTECT_READONLY };

struct captured_console {
    const kwin_vm *vm;
    char data[80];
    u32 count;
    bool enabled;
};

static const char console_msg[] = "KWIN-WRITEFILE-OK\n";

static bool take_bytes(void *opaque, u64 user_va, u64 count) {
    struct captured_console *out = opaque;
    if (!out->enabled || count > sizeof(out->data) - out->count) return false;
    if (count && !kwin_vm_read(out->vm, out->data + out->count, user_va, count))
        return false;
    out->count += (u32)count;
    return true;
}

static bool map_pe(kwin_vm *vm, const struct kwin_pe_plan *plan, const u8 *staged) {
    if (!kwin_vm_map(vm, plan->image_base, plan->headers_size, KWIN_VM_R,
                     staged, plan->headers_size)) return false;
    for (u32 i = 0; i < plan->section_count; ++i) {
        const struct kwin_pe_section *s = &plan->sections[i];
        if (!s->size) continue;
        u32 perms = KWIN_VM_R;
        if (s->flags & KWIN_PE_W) perms |= KWIN_VM_W;
        if (s->flags & KWIN_PE_X) perms |= KWIN_VM_X;
        if (!kwin_vm_map(vm, plan->image_base + s->rva, s->size, perms,
                         staged + s->rva, s->size)) return false;
    }
    return true;
}

static bool one(const char *name, const u8 *exe, size_t exe_len, enum gate_type gate) {
    struct kwin_pe_plan plan;
    int pe = kwin_pe_parse(exe, exe_len, &plan);
    if (!pe) pe = kwin_pe_check_start(&plan, gate == CONSOLE);
    if (pe) { klog("KWIN: %s fail PE %s", name, kwin_pe_error(pe)); return false; }
    if (plan.image_base != IMAGE_BASE || plan.image_size > IMAGE_CAP ||
        (!!plan.import_size != (gate == CONSOLE))) {
        klog("KWIN: %s fail unexpected fixture layout", name);
        return false;
    }

    u8 *staged = kmalloc_try(plan.image_size);
    if (!staged) { klog("KWIN: %s fail staging allocation", name); return false; }
    kwin_vm *vm = NULL;
    bool ok = false;
    pe = kwin_pe_stage(exe, exe_len, &plan, IMAGE_BASE, staged, plan.image_size);
    if (pe) { klog("KWIN: %s fail staging %s", name, kwin_pe_error(pe)); goto end; }
    if (gate == CONSOLE) {
        enum kwin_bind_status bind = kwin_bind(&plan, staged, plan.image_size);
        if (bind != KWIN_BIND_OK) {
            klog("KWIN: %s fail bind %s", name, kwin_bind_strerror(bind));
            goto end;
        }
    }

    vm = kwin_vm_create();
    if (!vm || !map_pe(vm, &plan, staged) ||
        (gate == CONSOLE && !kwin_vm_map(vm, KWIN_BRIDGE_VA, KWIN_PE_PAGE,
                                         KWIN_VM_R | KWIN_VM_X, kwin_bridge_page, KWIN_PE_PAGE)) ||
        !kwin_vm_map(vm, STACK_AT, STACK_BYTES, KWIN_VM_R | KWIN_VM_W, NULL, 0) ||
        !kwin_vm_seal(vm)) {
        klog("KWIN: %s fail address space", name);
        goto end;
    }

    const u64 entry = IMAGE_BASE + plan.entry_rva;
    const u64 sp = STACK_TOP - 40; /* Win64 callee alignment, return slot, shadow space */
    u64 cr3 = kwin_vm_cr3(vm);
    if (!cr3 || !kwin_vm_check(vm, entry, 1, KWIN_VM_R | KWIN_VM_X) ||
        !kwin_vm_check(vm, sp, 40, KWIN_VM_R | KWIN_VM_W) ||
        kwin_vm_check(vm, sp, 1, KWIN_VM_X) ||
        kwin_vm_check(vm, STACK_AT - KWIN_PE_PAGE, 1, KWIN_VM_R) ||
        kwin_vm_check(vm, entry, 1, KWIN_VM_W)) {
        klog("KWIN: %s fail entry, stack or guard permissions", name);
        goto end;
    }
    kfree(staged);
    staged = NULL;
    struct captured_console out = { .vm = vm, .enabled = gate == CONSOLE };
    kwin_result r = {0};
    int rc = kwin_enter(cr3, entry, sp, take_bytes, &out, &r);
    const unsigned cpl = (unsigned)(r.cs & 3);
    if (gate == MARKER) {
        ok = rc == KWIN_EXIT && cpl == 3 && r.exit_code == DIAGNOSTIC_EXIT &&
             r.marker == MARKER_TOKEN && r.calls == 2;
        if (ok) klog("KWIN: %s pass cpl=%u exit=%lu token=%lx", name, cpl,
                     (unsigned long)r.exit_code, (unsigned long)r.marker);
    } else if (gate == FAULT) {
        ok = rc == KWIN_FAULT && cpl == 3 && r.vector == 6 && r.rip == entry;
        if (ok) klog("KWIN: %s pass cpl=%u vector=%lu rip=%lx", name, cpl,
                     (unsigned long)r.vector, (unsigned long)r.rip);
    } else if (gate == PROTECT_NX || gate == PROTECT_READONLY) {
        const u64 fault_addr = gate == PROTECT_NX ? sp : entry;
        const u64 expected_err = gate == PROTECT_NX ? 0x15 : 0x7;
        ok = rc == KWIN_FAULT && cpl == 3 && r.vector == 14 && r.error == expected_err &&
             r.rip == fault_addr && r.cr2 == fault_addr && r.calls == 0;
        if (ok) klog("KWIN: protect %s pass cpl=%u vector=14 err=%lx rip=%lx cr2=%lx",
                     name, cpl, (unsigned long)r.error, (unsigned long)r.rip,
                     (unsigned long)r.cr2);
    } else {
        const size_t msg_size = sizeof(console_msg) - 1;
        ok = rc == KWIN_EXIT && cpl == 3 && r.exit_code == DIAGNOSTIC_EXIT &&
             r.calls == 2 && out.count == msg_size &&
             !memcmp(out.data, console_msg, msg_size);
        if (ok) {
            klog("KWIN: console bytes=%u text=KWIN-WRITEFILE-OK", out.count);
            klog("KWIN: %s pass cpl=%u exit=%lu", name, cpl, (unsigned long)r.exit_code);
        }
    }
    if (!ok) {
        klog("KWIN: %s fail rc=%d cpl=%u vec=%lu err=%lx rip=%lx cr2=%lx exit=%lu calls=%lu bytes=%u",
             name, rc, cpl, (unsigned long)r.vector, (unsigned long)r.error,
             (unsigned long)r.rip, (unsigned long)r.cr2, (unsigned long)r.exit_code,
             (unsigned long)r.calls, out.count);
    }

end:
    if (vm) kwin_vm_destroy(vm);
    if (staged) kfree(staged);
    return ok;
}

void kwin_probe_run(bool protections) {
    klog("KWIN: begin");
    unsigned passes = 0;
    passes += one("marker", kwin_marker_pe, sizeof(kwin_marker_pe), MARKER);
    passes += one("fault", kwin_fault_pe, sizeof(kwin_fault_pe), FAULT);
    passes += one("writefile", kwin_writefile_pe, sizeof(kwin_writefile_pe), CONSOLE);
    passes += one("repeat", kwin_marker_pe, sizeof(kwin_marker_pe), MARKER);
    klog("KWIN: summary pass=%u fail=%u", passes, 4u - passes);
    if (protections) {
        unsigned protected = 0;
        protected += one("nx", kwin_nx_pe, sizeof(kwin_nx_pe), PROTECT_NX);
        protected += one("readonly", kwin_readonly_pe, sizeof(kwin_readonly_pe), PROTECT_READONLY);
        klog("KWIN: protections pass=%u fail=%u", protected, 2u - protected);
    }
}
