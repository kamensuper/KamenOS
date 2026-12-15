/* A fixed, reproducible GUI acceptance fixture, not an arbitrary EXE launcher. */
#include "kwin_gui_lab.h"
#ifdef KWIN_GUI_LAB_ENABLED
#include "k.h"
#include "kwin_bind.h"
#include "kwin_enter.h"
#include "kwin_invoke.h"
#include "kwin_process.h"
#include "kwin_time.h"
#include "win_user32.h"
#include "kwin_userobjects.h"
#include "kwin_nls.h"
#include "kwin_winrt.h"
#include "kwin_message.h"
#include "kwin_topology.h"
#include "kwin_diagnostics.h"
#include "kwin_usage.h"
#define MEM_ID(name,id) M_##name=id,
enum mem_id { KWIN_MEMORY_APIS(MEM_ID) };
#undef MEM_ID
#include "win_gdi.h"
#include "../compat/dll/kwin_link.h"
#include "kwin-gui/fixture.h"
#ifdef KWIN_READER_ENABLED
#include "kwin_files.h"
#include "kwin-reader/fixture.h"
#ifdef KWIN_FINDER_ENABLED
#include "kwin_mapping.h"
#include "kwin-finder/fixture.h"
#endif
#endif
#ifdef KWIN_VIEWER_ENABLED
#include "kwin-viewer/fixture.h"
#endif

#define IMAGE_BASE 0x400000ULL
#define IMAGE_CAP (2u << 20)
#define STACK_TOP 0x70000000ULL
#define STACK_BYTES (64u << 10)
#define STACK_AT (STACK_TOP - STACK_BYTES)

struct run_gui {
    kwin_vm *vm;
    struct kwin_process process;
    struct kwin_userobjects userobjects;
    struct kwin_nls nls;
    struct kwin_winrt winrt;
    struct kwin_message message;
    struct kwin_topology topology;
    struct kwin_diagnostics diagnostics;
    struct kwin_usage usage;
    struct kwin_memory *memory;
    bool needs_heap;
    const struct kwin_pe_plan *fixture;
#ifdef KWIN_READER_ENABLED
    struct kwin_files files;
#ifdef KWIN_FINDER_ENABLED
    struct kwin_mapping mappings;
#endif
#endif
    char line[128];
    u32 line_len, log_budget;
};

struct export {
    const char *dll, *name;
    u32 op, argc;
};
#define USER32(name,argc) {"user32.dll", #name, KWU_##name, argc},
#define GDI32(name,id,argc) {"gdi32.dll", #name, id, argc},
#define USERGDI(name,id,argc) {"user32.dll", #name, id, argc},
#define PROCESS(name,id) {"kernel32.dll", #name, id, 4},
static const struct export exports[] = {
    KWU_OPS(USER32)
    KWIN_USEROBJECT_APIS(USERGDI)
#define NLS_OP(name,id,argc) {"kernel32.dll", #name, id, argc},
    KWIN_NLS_APIS(NLS_OP)
    KWIN_TOPOLOGY_APIS(NLS_OP)
    KWIN_DIAGNOSTICS_APIS(NLS_OP)
    {"kernel32.dll","GetProcessTimes",KUS_GetProcessTimes,5},
#undef NLS_OP
#define WINRT_OP(dll,name,id,argc) {dll, #name, id, argc},
    KWIN_WINRT_APIS(WINRT_OP)
#undef WINRT_OP
    {"kernel32.dll","FormatMessageA",KWMSG_FormatMessageA,7},
    {KWIN_MESSAGE_LOCALIZATION,"FormatMessageA",KWMSG_FormatMessageA,7},
    {"kernel32.dll","GetProcessHeap",M_GetProcessHeap,0},
    {"kernel32.dll","HeapFree",M_HeapFree,3},
    KWIN_GDI_APIS(GDI32)
    KWIN_GDI_USER_APIS(USERGDI)
    KWIN_PROCESS_APIS(PROCESS)
    KWIN_TIME_APIS(PROCESS)
#ifdef KWIN_READER_ENABLED
#define FILE_OP(name,id,argc) {"kernel32.dll", #name, id, argc},
    KWIN_FILE_APIS(FILE_OP)
#ifdef KWIN_FINDER_ENABLED
    KWIN_MAPPING_APIS(FILE_OP)
    FILE_OP(VirtualQuery,M_VirtualQuery,3)
    FILE_OP(VirtualProtect,M_VirtualProtect,4)
#endif
#undef FILE_OP
#endif
};
#undef USER32
#undef GDI32
#undef USERGDI
#undef PROCESS

static uint64_t resolve(void *ctx, const char *dll, const char *name, uint16_t ordinal) {
    struct run_gui *s=ctx;
    if (!s || !name || ordinal) return 0;
    if (!strcmp(dll, "kernel32.dll")) {
        if (!strcmp(name, "GetStdHandle")) return KWIN_BRIDGE_VA + KWIN_GETSTD_OFF;
        if (!strcmp(name, "WriteFile")) return KWIN_BRIDGE_VA + KWIN_WRITEFILE_OFF;
        if (!strcmp(name, "ExitProcess")) return KWIN_BRIDGE_VA + KWIN_EXITPROCESS_OFF;
    }
    for (u32 i = 0; i < sizeof(exports) / sizeof(*exports); ++i) {
        const struct export *e = &exports[i];
        if (!strcmp(dll, e->dll) && !strcmp(name, e->name)) {
            if (e->op==KWMSG_FormatMessageA || e->op==M_GetProcessHeap || e->op==M_HeapFree)
                s->needs_heap=true;
            return kwin_invoke_address(e->op);
        }
    }
    klog("KWIN-GUI: unsupported import %s!%s", dll, name);
    return 0;
}

/* Only this separately built GUI fixture is eligible for this predicate.
 * The Firefox profile instead requires its authenticated live guard. */
static bool fixture_target(void *ctx,const kwin_vm *owner,u64 dest) {
    const struct run_gui *s=ctx;
    if (!s || !s->fixture || s->vm!=owner || s->process.vm!=owner || !kwin_process_ready(&s->process) ||
        dest<s->fixture->image_base || dest-s->fixture->image_base>=s->fixture->image_size) return false;
    const u64 rva=dest-s->fixture->image_base;
    for (u32 j=0;j<s->fixture->section_count;j++) {
        const struct kwin_pe_section *part=&s->fixture->sections[j];
        if (rva>=part->rva && rva-part->rva<part->size &&
            (part->flags&(KWIN_PE_R|KWIN_PE_X|KWIN_PE_W))==(KWIN_PE_R|KWIN_PE_X))
            return kwin_vm_check(owner,dest,1,KWIN_VM_R|KWIN_VM_X);
    }
    return false;
}
static bool service(void *opaque, struct regs *r) {
    struct run_gui *s = opaque;
    const u64 op = r->rax;
    if (kwin_nls_op(op)) return kwin_nls_call(&s->nls,&s->process,r);
    if (kwin_topology_op(op)) return kwin_topology_call(&s->topology,&s->process,r);
    if (kwin_diagnostics_op(op)) return kwin_diagnostics_call(&s->diagnostics,&s->process,r);
    if (kwin_usage_op(op)) return kwin_usage_call(&s->usage,&s->process,r,
        r->rcx==UINT64_MAX?0:6);
    if (kwin_message_op(op)) return kwin_message_call(&s->message,&s->process,s->memory,r);
    if (kwin_winrt_op(op)) return kwin_winrt_call(&s->winrt,&s->process,r);
    if (kwin_userobjects_op(op)) return kwin_userobjects_call(&s->userobjects,&s->process,r);
    if (op == KWU_COMPLETE) return kwu_complete(s->vm, r);
    const struct export *e = NULL;
    for (u32 i = 0; i < sizeof(exports) / sizeof(*exports); ++i)
        if (exports[i].op == op) { e = &exports[i]; break; }
    u64 args[13];
    if (!e || !kwin_invoke_args13(s->vm, r, e->argc, args)) return false;
    if (op==M_GetProcessHeap || op==M_HeapFree)
        return kwin_memory_owned_by(s->memory,&s->process) && kwin_memory_call(s->memory,r);
#ifdef KWIN_READER_ENABLED
#ifdef KWIN_FINDER_ENABLED
    if ((op>=KWM_CreateFileMappingW && op<=KWM_UnmapViewOfFile) ||
        (op==KWF_CloseHandle && kwin_mapping_handle_kind(args[0])) ||
        (op==M_VirtualQuery && kwin_mapping_address(args[0]))) {
        u32 error;
        if (!kwin_mapping_dispatch(&s->mappings,s->vm,(u32)op,args,&r->rax,&error)) return false;
        return !error || kwin_process_write_error(&s->process,error);
    }
    if (op==M_VirtualQuery || op==M_VirtualProtect)
        return s->memory && kwin_memory_call(s->memory,r);
#endif
    if (op >= KWF_CreateFileW && op <= KWF_GetFileSize) {
        u32 error;
        if (!kwin_files_dispatch(&s->files, s->vm, (u32)op, args, &r->rax, &error)) return false;
        return !error || kwin_process_write_error(&s->process, error);
    }
#endif
    if (op >= 0x300) {
        u32 prev, err;
        if (!kwin_process_read_error(&s->process, &prev)) return false;
        err = prev;
        return kwin_time_dispatch(s->vm, r, &err) &&
               (err == prev || kwin_process_write_error(&s->process, err));
    }
    if (op >= 0x200) return kwin_process_call(&s->process, r);

    kwu_result out;
    do {
        memset(&out, 0, sizeof out);
        if (!(op < 0x180 ? kwu_call(s->vm, (u32)op, args, &out) :
                          kwg_call(s->vm, (u32)op, args, &out)))
            return false;
    } while (out.wait && kwin_wait_tick());
    if (out.wait) return false;
    if (out.error && !kwin_process_write_error(&s->process, out.error)) return false;
    r->rax = out.value;
    if (out.sync) return kwu_arm(s->vm, r, &out);
    if (out.proc)
        return kwin_invoke_callback(s->vm, r, out.proc, out.hwnd, out.msg, out.wp, out.lp);
    return true;
}

static bool gui_write(void *opaque, u64 address, u64 count) {
    struct run_gui *s = opaque;
    char buf[128];
    if (count > s->log_budget || count > sizeof buf || !kwin_vm_read(s->vm, buf, address, count))
        return false;
    s->log_budget -= (u32)count;
    for (u32 i = 0; i < count; ++i) {
        char c = buf[i];
        if (c == '\n' || s->line_len == sizeof s->line - 1) {
            s->line[s->line_len] = 0;
            klog("KWIN-GUI-STDOUT: %s", s->line);
            s->line_len = 0;
        }
        if (c != '\n' && c != '\r') s->line[s->line_len++] = c >= 32 && c <= 126 ? c : '?';
    }
    return true;
}

static bool map_pe(kwin_vm *vm, const struct kwin_pe_plan *p, const u8 *staged) {
    if (!kwin_vm_map(vm, p->image_base, p->headers_size, KWIN_VM_R, staged, p->headers_size))
        return false;
    for (u32 i = 0; i < p->section_count; ++i) {
        const struct kwin_pe_section *s = &p->sections[i];
        if (!s->size) continue;
        u32 perms = KWIN_VM_R | (s->flags & KWIN_PE_W ? KWIN_VM_W : 0) |
                               (s->flags & KWIN_PE_X ? KWIN_VM_X : 0);
        if (!kwin_vm_map(vm, p->image_base + s->rva, s->size, perms, staged + s->rva, s->size))
            return false;
    }
    return true;
}

static void run_gui_fixture(const u8 *binary, size_t length, const char *path, bool bitmap, const struct blkdev *ram, bool mapped) {
    (void)mapped;
    struct kwin_pe_plan plan;
    int pe = kwin_pe_parse(binary, length, &plan);
    if (!pe) pe = kwin_pe_check_start(&plan, true);
    if (pe || plan.image_base != IMAGE_BASE || plan.image_size > IMAGE_CAP || !plan.import_size) {
        klog("KWIN-GUI: PE rejected: %s", pe ? kwin_pe_error(pe) : "invalid fixture layout");
        return;
    }
    struct run_gui s = {.log_budget = 2048, .fixture=&plan};
    struct kwin_link_workspace *scratch = kmalloc_try(sizeof *scratch);
    u8 *image = kmalloc_try(plan.image_size);
    bool opened = false;
    if (!image || !scratch) { klog("KWIN-GUI: insufficient staging memory"); goto done; }
    pe = kwin_pe_stage(binary, length, &plan, IMAGE_BASE, image, plan.image_size);
    if (pe) { klog("KWIN-GUI: staging rejected: %s", kwin_pe_error(pe)); goto done; }
    enum kwin_link_status status = kwin_link_bind(&plan, image, plan.image_size, resolve, &s, scratch);
    if (status != KWIN_LINK_OK) { klog("KWIN-GUI: link rejected: %s", kwin_link_error(status)); goto done; }
    kfree(scratch);
    scratch = NULL;
    s.vm = kwin_vm_create();
    if (!s.vm || !map_pe(s.vm, &plan, image) ||
        !kwin_vm_map(s.vm, KWIN_BRIDGE_VA, KWIN_PE_PAGE, KWIN_VM_R | KWIN_VM_X,
                     kwin_bridge_page, KWIN_PE_PAGE) ||
        !kwin_invoke_map(s.vm) || !kwu_map_callbacks(s.vm) ||
        !kwin_nls_enable(&s.nls,s.vm) ||
        !kwin_winrt_enable(&s.winrt,s.vm) ||
        !kwin_message_enable(&s.message,s.vm) ||
        !kwin_topology_enable(&s.topology,s.vm) ||
        !kwin_diagnostics_enable(&s.diagnostics,s.vm) ||
        !kwin_usage_enable(&s.usage,s.vm) ||
        !kwin_userobjects_enable(&s.userobjects,s.vm) ||
        (bitmap && !kwg_map_bitmap_pool(s.vm)) ||
        !kwin_vm_map(s.vm, KWU_SCRATCH_VA, KWIN_PE_PAGE, KWIN_VM_R | KWIN_VM_W, NULL, 0) ||
        !kwin_vm_map(s.vm, STACK_AT, STACK_BYTES, KWIN_VM_R | KWIN_VM_W, NULL, 0) ||
        !kwin_process_fixture(&s.process, s.vm, path,
                               plan.image_base, plan.image_size, plan.entry_rva, STACK_AT, STACK_TOP) ||
        ((s.needs_heap || mapped) && !(s.memory=kwin_memory_open(&s.process,plan.image_size))) ||
#ifdef KWIN_FINDER_ENABLED
        (mapped && !kwin_mapping_reserve(&s.mappings,s.vm,&s.files)) ||
#endif
        !kwin_vm_seal(s.vm) || !kwin_process_ready(&s.process) ||
        !kwin_nls_guard(&s.nls,&s,fixture_target)) {
        klog("KWIN-GUI: process mapping failed");
        goto done;
    }
    kfree(image);
    image = NULL;

#ifdef KWIN_READER_ENABLED
    if (ram && !kwin_files_snapshot(&s.files, s.vm, ram)) {
        klog("KWIN-GUI: reader snapshot unavailable");
        goto done;
    }
#endif
    u64 entry = plan.image_base + plan.entry_rva;
    u64 sp = s.process.layout.rsp;
    if (!kwin_vm_check(s.vm, entry, 1, KWIN_VM_R | KWIN_VM_X) ||
        !kwin_vm_check(s.vm, sp, 40, KWIN_VM_R | KWIN_VM_W) ||
        kwin_vm_check(s.vm, sp, 1, KWIN_VM_X) ||
        kwin_vm_check(s.vm, STACK_AT - KWIN_PE_PAGE, 1, KWIN_VM_R) ||
        kwin_vm_check(s.vm, entry, 1, KWIN_VM_W) || !kwu_open(s.vm)) {
        klog("KWIN-GUI: entry guard or desktop initialization failed");
        goto done;
    }
    opened = true;
    const struct kwin_enter_options options = {
        .service = service, .teb = s.process.layout.teb, .usage = &s.usage,
        .tick_limit = 120 * 250, .call_limit = 65536,
    };
    kwin_result r;
    klog("KWIN-GUI: started");
    int rc = kwin_enter_ex(kwin_vm_cr3(s.vm), entry, sp, gui_write, &s, &r, &options);
    if (s.line_len) { s.line[s.line_len] = 0; klog("KWIN-GUI-STDOUT: %s", s.line); }
    kwu_counters counts = {0};
    kwu_stats(s.vm, &counts);
    klog("KWIN-GUI: exit rc=%d cpl=%u code=%lu vec=%lu err=%lx rip=%lx cr2=%lx calls=%lu",
         rc, (unsigned)(r.cs & 3), r.exit_code, r.vector, r.error, r.rip, r.cr2, r.calls);
#ifdef KWIN_READER_ENABLED
    if (ram) {
        const struct kwin_file_stats *f=&s.files.stats;
        klog("KWIN-GUI: files open=%u closed=%u reads=%u seeks=%u bytes=%lu denied=%u",
             f->opened,f->closed,f->reads,f->seeks,f->bytes,f->denied);
    }
#endif
#ifdef KWIN_FINDER_ENABLED
    if (mapped) {
        const struct kwin_mapping_stats *m=&s.mappings.stats;
        klog("KWIN-GUI: maps create=%u closed=%u mapped=%u unmapped=%u queries=%u bytes=%lu denied=%u",
             m->created,m->closed,m->mapped,m->unmapped,m->queries,m->bytes,m->denied);
    }
#endif
    klog("KWIN-GUI: lifecycle depth=%u peak=%u cancelled=%u", counts.depth, counts.peak_depth, counts.cancelled);
    klog("KWIN-GUI: counts create=%u show=%u paint=%u input=%u close=%u dispatch=%u rejected=%u dropped=%u",
         counts.created, counts.shown, counts.painted, counts.input, counts.closed,
         counts.dispatched, counts.rejected, counts.dropped);

done:
    if (opened) kwu_close(s.vm);
#ifdef KWIN_READER_ENABLED
#ifdef KWIN_FINDER_ENABLED
    if (!kwin_mapping_release(&s.mappings)) klog("KWIN-GUI: map teardown error");
#endif
    kwin_files_release(&s.files);
#endif
    kwin_nls_release(&s.nls);
    kwin_winrt_release(&s.winrt);
    kwin_message_release(&s.message);
    kwin_topology_release(&s.topology);
    kwin_diagnostics_release(&s.diagnostics);
    kwin_usage_release(&s.usage);
    kwin_memory_close(s.memory);
    kwin_userobjects_release(&s.userobjects);
    kwin_process_release(&s.process);
    kwin_vm_destroy(s.vm);
    if (scratch) kfree(scratch);
    if (image) kfree(image);
}

#endif

void kwin_gui_lab(void) {
#ifdef KWIN_GUI_LAB_ENABLED
    run_gui_fixture(kwin_gui_pe, sizeof kwin_gui_pe, "C:\\KamenOS\\Signal.exe", false, NULL, false);
#endif
}

void kwin_viewer_lab(void) {
#if defined(KWIN_GUI_LAB_ENABLED) && defined(KWIN_VIEWER_ENABLED)
    run_gui_fixture(kwin_viewer_pe, sizeof kwin_viewer_pe, "C:\\KamenOS\\Viewer.exe", true, NULL, false);
#endif
}

void kwin_reader_lab(const struct blkdev *boot_ram) {
#if defined(KWIN_GUI_LAB_ENABLED) && defined(KWIN_READER_ENABLED)
    if (boot_ram)
        run_gui_fixture(kwin_reader_pe, sizeof kwin_reader_pe, "C:\\KamenOS\\Reader.exe", false, boot_ram, false);
#endif
}

void kwin_finder_lab(const struct blkdev *boot_ram) {
#if defined(KWIN_GUI_LAB_ENABLED) && defined(KWIN_FINDER_ENABLED)
    if (boot_ram)
        run_gui_fixture(kwin_finder_pe, sizeof kwin_finder_pe, "C:\\KamenOS\\Finder.exe", false, boot_ram, true);
#endif
}
