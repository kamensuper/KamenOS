/* KamenOS: one private Win64 process. No kernel current-process singleton.
 * All syscall pointers are guest VAs, copied via the sealed VM interface.
 * This module does not interpret file names as host or kernel paths. */
#include "kwin_process.h"

/* Kept in a freestanding translation unit which the host tests also build. */
#include "../compat/startup/kwin_startup.c"

_Static_assert(offsetof(struct regs, cs) == 144, "CPL transition frame for isr.S");
_Static_assert(KWIN_VM_PAGE_SIZE == PAGE, "guest startup page size");
_Static_assert(KWIN_PROCESS_TLS_SIZE == 64, "TEB.TlsSlots capacity");
_Static_assert(KWIN_PROCESS_ENV_SLOTS <= 32, "environment snapshot occupancy");
#define PROC_ID(name, id) PROC_##name = id,
enum process_service { KWIN_PROCESS_APIS(PROC_ID) };
#undef PROC_ID

/* DWORD failures and service values are zero-extended. Pseudo HANDLES are
 * pointer-width negative constants, never pointers into KamenOS. */
#define THIS_PROCESS UINT64_MAX
#define THIS_THREAD (UINT64_MAX - 1)
enum {
    PROC_BAD_HANDLE = 6, PROC_NO_MEMORY = 8, PROC_BAD_ARGUMENT = 87,
    PROC_NO_ENV = 203, PROC_NO_ACCESS = 998, PROC_NO_SLOTS = 259,
    LAST_ERROR_OFFSET = 0x68, TLS_OFFSET = 0x1480
};

static bool valid_proc(const struct kwin_process *p) {
    return p && p->vm && p->snapshot && p->layout.teb && p->layout.bytes;
}

static u64 total_span(const struct kwin_startup_layout *l) {
    return l->bytes + KWIN_PROCESS_ENV_SLOTS * (u64)l->environment_bytes;
}

static bool check_stack(const kwin_vm *vm, u64 limit, u64 top) {
    return kwin_vm_check(vm, limit, top - limit, KWIN_VM_R | KWIN_VM_W) &&
           !kwin_vm_check(vm, limit - PAGE, PAGE, KWIN_VM_R);
}

bool kwin_process_map(struct kwin_process *p, kwin_vm *vm,
                      const struct kwin_startup_request *req) {
    if (!p || p->snapshot || p->vm || !vm || kwin_vm_cr3(vm)) return false;
    struct kwin_startup_layout l;
    if (kwin_startup_measure(req, &l) != KWIN_STARTUP_OK) return false;
    const u64 span = total_span(&l);
    const u64 length = (span + PAGE - 1) & ~(u64)(PAGE - 1);
    /* Include the reserved environment copies, even if an image's gap
     * happens to be unmapped. Never encroach on the stack's guard. */
    if (!extent(l.teb, length) ||
        overlap(l.teb, length, req->stack_limit - PAGE,
                req->stack_top - req->stack_limit + PAGE) ||
        overlap(l.teb, length, req->image_base, req->image_bytes) ||
        !kwin_vm_check(vm, req->image_base, 1, KWIN_VM_R) ||
        !check_stack(vm, req->stack_limit, req->stack_top)) return false;
    for (size_t i = 0; i < req->module_count; ++i) {
        const struct kwin_startup_module *m = &req->modules[i];
        if (overlap(l.teb, length, m->base, m->image_size) ||
            !kwin_vm_check(vm, m->base, 1, KWIN_VM_R) ||
            (m->entry_rva && !kwin_vm_check(vm, m->base + m->entry_rva, 1,
                                             KWIN_VM_X | KWIN_VM_R))) return false;
    }
    u8 *snapshot = kmalloc_try(l.bytes);
    if (!snapshot) return false;
    if (kwin_startup_pack(req, snapshot, l.bytes, &l) != KWIN_STARTUP_OK ||
        !kwin_vm_map(vm, l.teb, span, KWIN_VM_R | KWIN_VM_W, snapshot, l.bytes)) {
        kfree(snapshot);
        return false;
    }
    /* The guest's process parameters retain the RTL-style trailing slash.
     * GetCurrentDirectoryW omits it except for a root path such as C:\ .
     * Prepare the private snapshot for that call, never copy a guest-
     * mutated PEB pointer into trusted state. */
    if (l.directory_bytes > 6)
        put16(snapshot + (l.directory - l.teb) + l.directory_bytes - 2, 0);
    *p = (struct kwin_process){
        .vm = vm, .layout = l, .image_base = req->image_base,
        .stack_limit = req->stack_limit, .stack_top = req->stack_top,
        .pid = req->pid, .tid = req->tid, .snapshot = snapshot
    };
    return true;
}

bool kwin_process_fixture(struct kwin_process *p, kwin_vm *vm, const char *path,
                          u64 image_base, u32 image_size, u32 entry_rva,
                          u64 stack_limit, u64 stack_top) {
    static const char *const argv[] = { "--diagnostic" };
    static const char *const envp[] = {
        "KAMENOS=1", "PROCESSOR_ARCHITECTURE=AMD64", "USERPROFILE=C:\\KamenOS",
        "TEMP=C:\\KamenOS\\Temp", "TMP=C:\\KamenOS\\Temp"
    };
    const struct kwin_startup_module main = {path, image_base, image_size, entry_rva};
    const struct kwin_startup_request req = {
        .base = KWIN_PROCESS_BASE, .image_base = image_base, .image_bytes = image_size,
        .stack_limit = stack_limit, .stack_top = stack_top, .pid = 1001, .tid = 2002,
        .image_path = path, .directory = "C:\\KamenOS",
        .args = argv, .arg_count = ARRAY_LEN(argv), .env = envp, .env_count = ARRAY_LEN(envp),
        .modules = &main, .module_count = 1
    };
    return kwin_process_map(p, vm, &req);
}

bool kwin_process_ready(const struct kwin_process *p) {
    /* VM mappings have mutually exclusive W/X, enforced per page by
     * kwin_vm_check. Validate the entire startup span rather than page 0. */
    return valid_proc(p) && kwin_vm_cr3(p->vm) &&
           kwin_vm_check(p->vm, p->layout.teb, total_span(&p->layout), KWIN_VM_R | KWIN_VM_W) &&
           check_stack(p->vm, p->stack_limit, p->stack_top) &&
           kwin_vm_check(p->vm, p->image_base, 1, KWIN_VM_R);
}

void kwin_process_release(struct kwin_process *p) {
    if (!p) return;
    if (p->snapshot) {
        memset(p->snapshot, 0, p->layout.bytes);
        kfree(p->snapshot);
    }
    *p = (struct kwin_process){0};
}

static u64 current_teb(const struct kwin_process *p) {
    return p->active ? p->active->teb : p->layout.teb;
}
static u32 current_tid(const struct kwin_process *p) {
    return p->active ? p->active->tid : p->tid;
}

bool kwin_process_read_error(const struct kwin_process *p, u32 *error) {
    return error && valid_proc(p) &&
           kwin_vm_read(p->vm, error, current_teb(p) + LAST_ERROR_OFFSET, sizeof(*error));
}
bool kwin_process_write_error(struct kwin_process *p, u32 error) {
    return valid_proc(p) &&
           kwin_vm_write(p->vm, current_teb(p) + LAST_ERROR_OFFSET, &error, sizeof(error));
}

static bool fail_call(struct kwin_process *p, struct regs *r, u32 error, u64 result) {
    r->rax = result;
    return kwin_process_write_error(p, error);
}
static u16 load_word(const u8 *s) { return (u16)(s[0] | (u16)s[1] << 8); }

/* count excludes the terminating NUL. src includes it, even for empty
 * values. Avoid copying any prefix on undersized or invalid buffers. */
static bool output_wide(struct kwin_process *p, struct regs *r,
                        u64 va, u32 capacity, const u8 *src, u32 count) {
    if (capacity <= count) { r->rax = count + 1; return true; }
    if (!kwin_vm_write(p->vm, va, src, (count + 1) * 2))
        return fail_call(p, r, PROC_NO_ACCESS, 0);
    r->rax = count;
    return count || kwin_process_write_error(p, 0);
}

/* No user-provided lengths, pointers or list terminators govern walks of
 * these private bytes. Keys are ASCII-folded according to startup policy. */
static bool query_env(struct kwin_process *p, struct regs *r) {
    u8 name[128];
    u32 n = 0;
    for (;;) {
        u16 ch;
        if (!kwin_vm_read(p->vm, &ch, r->rcx + 2 * n, 2))
            return fail_call(p, r, PROC_NO_ACCESS, 0);
        if (!ch) break;
        if (n == sizeof(name) - 1 || ch >= 128 || ch == '=')
            return fail_call(p, r, PROC_NO_ENV, 0);
        name[n++] = fold((u8)ch);
    }
    if (!n) return fail_call(p, r, PROC_NO_ENV, 0);
    const u8 *block = p->snapshot + (p->layout.environment - p->layout.teb);
    const u32 units = p->layout.environment_bytes / 2;
    u32 i = 0;
    while (i < units && load_word(block + 2 * i)) {
        u32 j = 0;
        bool equal = true;
        for (; i < units; ++i) {
            u16 ch = load_word(block + 2 * i);
            if (ch == '=') break;
            if (!ch) return false;
            if (j >= n || fold((u8)ch) != name[j]) equal = false;
            ++j;
        }
        if (i == units) return false;
        u32 start = ++i;
        while (i < units && load_word(block + 2 * i)) ++i;
        if (i == units) return false;
        if (equal && n == j)
            return output_wide(p, r, r->rdx, (u32)r->r8, block + 2 * start, i - start);
        ++i;
    }
    return fail_call(p, r, PROC_NO_ENV, 0);
}

static bool environment_copy(struct kwin_process *p, struct regs *r, bool release) {
    u32 size = p->layout.environment_bytes;
    const u8 *src = p->snapshot + (p->layout.environment - p->layout.teb);
    for (unsigned i = 0; i < KWIN_PROCESS_ENV_SLOTS; ++i) {
        u32 bit = 1u << i;
        u64 address = p->layout.teb + p->layout.bytes + i * size;
        if (release) {
            if (!(p->env_in_use & bit) || address != r->rcx) continue;
            p->env_in_use &= ~bit;
            r->rax = 1;
        } else {
            if (p->env_in_use & bit) continue;
            if (!kwin_vm_write(p->vm, address, src, size)) return false;
            p->env_in_use |= bit;
            r->rax = address;
        }
        return true;
    }
    return fail_call(p, r, release ? PROC_BAD_ARGUMENT : PROC_NO_MEMORY, 0);
}

static bool tls_slot(struct kwin_process *p, struct regs *r) {
    u32 index = (u32)r->rcx;
    u64 data = 0;
    if (r->rax == PROC_TlsAlloc) {
        for (index = 0; index < KWIN_PROCESS_TLS_SIZE; ++index)
            if (!(p->tls_allocated & (UINT64_C(1) << index))) break;
        if (index == KWIN_PROCESS_TLS_SIZE)
            return fail_call(p, r, PROC_NO_SLOTS, UINT32_MAX);
    } else if (index >= KWIN_PROCESS_TLS_SIZE || !(p->tls_allocated & (UINT64_C(1) << index))) {
        return fail_call(p, r, PROC_BAD_ARGUMENT, 0);
    }
    u64 va = current_teb(p) + TLS_OFFSET + 8 * index;
    if (r->rax == PROC_TlsGetValue) {
        return kwin_vm_read(p->vm, &r->rax, va, sizeof(r->rax)) &&
               kwin_process_write_error(p, 0); /* even for non-NULL success */
    }
    if (r->rax == PROC_TlsSetValue) data = r->rdx; /* opaque, never dereferenced */
    if (!kwin_vm_write(p->vm, va, &data, sizeof(data))) return false;
    if (r->rax == PROC_TlsAlloc) {
        p->tls_allocated |= UINT64_C(1) << index;
        r->rax = index;
    } else {
        if (r->rax == PROC_TlsFree) p->tls_allocated &= ~(UINT64_C(1) << index);
        r->rax = 1;
    }
    return true;
}

bool kwin_process_call(struct kwin_process *p, struct regs *r) {
    if (!r || !valid_proc(p) || !kwin_vm_cr3(p->vm)) return false;
    switch (r->rax) {
    case PROC_GetCurrentProcessId: r->rax = p->pid; return true;
    case PROC_GetCurrentThreadId: r->rax = current_tid(p); return true;
    case PROC_GetCurrentProcess: r->rax = THIS_PROCESS; return true;
    case PROC_GetCurrentThread: r->rax = THIS_THREAD; return true;
    case PROC_GetProcessId:
        if (r->rcx != THIS_PROCESS) return fail_call(p, r, PROC_BAD_HANDLE, 0);
        r->rax = p->pid; return true;
    case PROC_GetThreadId: case PROC_GetProcessIdOfThread:
        if (r->rcx != THIS_THREAD) return fail_call(p, r, PROC_BAD_HANDLE, 0);
        r->rax = r->rax == PROC_GetThreadId ? current_tid(p) : p->pid;
        return true;
    case PROC_GetLastError: {
        u32 error;
        if (!kwin_process_read_error(p, &error)) return false;
        r->rax = error;
        return true;
    }
    case PROC_SetLastError:
        r->rax = 0;
        return kwin_process_write_error(p, (u32)r->rcx);
    case PROC_GetCommandLineW: r->rax = p->layout.command_line; return true;
    case PROC_GetCurrentDirectoryW: {
        const u32 n = p->layout.directory_bytes / 2;
        const u8 *dir = p->snapshot + (p->layout.directory - p->layout.teb);
        return output_wide(p, r, r->rdx, (u32)r->rcx, dir, n > 3 ? n - 1 : n);
    }
    case PROC_GetEnvironmentVariableW: return query_env(p, r);
    case PROC_GetEnvironmentStringsW: return environment_copy(p, r, false);
    case PROC_FreeEnvironmentStringsW: return environment_copy(p, r, true);
    case PROC_TlsAlloc: case PROC_TlsGetValue: case PROC_TlsSetValue: case PROC_TlsFree:
        return tls_slot(p, r);
    case PROC_GetStartupInfoW: {
        /* No inherited display options, reserved data, or STARTF_* overrides. */
        u8 data[104] = {0};
        put32(data, sizeof(data));
        if (!kwin_vm_write(p->vm, r->rcx, data, sizeof(data)))
            return fail_call(p, r, PROC_NO_ACCESS, 0);
        r->rax = 0;
        return true;
    }
    case PROC_GetCurrentThreadStackLimits:
        if (!kwin_vm_check(p->vm, r->rcx, 8, KWIN_VM_W) ||
            !kwin_vm_check(p->vm, r->rdx, 8, KWIN_VM_W))
            return fail_call(p, r, PROC_NO_ACCESS, 0);
        r->rax = 0;
        return kwin_vm_write(p->vm, r->rcx, p->active ? &p->active->stack_limit : &p->stack_limit, 8) &&
               kwin_vm_write(p->vm, r->rdx, p->active ? &p->active->stack_top : &p->stack_top, 8);
    default: return false;
    }
}
