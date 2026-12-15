/* One private KamenOS Win64 process and primary thread. The kernel object is
 * never exposed to the guest. The TEB/PEB are user bytes, not trusted input. */
#pragma once
#include "kwin_vm.h"
#include "kwin_process_ids.h"
#include "../compat/startup/kwin_startup.h"
#define KWIN_PROCESS_BASE 0x50000000ull
#define KWIN_PROCESS_TLS_SIZE 64u
#define KWIN_PROCESS_ENV_SLOTS 4u

/* Thread-local view, only set by the kernel's trusted scheduler.
 * layout.teb remains the immutable base for the startup snapshot. */
struct kwin_thread_view { u64 teb, stack_limit, stack_top; u32 tid; };
struct kwin_process {
    kwin_vm *vm;
    struct kwin_startup_layout layout;
    u64 image_base, stack_limit, stack_top;
    u32 pid, tid;
    u64 tls_allocated;
    u8 *snapshot;
    u32 env_in_use;
    const struct kwin_thread_view *active;
};
/* Call after mapping the image and stack but BEFORE sealing. Initialize p={0}.
 * The caller must destroy the VM if construction fails. Release the host-side
 * process before destroying the VM. Never call from an ISR / while executing. */
bool kwin_process_map(struct kwin_process *p, kwin_vm *vm,
                      const struct kwin_startup_request *req);
bool kwin_process_fixture(struct kwin_process *p, kwin_vm *vm, const char *path,
                          u64 image_base, u32 image_size, u32 entry_rva,
                          u64 stack_limit, u64 stack_top);
bool kwin_process_ready(const struct kwin_process *p);
void kwin_process_release(struct kwin_process *p);
/* Registers are a trusted trap frame holding UNTRUSTED GPR values. Unknown
 * service ids / backend failures return false. API failures return true, set
 * the documented failure value and update the guest TEB LastErrorValue. */
bool kwin_process_call(struct kwin_process *p, struct regs *r);
bool kwin_process_read_error(const struct kwin_process *p, u32 *error);
bool kwin_process_write_error(struct kwin_process *p, u32 error);
