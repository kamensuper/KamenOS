/* Exactly one parent and one prevalidated child PE under separate CR3s.
 * Control objects and pipe contents are supervisor-owned, never user pages. */
#pragma once
#include "kwin_enter.h"
#include "kwin_process.h"

#define KWIN_PIPE_APIS(X)                       \
    X(WaitForSingleObject,  0x345,  2)         \
    X(CreatePipe,           0x350,  4)         \
    X(SetHandleInformation, 0x351,  3)         \
    X(CreateProcessW,       0x352, 10)         \
    X(GetExitCodeProcess,   0x353,  2)         \
    X(ExitProcess,          0x354,  1)         \
    X(GetStdHandle,         0x355,  1)         \
    X(GetHandleInformation, 0x356,  2)         \
    X(ReadFile,             0x361,  5)         \
    X(CloseHandle,          0x364,  1)         \
    X(WriteFile,            0x368,  5)

#define KWIN_FERRY_IMAGE "C:\\KamenOS\\Ferry.exe"
#define KWIN_FERRY_PRIVATE UINT64_C(0x4b000000)

struct kwin_ferry;
struct kwin_pipe_stats {
    u32 switches, observed, count[2], launched, inherited, retired, open_handles;
    u32 sent, received, stalled, wakeups, broken, bad_handle, denied, bad_buffer;
    u32 child_code, fault_vector, fault_error;
    u64 child_rip, fault_address;
};
struct kwin_ferry *kwin_ferry_open(struct kwin_process *parent, struct kwin_process *child,
                                  u64 entry);
void kwin_ferry_close(struct kwin_ferry *s, struct kwin_pipe_stats *report);
bool kwin_ferry_schedule(void *ctx, struct regs *r, u8 *fx, struct kwin_resume *next);
bool kwin_ferry_call(void *ctx, struct regs *r);
bool kwin_ferry_fault(void *ctx, const struct regs *r, u64 address);
bool kwin_pipe_handle_kind(u64 h);
