/*
 * Bounded, single-user-thread USER32 surface for the KamenOS Win64 lab.
 * X(name, argument_count) is the central import AND marshalling list.
 * Keep selectors stable: append new exports, never insert or reorder them.
 */
#pragma once
#ifndef __ASSEMBLER__
#include "win_gui.h"
#endif
#ifdef KWG_GEOMETRY_API
#define KWU_GEOMETRY_OPS(X)                \
    X(SetFocus, 1)                         \
    X(SetActiveWindow, 1)                  \
    X(SetForegroundWindow, 1)              \
    X(GetCursorPos, 1)                     \
    X(ClientToScreen, 2)                   \
    X(ScreenToClient, 2)                   \
    X(GetWindowRect, 2)                    \
    X(MapWindowPoints, 4)
#else
#define KWU_GEOMETRY_OPS(X)
#endif
#define KWU_BASE 0x100
#define KWU_COMPLETE 0x17f
#define KWU_DISPLAY_VA 0x60ffc000
#define KWU_GATE_VA 0x60ffd000
#define KWU_GATE_AFTER 10
#define KWU_SCRATCH_VA 0x60ffe000
#define KWU_OPS(X)                         \
    X(RegisterClassW, 1)                   \
    X(RegisterClassExW, 1)                 \
    X(UnregisterClassW, 2)                 \
    X(CreateWindowExW, 12)                 \
    X(ShowWindow, 2)                       \
    X(UpdateWindow, 1)                     \
    X(GetMessageW, 4)                      \
    X(PeekMessageW, 5)                     \
    X(TranslateMessage, 1)                 \
    X(DispatchMessageW, 1)                 \
    X(DefWindowProcW, 4)                   \
    X(PostMessageW, 4)                     \
    X(SendMessageW, 4)                     \
    X(PostQuitMessage, 1)                  \
    X(DestroyWindow, 1)                    \
    X(GetClientRect, 2)                    \
    X(BeginPaint, 2)                       \
    X(EndPaint, 2)                         \
    X(InvalidateRect, 3)                   \
    X(ValidateRect, 2)                     \
    X(GetDC, 1)                            \
    X(ReleaseDC, 2)                        \
    X(IsWindow, 1)                         \
    X(IsWindowVisible, 1)                  \
    X(SetWindowTextW, 2)                   \
    X(GetWindowTextW, 3)                   \
    X(GetWindowTextLengthW, 1)             \
    X(GetClassNameW, 3)                    \
    X(SetWindowLongPtrW, 3)                \
    X(GetWindowLongPtrW, 2)                \
    X(MoveWindow, 6)                       \
    X(GetMessageTime, 0)                   \
    X(GetMessagePos, 0)                    \
    X(IsWindowUnicode, 1)                  \
    X(GetUpdateRect, 3)                    \
    X(SetTimer, 4)                         \
    X(KillTimer, 2)                        \
    X(WaitMessage, 0)                      \
    X(GetFocus, 0)                         \
    X(GetActiveWindow, 0)                  \
    X(GetForegroundWindow, 0)              \
    X(CallWindowProcW, 5)                  \
    X(FindWindowW, 2)                      \
    X(GetDesktopWindow, 0)                 \
    X(GetWindowLongW, 2)                   \
    X(SetWindowLongW, 3)                   \
    X(GetKeyState, 1)                      \
    X(GetKeyboardState, 1)                 \
    X(GetAsyncKeyState, 1)                 \
    KWU_GEOMETRY_OPS(X)                    \
    X(SetRect, 5)                          \
    X(SetRectEmpty, 1)                     \
    X(CopyRect, 2)                         \
    X(IsRectEmpty, 1)                      \
    X(PtInRect, 2)                         \
    X(OffsetRect, 3)                       \
    X(InflateRect, 3)                      \
    X(IntersectRect, 3)                    \
    X(UnionRect, 3)                        \
    X(EqualRect, 2)                        \
    X(SetPropW, 3)                         \
    X(GetPropW, 2)                         \
    X(RemovePropW, 2)                      \
    X(RegisterWindowMessageW, 1)           \
    X(GetSystemMetrics, 1)                 \
    X(GetDoubleClickTime, 0)               \
    X(SystemParametersInfoW, 4)            \
    X(SystemParametersInfoA, 4)            \
    X(MonitorFromPoint, 2)                 \
    X(MonitorFromRect, 2)                  \
    X(MonitorFromWindow, 2)                \
    X(GetMonitorInfoW, 2)                  \
    X(GetMonitorInfoA, 2)                  \
    X(EnumDisplayMonitors, 4)              \
    X(EnumDisplayDevicesW, 4)              \
    X(EnumDisplaySettingsW, 3)             \
    X(EnumDisplaySettingsExW, 4)           \
    X(GetQueueStatus, 1)                   \
    X(MsgWaitForMultipleObjects, 5)        \
    X(MsgWaitForMultipleObjectsEx, 5)      \
    X(GetInputState, 0)                    \
    X(GetClassInfoW, 3)                     \
    X(GetClassLongPtrW, 2)                  \
    X(GetClassWord, 2)                      \
    X(FindWindowExW, 4)

#ifndef __ASSEMBLER__
#include "kwin_vm.h"

#define KWU_SELECTOR(name, argc) KWU_##name,
enum kwu_selector {
    KWU_RESERVED = KWU_BASE - 1,
    KWU_OPS(KWU_SELECTOR)
    KWU_END
};
#undef KWU_SELECTOR

typedef struct kwu_result {
    u64 value;                           /* returned in RAX, unless proc or wait */
    u64 proc, hwnd, msg, wp, lp;         /* optional CPL3 Win64 tailcall */
    u32 error;                           /* 0 = preserve the guest's last error */
    u32 sync;                            /* nonzero: synchronous continuation */
    bool wait;                           /* no message: idle then retry, bounded */
} kwu_result;

/* Open only on a trusted VM. No pointers to guest state are held, just
 * checked virtual addresses. Close at every exit path before freeing vm. */
typedef struct { u32 created, shown, painted, closed, dispatched, input, rejected, dropped; u32 depth, peak_depth, cancelled; } kwu_counters;
void kwu_stats(kwin_vm *vm, kwu_counters *out);
bool kwu_map_callbacks(kwin_vm *vm);
/* Called only for a checked guest thunk. On a synchronous callback, install
 * a fresh private guest frame. Restore the original caller only on a matching
 * completion syscall from the exact RX return gate and original guest VM. */
bool kwu_arm(kwin_vm *vm, struct regs *r, const kwu_result *out);
bool kwu_complete(kwin_vm *vm, struct regs *r);
bool kwu_open(kwin_vm *vm);
/* The optional signed program adapter supplies an exact callback authority.
 * Never use a broad executable-section grant as a signed programme guard. */
typedef bool (*kwu_target_fn)(void *ctx,const kwin_vm *owner,u64 dest);
bool kwu_open_guarded(kwin_vm *vm,kwu_target_fn approved,void *ctx);
void kwu_close(kwin_vm *vm);
bool kwu_call(kwin_vm *vm, u32 op, const u64 args[12], kwu_result *out);
#endif
