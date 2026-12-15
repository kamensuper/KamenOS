/* Process-private WinRT reference strings and COM apartment for the
 * sole primary thread. No system class servers are installed. */
#pragma once
#include "kwin_process.h"
#include "kwin_invoke.h"
#define KWIN_WINRT_STRINGS "api-ms-win-core-winrt-string-l1-1-0.dll"
#define KWIN_WINRT_RO      "api-ms-win-core-winrt-l1-1-0.dll"
#define KWIN_WINRT_COM     "ole32.dll"
#define KWIN_WINRT_APIS(X)                                           \
    X(KWIN_WINRT_STRINGS,WindowsCreateStringReference,0x179,4)         \
    X(KWIN_WINRT_RO,RoGetActivationFactory,0x17a,3)                    \
    X(KWIN_WINRT_COM,CoInitializeEx,0x17c,2)                           \
    X(KWIN_WINRT_COM,CoUninitialize,0x17d,0)                           \
    X(KWIN_WINRT_COM,CoInitialize,0x17e,1)
#define KWR_ENUM(dll,name,id,nargs) KWR_##name=id,
enum kwin_winrt_op { KWIN_WINRT_APIS(KWR_ENUM) };
#undef KWR_ENUM
struct kwin_winrt {
    kwin_vm *owner;
    const struct kwin_process *process;
    u32 count,tid,model;
};
bool kwin_winrt_enable(struct kwin_winrt *,kwin_vm *);
void kwin_winrt_release(struct kwin_winrt *);
bool kwin_winrt_op(u64 op);
u64 kwin_winrt_import(const struct kwin_winrt *,const char *dll,const char *name,u16 ordinal);
bool kwin_winrt_call(struct kwin_winrt *,struct kwin_process *,struct regs *);
