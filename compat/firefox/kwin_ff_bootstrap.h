/* Private launcher services: one CPU, sealed Win64 process, no sibling
 * access, no host memory, no executable allocation and no API wildcard. */
#pragma once
#include "kwin_memory.h"
#include "kwin_invoke.h"

#define KWIN_FF_BOOT_APIS(X)                                           \
    X(NtQueryVirtualMemory,          0x2a0,6,NT)                       \
    X(NtReadVirtualMemory,           0x2a1,5,NT)                       \
    X(RtlNtStatusToDosError,         0x2a2,1,NT)                       \
    X(RtlQueryPerformanceCounter,    0x2a3,1,NT)                       \
    X(ReadProcessMemory,             0x2a4,5,KERNEL)                   \
    X(VirtualAllocEx,                0x2a5,5,KERNEL)                   \
    X(VirtualFreeEx,                 0x2a6,4,KERNEL)                   \
    X(VirtualProtectEx,              0x2a7,5,KERNEL)                   \
    X(IsBadReadPtr,                  0x2a8,2,KERNEL)                   \
    X(GetSystemInfo,                 0x2a9,1,KERNEL|SYSINFO)           \
    X(GetNativeSystemInfo,           0x2aa,1,KERNEL)                   \
    X(GetCurrentProcessorNumber,     0x2ab,0,KERNEL)                   \
    X(FlushProcessWriteBuffers,      0x2ac,0,KERNEL)                   \
    X(RtlPcToFileHeader,             0x2ad,2,KERNEL)                   \
    X(EncodePointer,                 0x2ae,1,KERNEL|UTIL)              \
    X(DecodePointer,                 0x2af,1,KERNEL)                   \
    X(InitializeSListHead,           0x2b0,1,KERNEL|INTERLOCKED)       \
    X(InterlockedPushEntrySList,     0x2b1,2,KERNEL)                   \
    X(InterlockedFlushSList,         0x2b2,1,KERNEL)                   \
    X(GetCurrentPackageFullName,     0x2b3,2,KERNEL)                   \
    X(LocalFree,                     0x2b4,1,KERNEL|HEAP)              \
    X(QueryUnbiasedInterruptTime,    0x2b5,1,REALTIME)                 \
    X(QueryUnbiasedInterruptTimePrecise,0x2b6,1,REALTIME1)             \
    X(GetSystemTimePreciseAsFileTime,0x2b7,1,KERNEL)                   \
    X(FlushInstructionCache,         0x2b8,3,KERNEL|THREADS1)
#define KFB_ID(name,op,arity,host) KFB_##name=op,
enum kwin_ff_boot_op { KWIN_FF_BOOT_APIS(KFB_ID) };
#undef KFB_ID

struct kwin_ff_boot {
    kwin_vm *owner;
    u64 key; /* lazy, private per VM; never seeded from PID, a clock, or a VA */
};
bool kwin_ff_boot_enable(struct kwin_ff_boot *s,kwin_vm *vm);
void kwin_ff_boot_release(struct kwin_ff_boot *s);
bool kwin_ff_boot_op(u64 op);
u64 kwin_ff_boot_import(const struct kwin_ff_boot *s,const char *dll,
                        const char *name,u16 ordinal);
bool kwin_ff_boot_call(struct kwin_ff_boot *s,struct kwin_process *p,
                       struct kwin_memory *memory,struct regs *r);
