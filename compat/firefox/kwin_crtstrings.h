/* Exact launcher contracts. One supervisor-owned zeroed instance per VM.
 * The initial C locale is mandatory; no foreign heap or error cell may be
 * supplied by a guest, and no function publishes execution permission. */
#pragma once
#include "kwin_invoke.h"
#include "kwin_memory.h"
#define KWIN_CRTSTR_APIS(X) \
    X(_stricmp           ,0x390,2,STRING) \
    X(_wcsnicmp          ,0x391,3,STRING) \
    X(strcpy             ,0x392,2,STRING) \
    X(strlen             ,0x393,1,STRING) \
    X(towlower           ,0x394,1,STRING) \
    X(wcscpy             ,0x395,2,STRING) \
    X(wcscpy_s           ,0x396,3,STRING) \
    X(wcslen             ,0x397,1,STRING) \
    X(wcsncmp            ,0x398,3,STRING) \
    X(wcspbrk            ,0x399,2,STRING) \
    X(wcstok_s           ,0x39a,3,STRING) \
    X(_wcsupr_s          ,0x39b,2,STRING) \
    X(islower            ,0x39c,1,STRING) \
    X(isxdigit           ,0x39d,1,STRING) \
    X(strcmp             ,0x39e,2,STRING) \
    X(strncmp            ,0x39f,3,STRING) \
    X(strncpy            ,0x3a0,3,STRING) \
    X(strnlen            ,0x3a1,2,STRING) \
    X(tolower            ,0x3a2,1,STRING) \
    X(wcscat_s           ,0x3a3,3,STRING) \
    X(wcscmp             ,0x3a4,2,STRING) \
    X(wcsncpy            ,0x3a5,3,STRING) \
    X(wcsncpy_s          ,0x3a6,4,STRING) \
    X(isupper            ,0x3a7,1,STRING) \
    X(__strncnt          ,0x3a8,2,STRING) \
    X(wcsnlen            ,0x3a9,2,STRING) \
    X(isspace            ,0x3aa,1,STRING) \
    X(_wcsdup            ,0x3ab,1,STRING) \
    X(strcspn            ,0x3ac,2,STRING) \
    X(strcpy_s           ,0x3ad,3,STRING) \
    X(_errno             ,0x3ae,0,RUNTIME) \
    X(_set_new_mode      ,0x3b0,1,HEAP) \
    X(_callnewh          ,0x3b1,1,HEAP) \
    X(malloc             ,0x3b2,1,HEAP) \
    X(calloc             ,0x3b3,2,HEAP) \
    X(realloc            ,0x3b4,2,HEAP) \
    X(free               ,0x3b5,1,HEAP) \
    X(RtlAllocateHeap    ,0x3b6,3,NTDLL) \
    X(RtlReAllocateHeap  ,0x3b7,4,NTDLL) \
    X(RtlFreeHeap        ,0x3b8,3,NTDLL)
#define KCRT_ID(name,id,argc,provider) KCRT_##name=id,
enum kwin_crtstr_op { KWIN_CRTSTR_APIS(KCRT_ID) };
#undef KCRT_ID
#define KWIN_CRT_ERRNO_BASE UINT64_C(0x4e080000)
#define KWIN_CRT_THREADS 64u
#define KWIN_CRT_SCAN_BYTES (1u<<20)
struct kwin_crtstrings {
    kwin_vm *owner;
    u32 new_mode;
    bool initial_locale;
    struct kwin_crt_thread { u64 teb; u32 tid; } thread[KWIN_CRT_THREADS];
    /* Private scratch, not kernel stack: one bit per UTF-16 code unit. */
    u64 delimiters[1024];
};
bool kwin_crtstrings_enable(struct kwin_crtstrings *s,kwin_vm *vm);
u64 kwin_crtstrings_import(const struct kwin_crtstrings *s,const char *dll,
                            const char *name,u16 ordinal);
bool kwin_crtstrings_op(u64 op);
/* Pass the process and memory pair selected by the kernel only. Calls
 * require serialized service dispatch and a sealed VM. False means stop. */
bool kwin_crtstrings_call(struct kwin_crtstrings *s,struct kwin_process *p,
                          struct kwin_memory *m,struct regs *r);
/* Supervisor path only: a non-NULL retry points at a zeroed trusted
 * request. On retryable exhaustion in new-mode, return true + bytes
 * without touching errno. Caller then has to invoke the guest handler or
 * stop. Zero bytes never requests a retry. */
bool kwin_crtstrings_attempt(struct kwin_crtstrings *s,struct kwin_process *p,
                             struct kwin_memory *m,struct regs *r,u64 *retry);
/* Internal provider bridge: use only for real per-thread CRT errors.
 * Never set LastError. Drop the active thread's slot before retiring it. */
bool kwin_crtstrings_error(struct kwin_crtstrings *s,const struct kwin_process *p,
                           i32 error);
bool kwin_crtstrings_drop_thread(struct kwin_crtstrings *s,const struct kwin_process *p);
