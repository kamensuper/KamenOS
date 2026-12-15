/* Bounded initial C-locale format ABI. Never forward a guest format to a
 * host printf, and never permit %n. Uses serialized private scratch only. */
#pragma once
#include "kwin_crtstrings.h"
#define KWIN_CRTFMT_APIS(X) \
    X(__stdio_common_vsprintf    ,0x256,6,STDIO) \
    X(__stdio_common_vsprintf_s  ,0x257,6,STDIO) \
    X(__stdio_common_vswprintf   ,0x258,6,STDIO) \
    X(__stdio_common_vsnprintf_s ,0x259,7,STDIO) \
    X(__stdio_common_vsnwprintf_s,0x25a,7,STDIO)
#define KFMT_ID(name,id,argc,provider) KFMT_##name=id,
enum kwin_crtfmt_op { KWIN_CRTFMT_APIS(KFMT_ID) };
#undef KFMT_ID
#define KWIN_CRTFMT_LIMIT 32768u
#define KWIN_CRTFMT_ARGS 256u
struct kwin_crtfmt_bank;
struct kwin_crtfmt { kwin_vm *owner; struct kwin_crtfmt_bank *bank; };
bool kwin_crtfmt_enable(struct kwin_crtfmt *s,kwin_vm *vm);
void kwin_crtfmt_release(struct kwin_crtfmt *s);
u64 kwin_crtfmt_import(const struct kwin_crtfmt *s,const char *dll,const char *name,u16 ordinal);
bool kwin_crtfmt_op(u64 op);
bool kwin_crtfmt_call(struct kwin_crtfmt *s,struct kwin_process *p,
                      struct kwin_crtstrings *crt,struct regs *r);
/* Internal use by a stream provider only. The result is a kernel scratch
 * span valid until the next serialized call. Never return it to a guest. */
bool kwin_crtfmt_text(struct kwin_crtfmt *s,const struct kwin_process *p,
                      const struct kwin_crtstrings *crt,bool wide,u64 options,
                      u64 format,u64 locale,u64 va_list,const void **bytes,u32 *units);
