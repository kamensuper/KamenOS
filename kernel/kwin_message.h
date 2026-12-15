/* Win32 FormatMessageA for the installed English session. */
#pragma once
#include "kwin_invoke.h"
#include "kwin_memory.h"
#define KWIN_MESSAGE_LOCALIZATION "api-ms-win-core-localization-l1-2-0.dll"
enum { KWMSG_FormatMessageA=0x17b };
struct kwin_message { kwin_vm *owner; };
bool kwin_message_enable(struct kwin_message *,kwin_vm *);
void kwin_message_release(struct kwin_message *);
bool kwin_message_op(u64 op);
u64 kwin_message_import(const struct kwin_message *,const char *dll,const char *name,u16 ordinal);
bool kwin_message_call(struct kwin_message *,struct kwin_process *,struct kwin_memory *,struct regs *);
