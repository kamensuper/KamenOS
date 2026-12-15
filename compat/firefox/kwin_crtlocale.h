/* Initial Windows UCRT C locale. No localized host data or locale mutation. */
#pragma once
#include "kwin_crtstrings.h"
#define KWIN_CRTLOCALE_APIS(X) \
    X(_configthreadlocale    ,0x25b,1,LOCALE) \
    X(localeconv             ,0x25c,0,LOCALE) \
    X(___lc_locale_name_func ,0x25d,0,LOCALE) \
    X(___mb_cur_max_func     ,0x25e,0,LOCALE) \
    X(___lc_codepage_func    ,0x25f,0,LOCALE) \
    X(___lc_collate_cp_func  ,0x260,0,LOCALE) \
    X(__pctype_func          ,0x261,0,LOCALE) \
    X(setlocale              ,0x262,2,LOCALE) \
    X(_lock_locales          ,0x263,0,LOCALE) \
    X(_unlock_locales        ,0x264,0,LOCALE) \
    X(_wsetlocale            ,0x265,2,LOCALE)
#define KLOC_ID(name,id,argc,provider) KLOC_##name=id,
enum kwin_crtlocale_op { KWIN_CRTLOCALE_APIS(KLOC_ID) };
#undef KLOC_ID
#define KWIN_CRTLOCALE_RO UINT64_C(0x4e1f0000)
#define KWIN_CRTLOCALE_RW UINT64_C(0x4e1f1000)
struct kwin_crtlocale_bank;
struct kwin_crtlocale { kwin_vm *owner; struct kwin_crtlocale_bank *bank; };
bool kwin_crtlocale_enable(struct kwin_crtlocale *s,kwin_vm *vm);
void kwin_crtlocale_release(struct kwin_crtlocale *s);
u64 kwin_crtlocale_import(const struct kwin_crtlocale *s,const char *dll,const char *name,u16 ordinal);
bool kwin_crtlocale_op(u64 op);
bool kwin_crtlocale_call(struct kwin_crtlocale *s,struct kwin_process *p,
                         struct kwin_crtstrings *crt,struct regs *r);
/* Before reusing a TEB or thread id. Refuse retiring a lock owner. */
bool kwin_crtlocale_drop_thread(struct kwin_crtlocale *s,const struct kwin_process *p);
