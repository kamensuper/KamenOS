/* Common Win64 CRT byte and bridge ABI. Trusted records hold only verified
 * guest addresses; an apparent pointer in any guest vector is never used
 * as a source of kernel authority. Only the initial Windows-1252 ACP. */
#pragma once
#include "kwin_invoke.h"
struct kcrt_contract { const char *name,*dll; u32 op,argc; };
static inline bool kcrt_exact(const kwin_vm *vm,u32 id) {
    const u64 va=kwin_invoke_address(id);
    const u8 expected[]={0xb8,(u8)id,(u8)(id>>8),0,0,0xcd,0x80,0xc3};
    u8 bytes[sizeof expected];
    return va && kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_R|KWIN_VM_X) &&
           !kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_W) &&
           kwin_vm_read(vm,bytes,va,sizeof bytes) && !memcmp(bytes,expected,sizeof bytes);
}
static inline const struct kcrt_contract *kcrt_lookup(const struct kcrt_contract *a,
                                                      u32 count,u64 op) {
    for (u32 j=0;j<count;j++) if (a[j].op==op) return a+j;
    return NULL;
}
static inline u64 kcrt_import(const struct kcrt_contract *a,u32 count,const kwin_vm *vm,
                              const char *dll,const char *name,u16 ordinal) {
    if (!vm || !dll || !name || ordinal) return 0;
    for (u32 j=0;j<count;j++) {
        const struct kcrt_contract *e=a+j;
        if (!strcmp(e->name,name) && !strcasecmp(e->dll,dll) && kcrt_exact(vm,e->op))
            return kwin_invoke_address(e->op);
    }
    return 0;
}
static inline u16 kcrt_decode1252(u8 c) {
    static const u16 singles[]={
        0x20ac,0x0081,0x201a,0x0192,0x201e,0x2026,0x2020,0x2021,
        0x02c6,0x2030,0x0160,0x2039,0x0152,0x008d,0x017d,0x008f,
        0x0090,0x2018,0x2019,0x201c,0x201d,0x2022,0x2013,0x2014,
        0x02dc,0x2122,0x0161,0x203a,0x0153,0x009d,0x017e,0x0178
    };
    return c>=0x80 && c<=0x9f?singles[c-0x80]:c;
}
static inline bool kcrt_encode1252(u16 c,u8 *out) {
    if (c<0x80 || (c>=0xa0 && c<=0xff)) { *out=(u8)c; return true; }
    for (u32 j=0x80;j<=0x9f;j++)
        if (kcrt_decode1252((u8)j)==c) { *out=(u8)j; return true; }
    return false;
}
