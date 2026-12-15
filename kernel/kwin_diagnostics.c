/* The isolated KamenOS Win64 personality has no system debugger or
 * attach/detach protocol. Report only its own process state, never host
 * properties. Do not copy diagnostic content to a terminal, log or disk.
 * https://learn.microsoft.com/windows/win32/api/debugapi/nf-debugapi-isdebuggerpresent
 * https://learn.microsoft.com/windows/win32/api/debugapi/nf-debugapi-outputdebugstringa */
#include "kwin_diagnostics.h"

struct entry { const char *name; u32 op,argc; };
#define KDIAG_ENTRY(name,op,argc) {#name,op,argc},
static const struct entry methods[]={KWIN_DIAGNOSTICS_APIS(KDIAG_ENTRY)};
#undef KDIAG_ENTRY
static const struct entry *method(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(methods);j++) if (op==methods[j].op) return methods+j;
    return NULL;
}
bool kwin_diagnostics_op(u64 op) { return method(op)!=NULL; }
bool kwin_diagnostics_enable(struct kwin_diagnostics *s,const kwin_vm *vm) {
    if (!s || s->owner || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(methods);j++) {
        const u32 op=methods[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) || !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    s->owner=vm;
    return true;
}
void kwin_diagnostics_release(struct kwin_diagnostics *s) {
    if (s) s->owner=NULL;
}
u64 kwin_diagnostics_import(const struct kwin_diagnostics *s,const char *dll,const char *name,u16 ordinal) {
    if (!s || !s->owner || !dll || !name || ordinal ||
        (strcmp(dll,"kernel32.dll") && strcmp(dll,"api-ms-win-core-debug-l1-1-0.dll"))) return 0;
    for (u32 j=0;j<ARRAY_LEN(methods);j++)
        if (!strcmp(name,methods[j].name)) return kwin_invoke_address(methods[j].op);
    return 0;
}
/* The kernel-owned startup snapshot is authoritative for this profile.
 * Reject disagreement rather than letting writable user bytes change the
 * attachment state. This check is not an authorization decision. */
static bool state(const struct kwin_process *p,u8 *attached) {
    if (!p->layout.peb || p->layout.peb<p->layout.teb || p->layout.peb>=KWIN_VM_END-2)
        return false;
    const u64 offset=p->layout.peb-p->layout.teb+2;
    u8 visible;
    if (offset>=p->layout.bytes || p->snapshot[offset]>1 ||
        !kwin_vm_read(p->vm,&visible,p->layout.peb+2,1) || visible!=p->snapshot[offset])
        return false;
    *attached=p->snapshot[offset];
    return true;
}
/* Validate LPCSTR without crossing an unvalidated page or retaining data.
 * The Win32 debug-event string length field is a WORD including the NUL. */
static bool validated(const kwin_vm *vm,u64 address) {
    u8 piece[128];
    u32 remaining=65535;
    while (remaining && address<KWIN_VM_END) {
        u32 n=4096-(u32)(address&4095);
        if (n>sizeof piece) n=sizeof piece;
        if (n>remaining) n=remaining;
        if (!kwin_vm_read(vm,piece,address,n)) return false;
        for (u32 j=0;j<n;j++) if (!piece[j]) return true;
        address+=n;
        remaining-=n;
    }
    return false;
}
bool kwin_diagnostics_call(const struct kwin_diagnostics *s,const struct kwin_process *p,struct regs *r) {
    if (!s || !s->owner || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct entry *e=method(r->rax);
    u64 a[12];
    u8 attached;
    if (!e || !kwin_invoke_args(p->vm,r,e->argc,a) || !state(p,&attached)) return false;
    if (e->op==KDIAG_IsDebuggerPresent) {
        r->rax=attached;
        return true;
    }
    /* OutputDebugStringA is VOID. The documented behavior with no
     * application or system debugger is to do nothing. If a debug port is
     * added later, refuse this path rather than dropping a routed event. */
    if (e->op!=KDIAG_OutputDebugStringA || attached || !validated(p->vm,a[0])) return false;
    r->rax=0;
    return true;
}
