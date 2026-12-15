/* Win32 GetProcessWindowStation, GetThreadDesktop, GetUserObjectInformationW.
 * https://learn.microsoft.com/windows/win32/api/winuser/nf-winuser-getuserobjectinformationw
 * One isolated local session with one assigned desktop. Queries only; no
 * changes to station/desktop, privilege, ACL, input or sandbox state.
 * These are two borrowed objects, not generic substitutable handle values.
 * Their names describe this process's Win32 namespace, never the host's. */
#include "kwin_userobjects.h"
#include "../compat/firefox/kwin_guest_overlap.h"

enum { NO_HANDLE=6, NOT_SUPPORTED=50, INVALID_PARAMETER=87, SHORT=122,
       NO_ACCESS=998, BAD_THREAD=1444, UOI_NAME=2, UOI_TYPE=3 };
struct item { const char *name; u32 op,argc; };
#define KUO_ENTRY(n,id,argc) {#n,id,argc},
static const struct item methods[]={ KWIN_USEROBJECT_APIS(KUO_ENTRY) };
#undef KUO_ENTRY
/* Like the existing HWND generation, only the supervisor creates a session,
 * before activation on the single-CPU profile. Never wrap into a stale token. */
static u32 generation;
static const struct item *method(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(methods);j++) if (methods[j].op==op) return methods+j;
    return NULL;
}
static bool live(const struct kwin_userobjects *s) {
    return s && s->owner && (s->station&0xff000001u)==0x23000000u &&
           s->station!=0x23000000u && s->desktop==s->station+1;
}
bool kwin_userobjects_op(u64 op) { return method(op)!=NULL; }
bool kwin_userobjects_enable(struct kwin_userobjects *s,kwin_vm *vm) {
    if (!s || s->owner || s->station || s->desktop || !vm || kwin_vm_cr3(vm) ||
        generation>=0x7fffffu) return false;
    for (u32 j=0;j<ARRAY_LEN(methods);j++) {
        const u32 op=methods[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) ||
            !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    const u32 station=0x23000000u+2u*(++generation);
    *s=(struct kwin_userobjects){vm,station,station+1};
    return true;
}
void kwin_userobjects_release(struct kwin_userobjects *s) {
    if (s) *s=(struct kwin_userobjects){0};
}
u64 kwin_userobjects_import(const struct kwin_userobjects *s,const char *dll,
                           const char *name,u16 ordinal) {
    if (!live(s) || !dll || !name || ordinal || strcmp(dll,"user32.dll")) return 0;
    for (u32 j=0;j<ARRAY_LEN(methods);j++)
        if (!strcmp(name,methods[j].name)) return kwin_invoke_address(methods[j].op);
    return 0;
}
static bool failure(struct kwin_process *p,struct regs *r,u32 reason) {
    r->rax=0;
    return kwin_process_write_error(p,reason);
}
static bool information(const struct kwin_userobjects *s,struct kwin_process *p,
                        struct regs *r,const u64 *a) {
    const bool desk=a[0]==s->desktop;
    if (!desk && a[0]!=s->station) return failure(p,r,NO_HANDLE);
    const u32 index=(u32)a[1],cap=(u32)a[3];
    /* Use the literal UTF-16 byte lengths including the trailing NUL.
     * No invented SID, desktop heap, flags, or input-ownership reports. */
    const void *value;
    u32 bytes;
    if (index==UOI_NAME) {
        value=desk ? u"Default" : u"WinSta0";
        bytes=desk ? sizeof(u"Default") : sizeof(u"WinSta0");
    } else if (index==UOI_TYPE) {
        value=desk ? u"Desktop" : u"WindowStation";
        bytes=desk ? sizeof(u"Desktop") : sizeof(u"WindowStation");
    } else return failure(p,r,index>=1 && index<=6 ? NOT_SUPPORTED : INVALID_PARAMETER);
    kwin_vm *vm=p->vm;
    if (a[4] && !kwin_vm_check(vm,a[4],sizeof bytes,KWIN_VM_W)) return failure(p,r,NO_ACCESS);
    if (cap<bytes) {
        if (a[4] && !kwin_vm_write(vm,a[4],&bytes,sizeof bytes)) return false;
        return failure(p,r,SHORT);
    }
    if (!kwin_vm_check(vm,a[2],bytes,KWIN_VM_W)) return failure(p,r,NO_ACCESS);
    if (a[4] && kwin_guest_intersects(vm,a[2],bytes,a[4],sizeof bytes))
        return failure(p,r,INVALID_PARAMETER);
    if (!kwin_vm_write(vm,a[2],value,bytes) ||
        (a[4] && !kwin_vm_write(vm,a[4],&bytes,sizeof bytes))) return false;
    r->rax=1;
    return true;
}
bool kwin_userobjects_call(const struct kwin_userobjects *s,struct kwin_process *p,
                           struct regs *r) {
    if (!live(s) || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct item *e=method(r->rax);
    u64 a[12];
    if (!e || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    switch (e->op) {
    case KUO_GetProcessWindowStation:
        r->rax=s->station;
        return true;
    case KUO_GetThreadDesktop: {
        /* Only the trusted primary thread and scheduler's current thread
         * are addressable. There is no system-wide TID lookup. */
        const u32 tid=(u32)a[0];
        if (!tid || (tid!=p->tid && (!p->active || tid!=p->active->tid)))
            return failure(p,r,BAD_THREAD);
        r->rax=s->desktop;
        return true;
    }
    case KUO_GetUserObjectInformationW:
        return information(s,p,r,a);
    default: return false;
    }
}
