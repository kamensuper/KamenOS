/* CPU and allocator are host models. The protected VM, startup, ABI and
 * provider paths are real KamenOS. No browser code is entered here. */
#include "kwin_userobjects.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"userobjects.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define OUT (LOW+PG-7)
#define RET (LOW+PG*3-2)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
static unsigned tests,live;
static _Alignas(4096) u64 root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); C(p); ++live; return p; }
void kfree(void *p) { C(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; C(false); }
void panic(const char *fmt,...) { (void)fmt; abort(); }
struct scenario { struct kwin_process p; struct kwin_userobjects s; };
static struct scenario a,b;
static const struct pair { const char *name; u32 op; } pairs[]={
#include <rows.inc>
};
static void setup(struct scenario *t,u32 pid) {
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_userobjects_enable(&t->s,vm));
    C(kwin_invoke_map(vm) && kwin_userobjects_enable(&t->s,vm));
    C(!kwin_userobjects_enable(&t->s,vm));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    C(kwin_vm_sections_reserve(vm));
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path="C:\\KamenOS\\Lifecycle.exe",.directory="C:\\KamenOS"
    };
    C(kwin_process_map(&t->p,vm,&req));
    C(kwin_vm_seal(vm) && kwin_process_ready(&t->p));
    C(!kwin_userobjects_enable(&(struct kwin_userobjects){0},vm));
    C(kwin_vm_section_init(vm,0,1,true));
    C(kwin_vm_section_bind(vm,0,0,0,1,RW));
    C(kwin_vm_section_bind(vm,1,0,0,1,RW));
}
static void release(struct scenario *t) {
    kwin_vm *vm=t->p.vm;
    kwin_userobjects_release(&t->s);
    C(!kwin_userobjects_import(&t->s,"user32.dll","GetThreadDesktop",0));
    kwin_process_release(&t->p);
    kwin_vm_destroy(vm);
}
static u64 issue(u32 op,u64 first,u64 second,u64 third,u64 fourth,u64 fifth,u32 err) {
    u64 va=kwin_invoke_address(op);
    struct regs r={.cs=0x23,.rax=op,.rcx=first,.rdx=second,.r8=third,.r9=fourth,.rip=va+7,.rsp=TOP-56};
    C(kwin_vm_write(a.p.vm,r.rsp+40,&fifth,8));
    C(kwin_process_write_error(&a.p,0x234567));
    struct regs bad=r; bad.cs=8;
    C(!kwin_userobjects_call(&a.s,&a.p,&bad));
    bad=r; bad.rip++; C(!kwin_userobjects_call(&a.s,&a.p,&bad));
    bad=r; bad.rax|=UINT64_C(1)<<32; C(!kwin_userobjects_call(&a.s,&a.p,&bad));
    bad=r; bad.rsp+=1; C(!kwin_userobjects_call(&a.s,&a.p,&bad));
    bad=r; bad.rsp=APP+8; C(!kwin_userobjects_call(&a.s,&a.p,&bad));
    if (op==KUO_GetUserObjectInformationW) {
        bad=r; bad.rsp=TOP-40; C(!kwin_userobjects_call(&a.s,&a.p,&bad));
    }
    C(!kwin_userobjects_call(&b.s,&a.p,&r));
    C(kwin_userobjects_call(&a.s,&a.p,&r));
    u32 e;
    C(kwin_process_read_error(&a.p,&e) && e==(err ? err : 0x234567));
    C((err!=0)==(r.rax==0));
    return r.rax;
}
static void reply(u64 object,u32 index,const void *expect,u32 bytes) {
    u8 before[40],after[40];
    memset(before,0x99,sizeof before);
    C(kwin_vm_write(a.p.vm,OUT,before,sizeof before));
    u32 n=0;
    for (u32 size=0;size<bytes;size++) {
        C(!issue(KUO_GetUserObjectInformationW,object,index,size?OUT:0,size,RET,122));
        C(kwin_vm_read(a.p.vm,&n,RET,4) && n==bytes);
        C(kwin_vm_read(a.p.vm,after,OUT,sizeof after) && !memcmp(before,after,sizeof before));
    }
    C(!issue(KUO_GetUserObjectInformationW,object,index,OUT,bytes,APP,998));
    C(!issue(KUO_GetUserObjectInformationW,object,index,APP+PG,bytes,RET,998));
    C(!issue(KUO_GetUserObjectInformationW,object,index,TOP-8,bytes,RET,998));
    C(!issue(KUO_GetUserObjectInformationW,object,index,OUT,bytes,OUT+1,87));
    C(!issue(KUO_GetUserObjectInformationW,object,index,KWIN_VM_SEC_BASE,bytes,
             KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES,87));
    C(kwin_vm_read(a.p.vm,after,OUT,sizeof after) && !memcmp(before,after,sizeof before));
    C(issue(KUO_GetUserObjectInformationW,object,index,OUT,bytes,0,0)==1);
    C(issue(KUO_GetUserObjectInformationW,object,index,OUT,UINT32_MAX,RET,0)==1);
    C(kwin_vm_read(a.p.vm,&n,RET,4) && n==bytes);
    memcpy(before,expect,bytes);
    C(kwin_vm_read(a.p.vm,after,OUT,sizeof after) && !memcmp(before,after,sizeof before));
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *wrong=kwin_vm_create();
    C(wrong && kwin_vm_map(wrong,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_userobjects_enable(&a.s,wrong));
    kwin_vm_destroy(wrong);
    setup(&a,100); setup(&b,200);
    for (u32 j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair x=pairs[j];
        C(kwin_userobjects_import(&a.s,"user32.dll",x.name,0)==(x.op?kwin_invoke_address(x.op):0));
        C(!kwin_userobjects_import(&a.s,"kernel32.dll",x.name,0));
        C(!kwin_userobjects_import(&a.s,"user32.dll",x.name,1));
    }
    unsigned enabled=0;
    for (u32 k=KWIN_OP_LOW;k<KWIN_OP_END;k++) if (kwin_userobjects_op(k)) ++enabled;
    C(enabled==3 && !kwin_userobjects_op(UINT64_C(0x100000176)));
    C(!kwin_userobjects_import(&a.s,"user32.dll","getthreaddesktop",0));
    C(!kwin_userobjects_import(&a.s,"user32.dll","GetUserObjectInformationA",0));
    u64 station=issue(KUO_GetProcessWindowStation,0,0,0,0,0,0);
    u64 desk=issue(KUO_GetThreadDesktop,a.p.tid,0,0,0,0,0);
    C(station!=desk && station==a.s.station && desk==a.s.desktop);
    C(issue(KUO_GetThreadDesktop,a.p.tid+UINT64_C(0x100000000),0,0,0,0,0)==desk);
    C(!issue(KUO_GetThreadDesktop,b.p.tid,0,0,0,0,1444));
    C(!issue(KUO_GetThreadDesktop,0,0,0,0,0,1444));
    C(!issue(KUO_GetUserObjectInformationW,b.s.station,2,OUT,64,RET,6));
    C(!issue(KUO_GetUserObjectInformationW,b.s.desktop,2,OUT,64,RET,6));
    C(!issue(KUO_GetUserObjectInformationW,station+(UINT64_C(1)<<32),2,OUT,64,RET,6));
    C(!issue(KUO_GetUserObjectInformationW,0,2,OUT,64,RET,6));
    C(!issue(KUO_GetUserObjectInformationW,desk,0,OUT,64,RET,87));
    C(!issue(KUO_GetUserObjectInformationW,desk,4,OUT,64,RET,50));
    reply(station,2,u"WinSta0",sizeof(u"WinSta0"));
    reply(station,3,u"WindowStation",sizeof(u"WindowStation"));
    reply(desk,2,u"Default",sizeof(u"Default"));
    reply(desk,3,u"Desktop",sizeof(u"Desktop"));
    release(&b); release(&a);
    C(!live);
    printf("USER objects PASS: %u assertions, %zu pinned USER32 delay slots examined, no PE executed.\n",
           tests,(size_t)ARRAY_LEN(pairs));
    return 0;
}
