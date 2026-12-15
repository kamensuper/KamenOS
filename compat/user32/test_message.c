/* CPU and allocator are host models. The protected VM, startup, ABI and
 * provider paths are real KamenOS. No browser code is entered here. */
#include "kwin_message.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"nls.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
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
struct scenario { struct kwin_process p; struct kwin_message s; struct kwin_memory *memory; };
static struct scenario a,b;
static const struct pair { const char *dll,*name; u32 op; } pairs[]={
#include <rows.inc>
};
static void setup(struct scenario *t,u32 pid) {
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_message_enable(&t->s,vm));
    C(kwin_invoke_map(vm) && kwin_message_enable(&t->s,vm));
    C(!kwin_message_enable(&t->s,vm));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path="C:\\KamenOS\\Lifecycle.exe",.directory="C:\\KamenOS"
    };
    C(kwin_process_map(&t->p,vm,&req));
    C(kwin_vm_sections_reserve(vm));
    t->memory=kwin_memory_open(&t->p,2*PG);
    C(t->memory);
    C(kwin_vm_seal(vm) && kwin_process_ready(&t->p));
    C(!kwin_message_enable(&(struct kwin_message){0},vm));
}
static void release(struct scenario *t) {
    kwin_vm *vm=t->p.vm;
    kwin_message_release(&t->s);
    C(!kwin_message_import(&t->s,KWIN_MESSAGE_LOCALIZATION,"FormatMessageA",0));
    kwin_memory_close(t->memory);
    kwin_process_release(&t->p);
    kwin_vm_destroy(vm);
}
#define SYS 0x1000u
#define ARR 0x2000u
#define STR 0x400u
#define ALLOC 0x100u
#define SKIP 0x200u
#define SRC (LOW+5*PG-1)
#define ARGS (LOW+8*PG-5)
#define VA (LOW+10*PG-3)
static u32 invoke(u32 flags,u64 src,u32 id,u32 lang,u64 dst,u32 cap,u64 args,u32 err) {
    const u32 op=KWMSG_FormatMessageA;
    struct regs r={.cs=0x23,.rax=op,.rcx=flags,.rdx=src,.r8=id,.r9=lang,
                   .rsp=TOP-120,.rip=kwin_invoke_address(op)+7};
    const u64 tail[]={dst,cap,args};
    C(kwin_vm_write(a.p.vm,r.rsp+40,tail,sizeof tail));
    C(kwin_process_write_error(&a.p,0x234567));
    struct regs bad=r;
    bad.cs=8; C(!kwin_message_call(&a.s,&a.p,a.memory,&bad));
    bad=r; bad.rax|=UINT64_C(1)<<32; C(!kwin_message_call(&a.s,&a.p,a.memory,&bad));
    bad=r; bad.rsp++; C(!kwin_message_call(&a.s,&a.p,a.memory,&bad));
    bad=r; bad.rsp=TOP-56; C(!kwin_message_call(&a.s,&a.p,a.memory,&bad));
    bad=r; bad.rip++; C(!kwin_message_call(&a.s,&a.p,a.memory,&bad));
    C(!kwin_message_call(&b.s,&a.p,a.memory,&r));
    C(!kwin_message_call(&a.s,&a.p,b.memory,&r));
    C(kwin_message_call(&a.s,&a.p,a.memory,&r));
    u32 e;
    C(kwin_process_read_error(&a.p,&e) && e==(err?err:0x234567));
    C((err!=0)==(r.rax==0));
    return (u32)r.rax;
}
static void put(u64 dst,const char *s) { C(kwin_vm_write(a.p.vm,dst,s,strlen(s)+1)); }
static void check(u64 addr,const char *text) {
    char got[160];
    size_t n=strlen(text)+1;
    C(n<sizeof got && kwin_vm_read(a.p.vm,got,addr,n) && !memcmp(got,text,n));
}
static u64 val(u64 addr) {
    u64 v;
    C(kwin_vm_read(a.p.vm,&v,addr,8));
    return v;
}
static u64 heap(u32 op,u64 ptr) {
    struct regs r={.rax=op,.rcx=KWIN_HEAP_VA,.r8=ptr};
    C(kwin_memory_call(a.memory,&r));
    return r.rax;
}
static void system_messages(void) {
    char blank[64],test[64];
    memset(blank,0x61,sizeof blank);
    C(kwin_vm_write(a.p.vm,OUT,blank,sizeof blank));
    for (u32 n=0;n<20;n++) {
        C(!invoke(SYS|SKIP,0,5,0,OUT,n,0,122));
        C(kwin_vm_read(a.p.vm,test,OUT,sizeof test) && !memcmp(blank,test,sizeof test));
    }
    C(invoke(SYS|SKIP,0,5,0,OUT,20,0,0)==19);
    check(OUT,"Access is denied.\r\n");
    C(invoke(SYS|SKIP,UINT64_MAX,0x80070005u,0x409,OUT,20,UINT64_MAX,0)==19);
    check(OUT,"Access is denied.\r\n");
    C(invoke(SYS|SKIP|0xff,0,5,0x400,OUT,19,0,0)==18);
    check(OUT,"Access is denied. ");
    C(!invoke(SYS,0,5,0x412,OUT,20,0,1815));
    C(!invoke(SYS,0,0x3998888,0,OUT,20,0,317));
    C(!invoke(SYS|0x800,0,5,0,OUT,20,0,50));
    C(!invoke(SYS|12,0,5,0,OUT,20,0,50));
    C(!invoke(SYS|STR,0,5,0,OUT,20,0,87));
    C(!invoke(0,0,5,0,OUT,20,0,87));
    C(!invoke(SYS|0x4000,0,5,0,OUT,20,0,1004));
    C(!invoke(SYS,0,5,0,OUT,65537,0,234));
    C(!invoke(SYS,0,5,0,APP,20,0,998));
    C(!invoke(SYS,0,5,0,TOP-19,20,0,998));
    C(invoke(SYS,0,5,0,TOP-20,20,0,0)==19);
    check(TOP-20,"Access is denied.\r\n");
}
static void templates(void) {
    const u64 args[]={RET,0xfab,UINT32_MAX,0x80000000u};
    C(kwin_vm_write(a.p.vm,ARGS,args,sizeof args));
    C(kwin_vm_write(a.p.vm,VA,&(u64){ARGS},8));
    put(RET,"Code");
    put(SRC,"%1: %2!08X!%n%0end");
    C(invoke(STR|ARR,SRC,0,0,OUT,64,ARGS,0)==16);
    check(OUT,"Code: 00000FAB\r\n");
    C(invoke(STR,SRC,0,0,OUT,64,VA,0)==16);
    check(OUT,"Code: 00000FAB\r\n");
    put(SRC,"%1!s! %2!x! %3!u! %3!d! %4!d!");
    const char *want="Code fab 4294967295 -1 -2147483648";
    C(invoke(STR|ARR,SRC,0,0,OUT,64,ARGS,0)==strlen(want));
    check(OUT,want);
    put(SRC,"X: %1!s!%n%% %t%r");
    want="X: %1!s!\r\n% \t\r";
    C(invoke(STR|SKIP,SRC,0,0,OUT,64,UINT64_MAX,0)==strlen(want));
    check(OUT,want);
    put(SRC,"A\r\nB\nC\rD%nE");
    C(invoke(STR|255,SRC,0,0,OUT,64,0,0)==10);
    check(OUT,"A B C D\r\nE");
    C(!invoke(STR,SRC,0,0,SRC,64,0,87));
    C(!invoke(STR,TOP-1,0,0,OUT,64,0,235));
    put(SRC,"bad %1!n!");
    C(!invoke(STR|ARR,SRC,0,0,OUT,64,ARGS,50));
    put(SRC,"%1!s");
    C(!invoke(STR|ARR,SRC,0,0,OUT,64,ARGS,87));
    put(SRC,"%1");
    C(!invoke(STR,SRC,0,0,OUT,64,0,87));
    C(!invoke(STR|ARR,SRC,0,0,OUT,64,TOP-7,998));
    put(SRC,"utf");
    C(!invoke(STR,0,0,0,OUT,64,0,87));
    C(!invoke(STR,UINT64_MAX,0,0,OUT,64,0,998));
    C(kwin_vm_write(a.p.vm,TOP-1,"x",1));
    C(!invoke(STR,TOP-1,0,0,OUT,64,0,998));
    char *big=malloc(8192);
    C(big); memset(big,'a',8192);
    C(kwin_vm_write(a.p.vm,SRC,big,8192));
    C(!invoke(STR,SRC,0,0,OUT,64,0,234));
    free(big);
    C(kwin_vm_section_init(a.p.vm,1,1,true));
    C(kwin_vm_section_bind(a.p.vm,0,1,0,1,RW) && kwin_vm_section_bind(a.p.vm,1,1,0,1,RW));
    const u64 rootva=KWIN_VM_SEC_BASE,alias=rootva+KWIN_VM_SEC_BYTES;
    put(rootva,"message");
    C(!invoke(STR,rootva,0,0,alias,32,0,87));
    C(!invoke(STR|ALLOC,rootva,0,0,alias,32,0,87));
    check(rootva,"message");
    C(kwin_vm_section_unbind(a.p.vm,0) && kwin_vm_section_unbind(a.p.vm,1));
}
static void allocations(void) {
    C(!invoke(SYS|ALLOC,0,5,0,0,32,0,8));
    C(!invoke(SYS|ALLOC,0,5,0,APP,32,0,998));
    C(!invoke(SYS|ALLOC,0,5,0,TOP-7,32,0,998));
    C(!invoke(SYS|ALLOC,0,0xefffffff,0,OUT,32,0,317) && !val(OUT));
    put(SRC,"");
    C(!invoke(STR|ALLOC,SRC,0,0,OUT,32,0,235) && !val(OUT));
    for (u32 n=0;n<=128;n+=8) {
        C(invoke(SYS|ALLOC,0,5,0,OUT,n,0,0)==19);
        u64 ptr=val(OUT);
        C(ptr>=KWIN_HEAP_VA && ptr<KWIN_HEAP_VA+KWIN_HEAP_BYTES);
        C(heap(0x287,ptr)>=MAX(20u,n));
        check(ptr,"Access is denied.\r\n");
        C(heap(0x286,ptr)==1 && !heap(0x286,ptr));
    }
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *wrong=kwin_vm_create();
    C(wrong && kwin_vm_map(wrong,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_message_enable(&a.s,wrong));
    kwin_vm_destroy(wrong);
    setup(&a,100); setup(&b,200);
    u32 matched=0;
    for (u32 j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair x=pairs[j];
        const u64 va=kwin_message_import(&a.s,x.dll,x.name,0);
        C(va==(x.op?kwin_invoke_address(x.op):0));
        if (va) matched++;
        C(!kwin_message_import(&a.s,"user32.dll",x.name,0));
        C(!kwin_message_import(&a.s,x.dll,x.name,1));
    }
    C(matched==2 && !kwin_message_op(UINT64_C(0x10000017b)));
    C(!kwin_message_import(&a.s,"kernel32.dll","FormatMessageW",0));
    C(!kwin_message_import(&a.s,"kernel32.dll","formatmessagea",0));
    system_messages(); templates(); allocations();
    release(&b); release(&a);
    C(!a.s.owner && !b.s.owner && !live);
    printf("Message PASS: %u assertions, 2 ordinary matches across %zu checked rows; no PE executed.\n",
           tests,(size_t)ARRAY_LEN(pairs));
    return 0;
}
