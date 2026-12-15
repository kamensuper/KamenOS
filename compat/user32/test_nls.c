/* CPU and allocator are host models. The protected VM, startup, ABI and
 * provider paths are real KamenOS. No browser code is entered here. */
#include "kwin_nls.h"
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
struct scenario { struct kwin_process p; struct kwin_nls s; };
static struct scenario a,b;
static const struct pair { const char *dll,*name; u32 op; } pairs[]={
#include <rows.inc>
};
static void setup(struct scenario *t,u32 pid) {
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_nls_enable(&t->s,vm));
    C(kwin_invoke_map(vm) && kwin_nls_enable(&t->s,vm));
    C(!kwin_nls_enable(&t->s,vm));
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
    C(kwin_vm_seal(vm) && kwin_process_ready(&t->p));
    C(!kwin_nls_enable(&(struct kwin_nls){0},vm));
}
static void release(struct scenario *t) {
    kwin_vm *vm=t->p.vm;
    kwin_nls_release(&t->s);
    C(!kwin_nls_import(&t->s,"kernel32.dll","GetUserDefaultLCID",0));
    kwin_process_release(&t->p);
    kwin_vm_destroy(vm);
}
static u64 issue9(u32 op,u64 first,u64 second,u64 third,u64 fourth,
                  u64 fifth,u64 sixth,u64 seventh,u64 eighth,u64 ninth,u32 err) {
    u64 va=kwin_invoke_address(op);
    struct regs r={.cs=0x23,.rax=op,.rcx=first,.rdx=second,.r8=third,.r9=fourth,.rip=va+7,.rsp=TOP-120};
    const u64 stack[]={fifth,sixth,seventh,eighth,ninth};
    C(kwin_vm_write(a.p.vm,r.rsp+40,stack,sizeof stack));
    C(kwin_process_write_error(&a.p,0x234567));
    struct regs bad=r; bad.cs=8;
    C(!kwin_nls_call(&a.s,&a.p,&bad));
    bad=r; bad.rip++; C(!kwin_nls_call(&a.s,&a.p,&bad));
    bad=r; bad.rax|=UINT64_C(1)<<32; C(!kwin_nls_call(&a.s,&a.p,&bad));
    bad=r; bad.rsp+=1; C(!kwin_nls_call(&a.s,&a.p,&bad));
    bad=r; bad.rsp=APP+8; C(!kwin_nls_call(&a.s,&a.p,&bad));
    C(!kwin_nls_call(&b.s,&a.p,&r));
    C(kwin_nls_call(&a.s,&a.p,&r));
    u32 e;
    C(kwin_process_read_error(&a.p,&e) && e==(err ? err : 0x234567));
    C((err!=0)==(r.rax==0));
    return r.rax;
}
static u64 issue(u32 op,u64 first,u64 second,u64 third,u64 fourth,u32 err) {
    return issue9(op,first,second,third,fourth,0,0,0,0,0,err);
}
static void locale_info(u64 name,u32 index,const void *expected,u32 units) {
    u8 before[96],after[96];
    memset(before,0x77,sizeof before);
    C(kwin_vm_write(a.p.vm,OUT,before,sizeof before));
    C(issue(KNLS_GetLocaleInfoEx,name,index,0,0,0)==units);
    for (u32 cap=1;cap<units;cap++) {
        C(!issue(KNLS_GetLocaleInfoEx,name,index,OUT,cap,122));
        C(kwin_vm_read(a.p.vm,after,OUT,sizeof after) && !memcmp(before,after,sizeof before));
    }
    C(!issue(KNLS_GetLocaleInfoEx,name,index,OUT,UINT32_MAX,87));
    C(!issue(KNLS_GetLocaleInfoEx,name,index,APP+PG,units,998));
    C(!issue(KNLS_GetLocaleInfoEx,name,index,TOP-1,units,998));
    C(!issue(KNLS_GetLocaleInfoEx,name,index,0,units,122));
    C(kwin_vm_read(a.p.vm,after,OUT,sizeof after) && !memcmp(before,after,sizeof before));
    C(issue(KNLS_GetLocaleInfoEx,name,index,OUT,units,0)==units);
    memcpy(before,expected,units*2);
    C(kwin_vm_read(a.p.vm,after,OUT,sizeof after) && !memcmp(before,after,sizeof before));
}
static void locale_matrix(void) {
    C(issue(KNLS_GetUserDefaultLCID,0,0,0,0,0)==0x409);
    C(issue(KNLS_GetUserDefaultLangID,0,0,0,0,0)==0x409);
    C(!issue(KNLS_GetUserDefaultLocaleName,0,6,0,0,122));
    C(!issue(KNLS_GetUserDefaultLocaleName,0,0,0,0,122));
    C(!issue(KNLS_GetUserDefaultLocaleName,APP,6,0,0,998));
    C(!issue(KNLS_GetUserDefaultLocaleName,TOP-10,6,0,0,998));
    C(!issue(KNLS_GetUserDefaultLocaleName,OUT,5,0,0,122));
    C(issue(KNLS_GetUserDefaultLocaleName,RET,6,0,0,0)==6);
    u16 result[6];
    C(kwin_vm_read(a.p.vm,result,RET,sizeof result) && !memcmp(result,u"en-US",12));
    locale_info(RET,0x5c,u"en-US",6);
    locale_info(0,0x01,u"0409",5);
    locale_info(0,0x0b,u"437",4);
    locale_info(0,0x1004,u"1252",5);
    locale_info(0,0x8000000eu,u".",2);
    locale_info(0,0x10,u"3;0",4);
    locale_info(0,0x50,u"",1);
    locale_info(0,0x5a,u"US",3);
    u32 cp=1252,id=0x409;
    locale_info(0,0x20001004u,&cp,2);
    locale_info(0,0x20000001u,&id,2);
    C(!issue(KNLS_GetLocaleInfoEx,0,0x2000005cu,OUT,64,1004));
    C(!issue(KNLS_GetLocaleInfoEx,0,0xffff,OUT,64,1004));
    C(!issue(KNLS_GetLocaleInfoEx,TOP-1,0x5c,OUT,64,998));
    C(kwin_vm_write(a.p.vm,RET,u"!x-sys-default-locale",sizeof(u"!x-sys-default-locale")));
    locale_info(RET,0x5c,u"en-US",6);
    C(kwin_vm_write(a.p.vm,RET,u"EN-us",12));
    locale_info(RET,0x5c,u"en-US",6);
    C(kwin_vm_write(a.p.vm,RET,u"ar-SA",12));
    C(!issue(KNLS_GetLocaleInfoEx,RET,0x5c,OUT,64,87));
    C(kwin_vm_write(a.p.vm,TOP-12,u"en-US",12));
    locale_info(TOP-12,0x59,u"en",3);
    u16 over[85];
    for (u32 j=0;j<85;j++) over[j]='a';
    C(kwin_vm_write(a.p.vm,RET,over,sizeof over));
    C(!issue(KNLS_GetLocaleInfoEx,RET,0x5c,OUT,64,87));
}
static void codepages(void) {
    u32 ids[]={0,1,3,1252,437,20127,65001};
    for (u32 j=0;j<ARRAY_LEN(ids);j++) {
        C(issue(KNLS_GetCPInfo,ids[j],OUT,0,0,0)==1);
        u8 buf[20],expected[20]={0};
        expected[0]=ids[j]==65001 ? 4 : 1;
        expected[4]='?';
        C(kwin_vm_read(a.p.vm,buf,OUT,sizeof buf) && !memcmp(expected,buf,sizeof buf));
    }
    C(!issue(KNLS_GetCPInfo,0,0,0,0,87));
    C(!issue(KNLS_GetCPInfo,UINT32_MAX,OUT,0,0,87));
    C(!issue(KNLS_GetCPInfo,1252,TOP-19,0,0,998));
    C(!issue(KNLS_GetCPInfo,0,APP,0,0,998));
}
static u64 approved_target;
static bool approve(void *ctx,const kwin_vm *vm,u64 target) {
    return ctx==&a && vm==a.p.vm && target==approved_target;
}
static struct regs enumeration(u64 sp,u64 callback,u32 flags) {
    const u64 ret=APP+PG+17;
    C(kwin_vm_write(a.p.vm,sp,&ret,8));
    return (struct regs){.cs=0x23,.rax=KNLS_EnumSystemLocalesEx,.rcx=callback,.rdx=flags,
        .r8=UINT64_C(0x8765432112345678),.rsp=sp,.rip=kwin_invoke_address(KNLS_EnumSystemLocalesEx)+7};
}
static struct regs completion(struct regs r) {
    u64 gate;
    C(r.rip==approved_target && r.rcx==r.rsp+40 && r.rdx==33 &&
      r.r8==UINT64_C(0x8765432112345678) && !r.r9 && (r.rsp&15)==8);
    C(kwin_vm_read(a.p.vm,&gate,r.rsp,8) && gate==kwin_invoke_address(KNLS_RETURN));
    r.rip=gate+7;
    r.rsp+=8;
    r.rax=KNLS_RETURN;
    return r;
}
static void callbacks(void) {
    approved_target=APP+PG+48;
    struct regs r=enumeration(TOP-56,approved_target,0);
    C(!kwin_nls_call(&a.s,&a.p,&r) && !a.s.depth);
    C(!kwin_nls_guard(&a.s,NULL,approve));
    C(!kwin_nls_guard(&a.s,&a,NULL));
    C(kwin_nls_guard(&a.s,&a,approve));
    C(!kwin_nls_guard(&a.s,&a,approve));
    C(!kwin_nls_import(&a.s,"kernel32.dll","KNLS_RETURN",0));
    struct kwin_thread_view view={a.p.layout.teb,LOW,TOP,a.p.tid};
    a.p.active=&view;
    struct regs primary=enumeration(TOP-56,approved_target,0);
    primary.ss=0x1b; primary.vec=0x80;
    C(kwin_nls_call(&a.s,&a.p,&primary) && a.s.depth==1);
    primary=completion(primary);
    ++view.tid;
    C(!kwin_nls_call(&a.s,&a.p,&primary) && a.s.depth==1);
    --view.tid;
    ++view.teb;
    C(!kwin_nls_call(&a.s,&a.p,&primary) && a.s.depth==1);
    --view.teb;
    C(kwin_nls_call(&a.s,&a.p,&primary) && !a.s.depth);
    a.p.active=NULL;
    C(!issue(KNLS_EnumSystemLocalesEx,0,0,0,0,87));
    C(!issue(KNLS_EnumSystemLocalesEx,approved_target,0,0,1,87));
    C(!issue(KNLS_EnumSystemLocalesEx,approved_target,8,0,0,1004));
    C(!issue(KNLS_EnumSystemLocalesEx,approved_target,0x80000000u,0,0,1004));
    C(issue(KNLS_EnumSystemLocalesEx,approved_target,16,0,0,0)==1 && !a.s.depth);
    struct regs bad=enumeration(TOP-56,approved_target+1,0);
    C(!kwin_nls_call(&a.s,&a.p,&bad) && !a.s.depth);
    bad=enumeration(LOW+8,approved_target,0);
    C(!kwin_nls_call(&a.s,&a.p,&bad) && !a.s.depth);
    bad=enumeration(TOP-56,APP,0);
    C(!kwin_nls_call(&a.s,&a.p,&bad) && !a.s.depth);
    r=enumeration(TOP-56,approved_target,0);
    C(kwin_nls_call(&a.s,&a.p,&r) && a.s.depth==1);
    struct regs nested=enumeration(r.rsp-64,approved_target,1);
    C(kwin_nls_call(&a.s,&a.p,&nested) && a.s.depth==2);
    u16 name[6];
    C(kwin_vm_write(a.p.vm,nested.rcx,u"other",12));
    C(kwin_vm_read(a.p.vm,name,r.rcx,12) && !memcmp(name,u"en-US",12));
    struct regs finish=completion(r);
    bad=finish;
    C(!kwin_nls_call(&a.s,&a.p,&bad) && a.s.depth==2);
    nested=completion(nested);
    C(kwin_nls_call(&a.s,&a.p,&nested) && nested.rax==1 && a.s.depth==1);
    bad=finish; bad.cs=8;
    C(!kwin_nls_call(&a.s,&a.p,&bad) && a.s.depth==1);
    bad=finish; bad.rsp+=16;
    C(!kwin_nls_call(&a.s,&a.p,&bad) && a.s.depth==1);
    bad=finish; bad.rip++;
    C(!kwin_nls_call(&a.s,&a.p,&bad) && a.s.depth==1);
    bad=finish; approved_target++;
    C(!kwin_nls_call(&a.s,&a.p,&bad) && a.s.depth==1);
    approved_target--;
    u64 ret=APP+PG+18;
    C(kwin_vm_write(a.p.vm,TOP-56,&ret,8));
    bad=finish;
    C(!kwin_nls_call(&a.s,&a.p,&bad) && a.s.depth==1);
    ret--;
    C(kwin_vm_write(a.p.vm,TOP-56,&ret,8));
    bad=finish;
    C(kwin_nls_call(&a.s,&a.p,&finish) && !a.s.depth && finish.rax==1 &&
      finish.rsp==TOP-56 && finish.rip==kwin_invoke_address(KNLS_EnumSystemLocalesEx)+7);
    C(!kwin_nls_call(&a.s,&a.p,&bad));
    u64 sp=TOP-56;
    for (u32 j=0;j<KNLS_DEPTH;j++) {
        r=enumeration(sp,approved_target,0);
        C(kwin_nls_call(&a.s,&a.p,&r) && a.s.depth==j+1);
        sp=r.rsp-64;
    }
    bad=enumeration(sp,approved_target,0);
    C(!kwin_nls_call(&a.s,&a.p,&bad) && a.s.depth==KNLS_DEPTH);
    /* Release with pending frames models process exit during a callback. */
}
static u64 text_op(u32 op,u64 locale,u64 flag,u64 src,i32 n,u64 dst,i32 m,u32 err) {
    return issue9(op,locale,flag,src,(u32)n,dst,(u32)m,0,0,0,err);
}
static void check_types(void) {
    const u16 base[]={0,'\t','\n',' ','@','0','F','G','f','z',0x7f,0xa0,0xfe,0x178};
    const u16 expected[]={0x220,0x268,0x228,0x248,0x210,0x284,0x381,0x301,0x382,0x302,
                          0x220,0x248,0x302,0x301};
    u16 got[ARRAY_LEN(base)+1],blank[ARRAY_LEN(base)+1];
    memset(blank,0x77,sizeof blank);
    C(kwin_vm_write(a.p.vm,OUT,base,sizeof base) && kwin_vm_write(a.p.vm,RET,blank,sizeof blank));
    C(issue(KNLS_GetStringTypeW,1,OUT,ARRAY_LEN(base),RET,0)==1);
    C(kwin_vm_read(a.p.vm,got,RET,sizeof got) && !memcmp(got,expected,sizeof expected));
    C(got[ARRAY_LEN(base)]==0x7777);
    C(kwin_vm_write(a.p.vm,RET,blank,sizeof blank));
    C(issue(KNLS_GetStringTypeW,1,OUT,UINT32_MAX-1,RET,0)==1);
    C(kwin_vm_read(a.p.vm,got,RET,sizeof got) && got[0]==0x220 && got[1]==0x7777);
    C(!issue(KNLS_GetStringTypeW,1,OUT,3,OUT,87));
    C(!issue(KNLS_GetStringTypeW,1,OUT,3,OUT+1,87));
    C(!issue(KNLS_GetStringTypeW,1,OUT,3,0,87));
    C(!issue(KNLS_GetStringTypeW,1,OUT,0,RET,87));
    C(!issue(KNLS_GetStringTypeW,1,0,1,RET,87));
    C(!issue(KNLS_GetStringTypeW,2,OUT,1,RET,50));
    C(!issue(KNLS_GetStringTypeW,3,OUT,1,RET,1004));
    C(!issue(KNLS_GetStringTypeW,1,OUT,32769,RET,50));
    C(!issue(KNLS_GetStringTypeW,1,TOP-1,1,RET,998));
    C(!issue(KNLS_GetStringTypeW,1,OUT,4,TOP-7,998));
    C(!issue(KNLS_GetStringTypeW,1,OUT,1,APP,998));
    C(kwin_vm_read(a.p.vm,got,OUT,sizeof base) && !memcmp(got,base,sizeof base));
    const u64 alias=(u64)KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES;
    C(kwin_vm_section_init(a.p.vm,1,1,true));
    C(kwin_vm_section_bind(a.p.vm,0,1,0,1,RW) && kwin_vm_section_bind(a.p.vm,1,1,0,1,RW));
    C(kwin_vm_write(a.p.vm,KWIN_VM_SEC_BASE,u"abc",8));
    C(!issue(KNLS_GetStringTypeW,1,KWIN_VM_SEC_BASE,4,alias,87));
    C(!text_op(KNLS_LCMapStringEx,0,0x200,KWIN_VM_SEC_BASE,-1,alias,5,87));
    C(!text_op(KNLS_LCMapStringEx,0,0x400,KWIN_VM_SEC_BASE,-1,alias,32,87));
    C(kwin_vm_read(a.p.vm,got,alias,8) && !memcmp(got,u"abc",8));
    C(kwin_vm_section_unbind(a.p.vm,1) && kwin_vm_section_unbind(a.p.vm,0));
}
static void check_case(void) {
    const u16 first[]={0x61,0xe9,0x00,0x178,0x153,'9',0};
    const u16 result[]={'A',0xc9,0,0x178,0x152,'9',0};
    u16 got[16],blank[16];
    memset(blank,0x77,sizeof blank);
    C(kwin_vm_write(a.p.vm,OUT,first,sizeof first));
    C(kwin_vm_write(a.p.vm,RET,blank,sizeof blank));
    const u32 op=KNLS_LCMapStringEx;
    C(text_op(op,0,0x200,OUT,7,0,0,0)==7);
    C(text_op(op,0,0x200,OUT,-2,APP,0,0)==3);
    C(!text_op(op,0,0x300,OUT,7,RET,7,1004));
    C(!text_op(op,0,0x600,OUT,7,RET,7,1004));
    C(!text_op(op,0,0x200,OUT,7,RET,-1,87));
    C(!text_op(op,0,0x200,OUT,0,RET,7,87));
    C(!text_op(op,0,0x200,OUT,7,0,7,122));
    C(!text_op(op,0,0x200,OUT,7,OUT+2,7,87));
    C(!text_op(op,0,0x200,OUT,7,TOP-13,7,998));
    C(!text_op(op,0,0x200,OUT,7,APP,7,998));
    C(!text_op(op,TOP-1,0x200,OUT,7,RET,7,998));
    for (i32 i=1;i<7;i++) C(!text_op(op,0,0x200,OUT,7,RET,i,122));
    C(!issue9(op,0,0x200,OUT,7,RET,7,1,0,0,50));
    C(!issue9(op,0,0x200,OUT,7,RET,7,0,1,0,87));
    C(!issue9(op,0,0x200,OUT,7,RET,7,0,0,1,87));
    C(kwin_vm_read(a.p.vm,got,RET,sizeof got) && !memcmp(got,blank,sizeof got));
    C(text_op(op,0,0x200,OUT,7,RET,7,0)==7);
    C(kwin_vm_read(a.p.vm,got,RET,sizeof got) && !memcmp(got,result,sizeof result) && got[7]==0x7777);
    C(text_op(op,0,0x100,RET,-1,RET,3,0)==3);
    C(kwin_vm_read(a.p.vm,got,RET,sizeof got) && !memcmp(got,first,6) && got[4]==0x152);
    C(kwin_vm_write(a.p.vm,OUT,u"A\x0391",6));
    C(!text_op(op,0,0x100,OUT,-1,OUT,3,50));
    C(kwin_vm_read(a.p.vm,got,OUT,6) && !memcmp(got,u"A\x0391",6));
    C(kwin_vm_write(a.p.vm,TOP-4,u"b",4));
    C(text_op(op,0,0x200,TOP-4,-1,RET,2,0)==2);
    C(kwin_vm_write(a.p.vm,TOP-2,u"b",2));
    C(!text_op(op,0,0x200,TOP-4,-1,RET,2,998));
    struct regs bad={.cs=0x23,.rax=op,.rcx=0,.rdx=0x200,.r8=OUT,.r9=2,
                     .rip=kwin_invoke_address(op)+7,.rsp=TOP-56};
    C(!kwin_nls_call(&a.s,&a.p,&bad)); /* five additional slots must be readable */
}
static void check_order(void) {
    const u64 out1=OUT+3*PG,out2=RET+4*PG;
    const u32 cmp=KNLS_CompareStringEx,map=KNLS_LCMapStringEx;
    const u16 *ordered[]={u"",u" ",u"1",u"9",u"a",u"A",u"aa",u"aA",u"Aa",u"AA",u"B",
                          u"bA",u"baA",u"bz",u"Bz",u"Card",u"word",u"Z"};
    u8 left[64],right[64];
    for (u32 j=0;j<ARRAY_LEN(ordered);j++) {
        u32 n=0;
        while (ordered[j][n]) n++;
        C(kwin_vm_write(a.p.vm,OUT,ordered[j],(n+1)*2));
        const u64 len=text_op(map,0,0x1400,OUT,-1,0,0,0);
        C(len>1 && len<=sizeof left);
        C(!text_op(map,0,0x1400,OUT,-1,out1,(i32)len-1,122));
        C(text_op(map,0,0x1400,OUT,-1,out1,(i32)len,0)==len);
        C(kwin_vm_read(a.p.vm,left,out1,len) && !left[len-1]);
        for (u32 k=0;k<ARRAY_LEN(ordered);k++) {
            u32 m=0;
            while (ordered[k][m]) m++;
            C(kwin_vm_write(a.p.vm,RET,ordered[k],(m+1)*2));
            const u64 other=text_op(map,0,0x1400,RET,-1,out2,sizeof right,0);
            C(other>1 && other<=sizeof right && kwin_vm_read(a.p.vm,right,out2,other));
            const int order=memcmp(left,right,MIN(len,other));
            const u64 c=text_op(cmp,0,0x1000,OUT,(i32)n,RET,(i32)m,0);
            C(c==(j<k?1u:j>k?3u:2u));
            C(c==(order<0?1u:order>0?3u:2u));
        }
    }
    C(kwin_vm_write(a.p.vm,OUT,u"Caf\u00e9",10) && kwin_vm_write(a.p.vm,RET,u"CAFE\u0301",12));
    C(text_op(cmp,0,3,OUT,-1,RET,-1,0)==2);
    C(!text_op(cmp,0,0,OUT,-1,RET,-1,50));
    C(kwin_vm_write(a.p.vm,OUT,u"A- B.c",14) && kwin_vm_write(a.p.vm,RET,u"abc",8));
    C(text_op(cmp,0,5,OUT,-1,RET,-1,0)==2);
    C(text_op(cmp,0,4,OUT,-1,RET,-1,0)==3);
    C(!text_op(cmp,0,0,OUT,-1,RET,-1,50));
    C(!text_op(cmp,0,0x400,OUT,-1,RET,-1,1004));
    C(!text_op(cmp,0,1,OUT,1,TOP-1,1,998));
    C(!text_op(cmp,0,1,OUT,1,0,0,87));
    C(!issue9(cmp,0,0,OUT,1,RET,1,0,1,0,87));
    C(!issue9(cmp,0,0,OUT,1,RET,1,0,0,0x100000000ULL,87));
    C(kwin_vm_write(a.p.vm,OUT,u"a\0bc",10));
    C(text_op(cmp,0,0,OUT,4,RET,3,0)==2);
    C(text_op(cmp,0,0,OUT,-1,RET,-1,0)==1);
}

int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    kwin_vm *wrong=kwin_vm_create();
    C(wrong && kwin_vm_map(wrong,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    C(!kwin_nls_enable(&a.s,wrong));
    kwin_vm_destroy(wrong);
    setup(&a,100); setup(&b,200);
    u32 matched=0;
    for (u32 j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair x=pairs[j];
        const u64 va=kwin_nls_import(&a.s,x.dll,x.name,0);
        C(va==(x.op?kwin_invoke_address(x.op):0));
        if (va) matched++;
        C(!kwin_nls_import(&a.s,"user32.dll",x.name,0));
        C(!kwin_nls_import(&a.s,x.dll,x.name,1));
    }
    unsigned enabled=0;
    for (u32 k=KWIN_OP_LOW;k<KWIN_OP_END;k++) if (kwin_nls_op(k)) ++enabled;
    C(enabled==10 && matched==9 && !kwin_nls_op(UINT64_C(0x100000170)));
    C(!kwin_nls_import(&a.s,"kernel32.dll","getcpinfo",0));
    C(!kwin_nls_import(&a.s,"kernel32.dll","GetUserDefaultLocaleNameW",0));
    locale_matrix();
    codepages();
    check_types();
    check_case();
    check_order();
    callbacks();
    release(&b); release(&a);
    C(!a.s.depth && !a.s.approved && !a.s.policy);
    C(!live);
    printf("NLS PASS: %u assertions, %u matching ordinary slots in %zu pinned rows, no PE executed.\n",
           tests,matched,(size_t)ARRAY_LEN(pairs));
    return 0;
}
