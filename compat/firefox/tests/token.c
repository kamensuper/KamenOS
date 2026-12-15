/* Win64 ABI tests for two simultaneous unsigned scratch process contexts.
 * Uses real kernel code and VM page ownership; there is no PE execution. */
#include "compat/firefox/kwin_ff_token.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define OUT (LOW+PG-2)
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
struct proc { struct kwin_process p; struct kwin_ff_handles h; struct kwin_ff_token token; };
static struct proc a,b;
static void setup(struct proc *s,u32 pid) {
    *s=(struct proc){0};
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_ff_handles_enable(&s->h,vm));
    C(kwin_invoke_map(vm));
    C(kwin_ff_handles_enable(&s->h,vm));
    C(!kwin_ff_handles_enable(&s->h,vm));
    C(kwin_ff_token_enable(&s->token,&s->h));
    C(!kwin_ff_token_enable(&s->token,&s->h));
    C(kwin_vm_sections_reserve(vm));
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path="C:\\Mozilla\\firefox.exe",.directory="C:\\Mozilla"
    };
    C(kwin_process_map(&s->p,vm,&req));
    C(kwin_vm_seal(vm) && kwin_process_ready(&s->p));
    C(kwin_vm_section_init(vm,0,2,true));
    C(kwin_vm_section_bind(vm,0,0,0,2,RW));
    C(kwin_vm_section_bind(vm,1,0,0,2,RW));
}
static void tear(struct proc *s) {
    kwin_vm *vm=s->p.vm;
    kwin_ff_handles_release(&s->h);
    C(!kwin_ff_token_import(&s->token,"api-ms-win-security-base-l1-1-0.dll","InitializeAcl",0));
    C(!s->h.owner && !s->h.active);
    kwin_process_release(&s->p);
    kwin_vm_destroy(vm);
}
static u64 call(struct proc *s,u32 id,u64 x,u64 y,u64 z,u64 w,u64 u,u64 v,u64 q) {
    u64 extras[]={u,v,q};
    struct regs r={.cs=0x23,.rax=id,.rip=kwin_invoke_address(id)+7,.rsp=TOP-104,
                   .rcx=x,.rdx=y,.r8=z,.r9=w};
    C(kwin_vm_write(s->p.vm,r.rsp+40,extras,sizeof extras));
    C(kwin_ff_handles_call(&s->h,&s->p,&r));
    return r.rax;
}
#define ONE(s,id,h) call((s),KFFH_##id,(h),0,0,0,0,0,0)
#define EVENT(s,m,i) call((s),KFFH_CreateEventW,0,m,i,0,0,0,0)
#define NT(op,h,p,r,f) call(&a,KFFH_##op,UINT64_MAX,h,UINT64_MAX,p,r,0,f)
#define SET(h,m,v) call(&a,KFFH_SetHandleInformation,h,m,v,0,0,0,0)
#define COUNT() call(&a,KFFH_GetProcessHandleCount,UINT64_MAX,OUT,0,0,0,0,0)
static u32 error(struct proc *s) { u32 v; C(kwin_process_read_error(&s->p,&v)); return v; }
static u64 output(void) { u64 v; C(kwin_vm_read(a.p.vm,&v,OUT,8)); return v; }
static const struct pair { const char *dll, *name; u32 op; unsigned image; } pairs[]={
#include <token_rows.inc>
};
static void names(void) {
    unsigned totals[5]={0},hits[5]={0};
    const unsigned counts[]={324,235,185,35,27},admitted[]={0,9,0,0,0};
    for (unsigned i=0;i<ARRAY_LEN(pairs);i++) {
        const struct pair e=pairs[i];
        ++totals[e.image];
        u64 va=kwin_ff_token_import(&a.token,e.dll,e.name,0);
        C(va==kwin_invoke_address(e.op));
        C(!kwin_ff_token_import(&a.token,e.dll,e.name,1));
        if (va) {
            C(kwin_ff_token_op(e.op) && !kwin_ff_handles_op(e.op));
            C(kwin_vm_check(a.p.vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(a.p.vm,va,1,KWIN_VM_W));
            ++hits[e.image];
        }
    }
    for (unsigned i=0;i<5;i++) C(totals[i]==counts[i] && hits[i]==admitted[i]);
    C(!kwin_ff_token_import(&a.token,"ntdll.dll","GetTokenInformation",0));
    C(!kwin_ff_token_import(&a.token,"api-ms-win-core-processthreads-l1-1-0.dll","GetTokenInformation",0));
    C(!kwin_ff_token_import(&a.token,"kernel32.dll","InitializeAcl",0));
}
static struct regs frame(u32 op,u64 x,u64 y,u64 z,u64 w) {
    return (struct regs){.cs=0x23,.ss=0x1b,.vec=0x80,.rflags=0x202,
                         .rax=op,.rip=kwin_invoke_address(op)+7,.rsp=TOP-104,
                         .rcx=x,.rdx=y,.r8=z,.r9=w};
}
static struct regs invoke(u32 id,u64 x,u64 y,u64 z,u64 w,u64 u) {
    struct regs r=frame(id,x,y,z,w);
    C(kwin_vm_write(a.p.vm,r.rsp+40,&u,8));
    C(kwin_ff_token_call(&a.token,&a.p,&r));
    return r;
}
static void put(u64 at,u64 v) { C(kwin_vm_write(a.p.vm,at,&v,8)); }
static u64 get(u64 at) { u64 v; C(kwin_vm_read(a.p.vm,&v,at,8)); return v; }
#define TOKEN(x,y,z) invoke(KFT_OpenProcessToken,x,y,z,0,0).rax
#define QUERY(h,t,at,size) invoke(KFT_GetTokenInformation,h,t,at,size,OUT).rax
#define KNOWN(t,at) invoke(KFT_CreateWellKnownSid,t,0,at,OUT,0).rax
#define ACL(at,size,rev) invoke(KFT_InitializeAcl,at,size,rev,0,0).rax
#define ACE(at,rev,mask,who) invoke(KFT_AddAccessAllowedAce,at,rev,mask,who,0).rax
#define SD(at,rev) invoke(KFT_InitializeSecurityDescriptor,at,rev,0,0,0).rax
#define DACL(at,present,acl,d) invoke(KFT_SetSecurityDescriptorDacl,at,present,acl,d,0).rax
#define OWNER(at,who,d) invoke(KFT_SetSecurityDescriptorOwner,at,who,d,0,0).rax
#define GROUP(at,who,d) invoke(KFT_SetSecurityDescriptorGroup,at,who,d,0,0).rax
#define P (LOW+0x100u)
#define Q (LOW+0x200u)
#define T (LOW+0x300u)
#define LIST (LOW+0x400u)
#define DES (LOW+0x600u)
#define TMP (LOW+0x800u)
static void capability(void) {
    setup(&a,40); setup(&b,60);
    names();
    struct regs r=frame(KFT_OpenProcessToken,UINT64_MAX,8,OUT,0);
    C(!kwin_ff_token_call(&a.token,&b.p,&r));
    r.cs=0; C(!kwin_ff_token_call(&a.token,&a.p,&r));
    r.cs=0x23; ++r.rip; C(!kwin_ff_token_call(&a.token,&a.p,&r));
    C(!TOKEN(UINT64_MAX,0x20,OUT) && error(&a)==5);
    C(!TOKEN(UINT64_MAX,0xffffffff,OUT) && error(&a)==5);
    C(!TOKEN(UINT64_MAX,8,TOP-7) && error(&a)==998);
    C(!a.h.active);
    u64 p,limited;
    C(!kwin_ffh_self_open(&a.h,40,0x1000,&p));
    C(!kwin_ffh_self_open(&a.h,40,1,&limited));
    C(!TOKEN(limited,8,OUT) && error(&a)==5);
    C(TOKEN(p,8,OUT));
    const u64 h=output();
    C(h && a.h.active==3);
    C(!kwin_ffh_token_query(&a.h,h,40) && kwin_ffh_token_query(&b.h,h,40)==6);
    C(kwin_ffh_token_query(&a.h,h,41)==6);
    C(!TOKEN(h,8,OUT) && error(&a)==6);
    C(!QUERY(p,1,P,88) && error(&a)==6);
    C(!NT(NtDuplicateObject,h,OUT,0,0));
    const u64 reduced=output();
    C(!QUERY(reduced,1,P,88) && error(&a)==5);
    C(NT(NtDuplicateObject,h,OUT,0x28,0)==0xc0000022u);
    C(!QUERY(h,1,0,0) && error(&a)==122 && (u32)output()==44);
    C(!QUERY(h,1,TOP-32,88) && error(&a)==998);
    C(!QUERY(h,1,OUT,88) && error(&a)==87);
    C(!invoke(KFT_GetTokenInformation,h,1,KWIN_VM_SEC_BASE,88,
              KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES).rax && error(&a)==87);
    C(!QUERY(h,25,P,88) && error(&a)==50);
    C(QUERY(h,1,P,88) && (u32)output()==44 && get(P)==P+16 && !get(P+8));
    C(QUERY(h,4,Q,76) && get(Q)==Q+8 && get(Q+8)==get(P+16));
    C(QUERY(h,5,Q,76) && (u32)output()==24 && get(Q)==Q+8);
    C(QUERY(h,2,T,100) && get(T)==2 && get(T+8)==T+40 && get(T+24)==T+56);
    C(get(T+56)==get(Q+8) && get(T+64)==get(Q+16));
    C(QUERY(h,3,T,4) && !(u32)get(T));
    C(QUERY(h,8,T,4) && (u32)get(T)==1);
    C(QUERY(h,18,T,4) && (u32)get(T)==1);
    C(QUERY(h,20,T,4) && !(u32)get(T));
    C(QUERY(h,29,T,4) && !(u32)get(T));
    C(QUERY(h,31,T,76) && !get(T) && (u32)output()==8);
    C(ONE(&a,CloseHandle,h));
    C(!QUERY(h,1,P,88) && error(&a)==6);
    tear(&a); tear(&b); C(!live);
}
/* Replay the API shapes of the verified mozglue import sites. Only
 * supervisor handlers run on inert fixtures, not a byte of Mozilla code. */
static void descriptor(void) {
    setup(&a,40);
    C(ACL(LIST,0x184,2));
    C(TOKEN(UINT64_MAX,8,OUT)); u64 h=output();
    C(QUERY(h,1,P,0x58));
    C(ACE(LIST,2,1,get(P)));
    put(OUT,68); C(KNOWN(22,TMP) && (u32)output()==12);
    C(get(TMP)==UINT64_C(0x0500000000000101) && (u32)get(TMP+8)==18);
    C(ACE(LIST,2,1,TMP));
    put(OUT,68); C(KNOWN(26,TMP) && (u32)output()==16);
    C(get(TMP)==UINT64_C(0x0500000000000201) && get(TMP+8)==UINT64_C(0x22000000020));
    C(ACE(LIST,2,1,TMP));
    C(QUERY(h,31,T,0x4c) && !get(T));
    C(QUERY(h,5,Q,0x4c));
    C(SD(DES,1) && get(DES)==1 && !get(DES+8) && !get(DES+32));
    C(DACL(DES,1,LIST,0) && get(DES+32)==LIST && get(DES)==0x40001);
    C(OWNER(DES,get(P),0) && get(DES+8)==get(P));
    C(GROUP(DES,get(Q),0) && get(DES+16)==get(Q));
    put(OUT,68); C(KNOWN(84,TMP) && get(TMP)==UINT64_C(0x0f00000000000201));
    C(get(TMP+8)==UINT64_C(0x100000002));
    C(ACE(LIST,2,1,TMP) && (u16)(get(LIST)>>32)==4);
    C(get(LIST+8)==UINT64_C(0x100240000) && get(LIST+16)==get(P+16));
    C(OWNER(DES,get(P),1) && GROUP(DES,get(Q),1) && get(DES)==0x70001);
    C(DACL(DES,1,LIST,1) && get(DES)==0xf0001);
    C(!DACL(DES,1,0,0) && error(&a)==50 && get(DES)==0xf0001);
    C(DACL(DES,0,TOP,0) && !get(DES+32) && get(DES)==0x30001);
    C(ONE(&a,CloseHandle,h));
    tear(&a); C(!live);
}
static void bad_inputs(void) {
    setup(&a,40);
    C(!ACL(LIST,8,1) && error(&a)==1305);
    C(!ACL(LIST,7,2) && error(&a)==87);
    C(!ACL(LIST,0x10000,2) && error(&a)==87);
    C(!ACL(TOP-4,8,2) && error(&a)==998);
    C(!SD(DES,0) && error(&a)==1305);
    put(DES,0x80000001u);
    C(!OWNER(DES,0,0) && error(&a)==1361);
    put(DES,2); C(!GROUP(DES,0,0) && error(&a)==1338);
    C(SD(DES,1));
    put(OUT,0); C(!KNOWN(1,TMP) && error(&a)==122 && (u32)output()==12);
    C(KNOWN(1,TMP));
    C(!KNOWN(999,TMP) && error(&a)==50);
    C(ACL(LIST,8,2));
    const u64 before=get(LIST);
    C(!ACE(LIST,2,1,TMP) && error(&a)==1344 && get(LIST)==before);
    put(LIST,before+(UINT64_C(1)<<32));
    C(!ACE(LIST,2,1,TMP) && error(&a)==1336);
    C(!DACL(DES,1,LIST,0) && error(&a)==1336);
    C(ACL(LIST,0x100,2));
    put(TMP,0x1001);
    C(!ACE(LIST,2,1,TMP) && error(&a)==1337);
    C(!GROUP(DES,TMP,0) && error(&a)==1337);
    C(!ACE(LIST,2,1,TOP-4) && error(&a)==998);
    put(OUT,68); C(KNOWN(27,LIST+16));
    C(!ACE(LIST,2,1,LIST+16) && error(&a)==87);
    C(KNOWN(27,TMP));
    C(ACE(LIST,4,0x55,TMP) && (u8)get(LIST)==4);
    put(LIST+8,UINT64_C(0x5500010000));
    C(!ACE(LIST,2,1,TMP) && error(&a)==1336);
    tear(&a); C(!live);
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    capability(); descriptor(); bad_inputs();
    printf("Token checks: PASS %u (9 mozglue slots, isolated principal and descriptor serialization only)\n",tests);
}
