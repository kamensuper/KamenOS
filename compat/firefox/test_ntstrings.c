/* No guest code executes. Use the actual VM, service frame decoder and
 * authoritative primary/secondary-thread TEB helpers on inert user data. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kwin_ntstrings.h"
#include "../dll/kwin_bytes.h"

#define CHECK(v) do { ++assertions; if (!(v)) {fprintf(stderr,"ntstrings:%u: %s\n",__LINE__,#v);exit(1);} } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP-16*PG)
#define A (LOW+PG-7)
#define B (LOW+PG+17)
#define C (LOW+PG+40)
#define DATA (LOW+PG*2)
#define OTHER (LOW+PG*4)
#define WIDE (LOW+PG*6)
#define HUGE UINT64_C(0x10000000)
#define HOLE UINT64_C(0x80000000)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define BAD UINT32_C(0xc000000d)
#define ACCESS UINT32_C(0xc0000005)
#define OOM UINT32_C(0xc0000017)
#define OVERFLOW UINT32_C(0x80000005)

static unsigned assertions,live;
static int fail_after=-1;
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
static _Alignas(4096) u64 root[512];
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void klog(const char *msg,...) { (void)msg; CHECK(false); }
void *kmalloc_try(size_t n) {
    if (!fail_after) return NULL;
    if (fail_after>0) --fail_after;
    void *p=malloc(n);
    CHECK(p);
    ++live;
    return p;
}
void kfree(void *p) { CHECK(p && live); --live; free(p); }

struct process { struct kwin_process p; struct kwin_ntstrings state; };
struct string { u16 len,cap; u32 pad; u64 buffer; };
static struct process client,other;
static kwin_vm *vm;
static void init(struct process *c) {
    kwin_vm *v=kwin_vm_create();
    CHECK(v && kwin_vm_map(v,APP,PG,KWIN_VM_R,"MZ",2));
    CHECK(kwin_vm_map(v,APP+PG,PG,RX,NULL,0));
    CHECK(kwin_vm_map(v,LOW,PG,RW,NULL,0));
    CHECK(kwin_vm_map(v,LOW+PG,15*PG,RW,NULL,0));
    CHECK(kwin_vm_map(v,HUGE,17*PG,RW,NULL,0));
    CHECK(kwin_process_fixture(&c->p,v,"C:\\Mozilla\\firefox.exe",APP,2*PG,PG,LOW,TOP));
    CHECK(!kwin_ntstrings_enable(&c->state,v));
    CHECK(kwin_invoke_map(v));
    fail_after=0; CHECK(!kwin_ntstrings_enable(&c->state,v)); fail_after=-1;
    CHECK(!c->state.owner && !c->state.count);
    CHECK(kwin_ntstrings_enable(&c->state,v) && c->state.owner==v);
    CHECK(!kwin_ntstrings_enable(&c->state,v));
    CHECK(kwin_vm_check(v,KWIN_NTSTR_BASE,KWIN_NTSTR_BYTES,RW));
    CHECK(!kwin_vm_check(v,KWIN_NTSTR_BASE,1,KWIN_VM_X));
#ifdef KWIN_VM_SEC_BASE
    CHECK(kwin_vm_sections_reserve(v));
#endif
    CHECK(kwin_vm_seal(v) && kwin_process_ready(&c->p));
}
static void release(struct process *c) {
    kwin_vm *v=c->p.vm;
    kwin_process_release(&c->p);
    kwin_vm_destroy(v);
    *c=(struct process){0};
}

static struct regs frame(u32 op,u64 a,u64 b,u64 c) {
    return (struct regs){.rax=op,.rcx=a,.rdx=b,.r8=c,.rip=kwin_invoke_address(op)+7,
                         .cs=0x23,.rsp=TOP-40};
}
static u64 run(u32 op,u64 a,u64 b,u64 c) {
    struct regs r=frame(op,a,b,c);
    CHECK(kwin_ntstrings_call(&client.state,&client.p,&r));
    CHECK(r.rcx==a && r.rdx==b && r.r8==c && r.rsp==TOP-40 && r.rip==kwin_invoke_address(op)+7);
    return r.rax;
}
static void denied(u32 op,u64 a,u64 b,u64 c) {
    struct regs r=frame(op,a,b,c);
    CHECK(!kwin_ntstrings_call(&client.state,&client.p,&r));
}
#define CALL(name,a,b,c) run(KNTSTR_##name,a,b,c)
#define DENY(name,a,b,c) denied(KNTSTR_##name,a,b,c)
static void put(u64 at,const void *ptr,u32 n) { CHECK(kwin_vm_write(vm,at,ptr,n)); }
static struct string str(u64 at) {
    struct string s;
    CHECK(kwin_vm_read(vm,&s,at,sizeof s));
    return s;
}
static void fill(u64 at,u16 len,u16 cap,u64 ptr) {
    put(at,&(struct string){len,cap,0,ptr},16);
}
static void expect(u64 at,u16 len,u16 cap,u64 ptr) {
    struct string s=str(at);
    CHECK(s.len==len && s.cap==cap && s.buffer==ptr);
}
static void matches(u64 at,const void *expected,u32 n) {
    u8 data[2048];
    CHECK(n<=sizeof data && kwin_vm_read(vm,data,at,n));
    CHECK(!memcmp(data,expected,n));
}
static void gates(void) {
    struct kwin_ntstrings s={0};
    CHECK(!kwin_ntstrings_enable(&s,vm));
    CHECK(!kwin_ntstrings_import(&s,"ntdll.dll","RtlInitAnsiString",0));
    CHECK(!kwin_ntstrings_import(&client.state,"kernel32.dll","RtlInitAnsiString",0));
    CHECK(!kwin_ntstrings_import(&client.state,"ntdll.dll","rtlinitansistring",0));
    CHECK(!kwin_ntstrings_import(&client.state,"ntdll.dll",NULL,1));
    CHECK(!kwin_ntstrings_import(&client.state,"ntdll.dll","RtlInitAnsiString",1));
    CHECK(!kwin_ntstrings_import(&client.state,"api-ms-win-core-rtlsupport-l1-1-0.dll","RtlInitAnsiString",0));
    CHECK(!kwin_ntstrings_import(&client.state,"api-ms-win-core-rtlsupport-l1-1-1.dll","RtlCompareMemory",0));
    CHECK(kwin_ntstrings_import(&client.state,"api-ms-win-core-rtlsupport-l1-1-0.dll","RtlCompareMemory",0));
#define VERIFY(name,id,argc) CHECK(kwin_ntstrings_import(&client.state,"NTDLL.DLL",#name,0)==kwin_invoke_address(id));
    KWIN_NTSTR_APIS(VERIFY)
#undef VERIFY
    struct regs r=frame(KNTSTR_RtlGetLastWin32Error,0,0,0);
    CHECK(!kwin_ntstrings_call(&client.state,&other.p,&r));
    ++r.rip; CHECK(!kwin_ntstrings_call(&client.state,&client.p,&r)); --r.rip;
    r.cs=0x8; CHECK(!kwin_ntstrings_call(&client.state,&client.p,&r)); r.cs=0x23;
    r.rsp+=1; CHECK(!kwin_ntstrings_call(&client.state,&client.p,&r));
    denied(0x37f,0,0,0); denied(0x38e,0,0,0);
    CHECK(!CALL(RtlSetLastWin32Error,0xdeadbeef,0,0));
    CHECK(CALL(RtlGetLastWin32Error,0,0,0)==0xdeadbeef);
    struct kwin_thread_view t={.teb=LOW+10*PG,.tid=12};
    client.p.active=&t;
    CHECK(!CALL(RtlGetLastWin32Error,0,0,0));
    CHECK(!CALL(RtlSetLastWin32Error,73,0,0));
    CHECK(CALL(RtlGetLastWin32Error,0,0,0)==73);
    client.p.active=NULL;
    CHECK(CALL(RtlGetLastWin32Error,0,0,0)==0xdeadbeef);
    kwin_vm *v=kwin_vm_create();
    CHECK(v && kwin_vm_map(v,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    CHECK(!kwin_ntstrings_enable(&s,v)); kwin_vm_destroy(v);
    v=kwin_vm_create(); CHECK(v && kwin_invoke_map(v));
    CHECK(kwin_vm_map(v,KWIN_NTSTR_BASE+PG,PG,RW,NULL,0));
    CHECK(!kwin_ntstrings_enable(&s,v)); kwin_vm_destroy(v);
}

static void strings(void) {
    CHECK(!CALL(RtlInitUnicodeString,A,0,0)); expect(A,0,0,0);
    CHECK(!CALL(RtlInitAnsiString,A,0,0)); expect(A,0,0,0);
    put(TOP-2,"X",2);
    CHECK(!CALL(RtlInitAnsiString,A,TOP-2,0)); expect(A,1,2,TOP-2);
    CHECK(!CALL(RtlInitAnsiString,A,TOP-1,0)); expect(A,0,1,TOP-1);
    put(TOP-4,(u16[]){'Y',0},4);
    CHECK(!CALL(RtlInitUnicodeString,A,TOP-4,0)); expect(A,2,4,TOP-4);
    put(LOW+2*PG-1,(u16[]){'X','Y',0},6);
    CHECK(!CALL(RtlInitUnicodeString,A,LOW+2*PG-1,0)); expect(A,4,6,LOW+2*PG-1);
    DENY(RtlInitAnsiString,APP,DATA,0);
    DENY(RtlInitUnicodeString,A,TOP-1,0);
    DENY(RtlInitAnsiString,A,UINT64_MAX,0);
    DENY(RtlInitUnicodeString,A,A,0);
    u8 buf[2048]; memset(buf,'x',sizeof buf);
    for (unsigned j=0;j<32;j++) put(HUGE+j*sizeof buf,buf,sizeof buf);
    CHECK(!CALL(RtlInitAnsiString,A,HUGE,0)); expect(A,65534,65535,HUGE);
    CHECK(!CALL(RtlInitUnicodeString,A,HUGE,0)); expect(A,65532,65534,HUGE);
    put(DATA,(u16[]){'A',0,'B',0xe8,0x410},10);
    put(OTHER,(u16[]){'a',0,'b',0xc8,0x430},10);
    fill(A,10,10,DATA); fill(B,10,10,OTHER);
    CHECK(CALL(RtlEqualUnicodeString,A,B,1)==1);
    CHECK(CALL(RtlEqualUnicodeString,A,B,0)==0);
    CHECK((i32)CALL(RtlCompareUnicodeString,A,B,0)<0);
    CHECK((i32)CALL(RtlCompareUnicodeString,B,A,0)>0);
    CHECK(!CALL(RtlCompareUnicodeString,A,B,1));
    put(OTHER+4,(u16[]){'c'},2);
    CHECK(CALL(RtlEqualUnicodeString,A,B,1)==0);
    CHECK((i32)CALL(RtlCompareUnicodeString,A,B,1)<0);
    fill(B,4,10,OTHER);
    CHECK((i32)CALL(RtlCompareUnicodeString,A,B,1)>0);
    fill(B,9,10,OTHER); DENY(RtlEqualUnicodeString,A,B,1);
    fill(B,10,10,HOLE); DENY(RtlCompareUnicodeString,A,B,0);
    put(OTHER,(u16[]){0x6587},2); fill(B,2,2,OTHER);
    CHECK(!CALL(RtlEqualUnicodeString,A,B,0));
    CHECK(CALL(RtlEqualUnicodeString,B,B,1)==1);
    DENY(RtlCompareUnicodeString,A,B,1);
    memset(buf,0x5a,sizeof buf); put(DATA,buf,sizeof buf); put(OTHER,buf,sizeof buf);
    CHECK(CALL(RtlCompareMemory,DATA,OTHER,sizeof buf)==sizeof buf);
    for (unsigned i=0;i<sizeof buf;i++) {
        put(OTHER+i,"\0",1);
        CHECK(CALL(RtlCompareMemory,DATA,OTHER,sizeof buf)==i);
        put(OTHER+i,buf,1);
    }
    CHECK(!CALL(RtlCompareMemory,0,0,0)); DENY(RtlCompareMemory,DATA,HOLE,4);
    DENY(RtlCompareMemory,DATA,OTHER,UINT64_MAX);
}

static void bytes(void) {
    /* Compare against host C only on defined, entirely mapped operations. */
    u8 expected[2048],before[2048];
    u32 seed=17;
    for (unsigned i=0;i<sizeof expected;++i) {
        seed=1664525u*seed+1013904223u;
        before[i]=(u8)(seed>>16);
    }
    CHECK(!kwin_ntstrings_import(&client.state,"VCRUNTIME140.dll","memcpy",0));
    CHECK(!kwin_ntstrings_import(&client.state,"api-ms-win-core-rtlsupport-l1-1-0.dll","memcmp",0));
    CHECK(!kwin_ntstrings_import(&client.state,"ntdll.dll","Memcpy",0));
    CHECK(!CALL(memcmp,0,0,0)); CHECK(!CALL(memcpy,0,0,0));
    CHECK(CALL(memset,OTHER,8,0)==OTHER); CHECK(CALL(memmove,HUGE,0,0)==HUGE);
    put(DATA,before,sizeof before);
    CHECK(CALL(memcpy,OTHER,DATA,sizeof before)==OTHER);
    matches(OTHER,before,sizeof before);
    CHECK(!CALL(memcmp,DATA,OTHER,sizeof before));
    CHECK(CALL(memset,OTHER+513,UINT64_C(0x123400ff),777)==OTHER+513);
    memcpy(expected,before,sizeof expected); memset(expected+513,0xff,777);
    matches(OTHER,expected,sizeof expected);
    put(DATA+513,"\x7f",1);
    CHECK((i32)CALL(memcmp,DATA,OTHER,2048)<0);
    CHECK((i32)CALL(memcmp,OTHER,DATA,2048)>0);
    CHECK(CALL(RtlCompareMemory,DATA,OTHER,2048)==513);
    for (u32 n=0;n<1600;n+=13) {
        const u64 base=LOW+PG-127;
        u32 offset=(n*43u+1u)%375u;
        for (u32 j=0;j<2;j++) {
            u32 dst=j?offset:0,src=j?0:offset;
            memcpy(expected,before,sizeof before); put(base,before,sizeof before);
            memmove(expected+dst,expected+src,n);
            CHECK(CALL(memmove,base+dst,base+src,n)==base+dst);
            matches(base,expected,sizeof expected);
        }
    }
    put(DATA,before,sizeof before);
    DENY(memcpy,DATA+1,DATA,1500); matches(DATA,before,sizeof before);
    CHECK(CALL(memcpy,DATA,DATA,17)==DATA);
    DENY(memcpy,APP,DATA,4); DENY(memmove,DATA,HOLE,4);
    DENY(memset,APP+PG,99,4); DENY(memcmp,DATA,0,8);
    DENY(memcmp,DATA,OTHER,UINT64_MAX); DENY(memmove,DATA,OTHER,UINT64_MAX);
    DENY(memset,UINT64_MAX-8,0,16); DENY(memset,DATA,0,(8u<<20)+1u);
    put(TOP-512,before,512);
    DENY(memmove,TOP-512,DATA,513); matches(TOP-512,before,512);
    DENY(memset,TOP-512,99,513); matches(TOP-512,before,512);
    DENY(memcpy,DATA,TOP-512,513); matches(DATA,before,sizeof before);
    CHECK(CALL(RtlGetLastWin32Error,0,0,0)==0xdeadbeef);
}

static void dup(void) {
    fill(A,0,0,0);
    CHECK(!CALL(RtlDuplicateUnicodeString,0,A,B)); expect(B,0,0,0);
    CHECK(!CALL(RtlDuplicateUnicodeString,1,A,B)); expect(B,0,0,0);
    CHECK(CALL(RtlDuplicateUnicodeString,2,A,B)==BAD);
    CHECK(CALL(RtlDuplicateUnicodeString,4,A,B)==BAD);
    CHECK(!CALL(RtlDuplicateUnicodeString,3,A,B)); expect(B,0,2,KWIN_NTSTR_BASE);
    CHECK(!CALL(RtlFreeUnicodeString,B,0,0)); expect(B,0,0,0);
    CHECK(!CALL(RtlFreeUnicodeString,B,0,0));
    static const u16 word[]={'A',0,'B',0x401,0};
    put(DATA,word,sizeof word); fill(A,8,8,DATA);
    CHECK(!CALL(RtlDuplicateUnicodeString,0,A,B)); expect(B,8,8,KWIN_NTSTR_BASE);
    matches(KWIN_NTSTR_BASE,word,8);
    CHECK(!CALL(RtlDuplicateUnicodeString,1,B,C)); expect(C,8,10,KWIN_NTSTR_BASE+16);
    matches(KWIN_NTSTR_BASE+16,word,10);
    fill(B,8,8,KWIN_NTSTR_BASE+1); DENY(RtlFreeUnicodeString,B,0,0);
    CHECK(client.state.count==2);
    fill(B,8,8,KWIN_NTSTR_BASE); CHECK(!CALL(RtlFreeUnicodeString,B,0,0));
    matches(KWIN_NTSTR_BASE,(u8[8]){0},8);
    CHECK(!CALL(RtlFreeUnicodeString,C,0,0)); CHECK(!client.state.count);
    fill(B,8,8,KWIN_NTSTR_BASE); DENY(RtlFreeUnicodeString,B,0,0);
    CHECK(CALL(RtlDuplicateUnicodeString,1,B,C)==BAD);
    CHECK(CALL(RtlDuplicateUnicodeString,1,A,A)==BAD);
    CHECK(CALL(RtlDuplicateUnicodeString,1,A,APP)==ACCESS);
    fill(A,10,8,DATA); CHECK(CALL(RtlDuplicateUnicodeString,1,A,B)==BAD);
    fill(A,8,8,HOLE); CHECK(CALL(RtlDuplicateUnicodeString,1,A,B)==ACCESS);
    fill(A,65534,65534,HUGE);
    CHECK(CALL(RtlDuplicateUnicodeString,1,A,B)==0xc0000106u);
    for (unsigned i=0;i<8;i++) CHECK(!CALL(RtlDuplicateUnicodeString,0,A,OTHER+16*i));
    CHECK(CALL(RtlDuplicateUnicodeString,0,A,B)==OOM);
    for (unsigned i=0;i<8;i++) CHECK(!CALL(RtlFreeUnicodeString,OTHER+16*i,0,0));
    CHECK(!client.state.count);
    fill(A,8,8,DATA);
    for (unsigned i=0;i<KWIN_NTSTR_BLOCKS;i++)
        CHECK(!CALL(RtlDuplicateUnicodeString,1,A,OTHER+16*i));
    CHECK(CALL(RtlDuplicateUnicodeString,1,A,B)==OOM);
    for (unsigned i=0;i<KWIN_NTSTR_BLOCKS;i++)
        CHECK(!CALL(RtlFreeUnicodeString,OTHER+16*((i*61)%KWIN_NTSTR_BLOCKS),0,0));
    CHECK(!client.state.count);
}

static void ansi(void) {
    static const u8 text[]={'A',0,'Z',0x80,0x93,0xe9};
    static const u16 wide[]={'A',0,'Z',0x20ac,0x201c,0xe9,0};
    put(DATA,text,sizeof text); fill(A,sizeof text,sizeof text,DATA);
    CHECK(!CALL(RtlAnsiStringToUnicodeString,B,A,1));
    expect(B,12,14,KWIN_NTSTR_BASE); matches(str(B).buffer,wide,sizeof wide);
    CHECK(!CALL(RtlFreeUnicodeString,B,0,0)); CHECK(!client.state.count);
    put(WIDE,"abcd",4); fill(B,0,12,WIDE);
    CHECK(CALL(RtlAnsiStringToUnicodeString,B,A,0)==OVERFLOW);
    expect(B,12,12,WIDE); matches(WIDE,"abcd",4);
    fill(B,0,16,WIDE); CHECK(!CALL(RtlAnsiStringToUnicodeString,B,A,0));
    expect(B,12,16,WIDE); matches(WIDE,wide,sizeof wide);
    DENY(RtlFreeUnicodeString,B,0,0);
    fill(B,0,16,APP); CHECK(CALL(RtlAnsiStringToUnicodeString,B,A,0)==ACCESS);
    fill(B,0,16,DATA); CHECK(CALL(RtlAnsiStringToUnicodeString,B,A,0)==BAD);
    fill(B,0,16,A); CHECK(CALL(RtlAnsiStringToUnicodeString,B,A,0)==BAD);
    CHECK(CALL(RtlAnsiStringToUnicodeString,A,A,0)==BAD);
    CHECK(CALL(RtlAnsiStringToUnicodeString,APP,A,1)==ACCESS);
    fill(A,32767,32767,HUGE); CHECK(CALL(RtlAnsiStringToUnicodeString,B,A,1)==0xc00000f0u);
    fill(A,0,0,0); CHECK(!CALL(RtlAnsiStringToUnicodeString,B,A,1));
    expect(B,0,2,KWIN_NTSTR_BASE); matches(KWIN_NTSTR_BASE,"\0",2);
    CHECK(!CALL(RtlFreeUnicodeString,B,0,0));
    CHECK(CALL(RtlGetLastWin32Error,0,0,0)==0xdeadbeef);
}

#ifdef KWIN_VM_SEC_BASE
static void aliases(void) {
    const u64 low=KWIN_VM_SEC_BASE,high=low+KWIN_VM_SEC_BYTES;
    const u64 ro=high+KWIN_VM_SEC_BYTES;
    static u8 original[KWIN_VM_SEC_BYTES],copy[KWIN_VM_SEC_BYTES],actual[KWIN_VM_SEC_BYTES];
    static const u8 empty[KWIN_VM_SEC_BYTES];
    u32 seed=4223;
    for (u32 j=0;j<KWIN_VM_SEC_BYTES;j++) {
        seed=1664525u*seed+1013904223u;
        original[j]=(u8)(seed>>16);
    }
    CHECK(kwin_vm_section_init(vm,0,2,true));
    CHECK(kwin_vm_section_bind(vm,0,0,0,2,RW));
    CHECK(kwin_vm_section_bind(vm,1,0,0,2,RW));
    CHECK(kwin_vm_section_bind(vm,2,0,0,2,KWIN_VM_R));
    /* Virtual and backing order differ. Include cross-page transfers. */
    for (u32 i=1;i<=1800;i+=127) {
        for (u32 j=0;j<2;j++) {
            u32 dst=j?i:0,src=j?0:i;
            u64 d=(j?low:high)+dst,source=(j?high:low)+src;
            put(low,original,8192);
            memcpy(copy,original,8192);
            memmove(copy+dst,copy+src,6000);
            CHECK(kwin_vm_overlap(vm,d,6000,source,6000));
            DENY(memcpy,d,source,6000);
            CHECK(kwin_vm_read(vm,actual,low,8192) && !memcmp(actual,original,8192));
            CHECK(CALL(memmove,d,source,6000)==d);
            CHECK(kwin_vm_read(vm,actual,low,8192) && !memcmp(actual,copy,8192));
            CHECK(!memcmp(client.state.move_snapshot,empty,sizeof empty));
        }
    }
    put(low,original,8192);
    DENY(memmove,ro+2,high,4096); DENY(memcpy,ro,low+5000,10);
    DENY(memset,ro,32,8192);
    DENY(memmove,low+1,high,8192); /* trailing page not mapped */
    CHECK(kwin_vm_read(vm,actual,low,8192) && !memcmp(actual,original,8192));
    CHECK(CALL(memmove,high+1,ro,7777)==high+1);
    CHECK(kwin_vm_read(vm,actual,low+1,7777) && !memcmp(actual,original,7777));
    CHECK(CALL(memcpy,low+6000,high,1024)==low+6000);
    CHECK(!CALL(memcmp,low+6000,high,1024));
    /* Descriptor and payload aliases must not sneak past overlap checks. */
    put(low,"hello",6);
    DENY(RtlInitAnsiString,high,low,0);
    fill(low+128,5,6,low);
    CHECK(CALL(RtlAnsiStringToUnicodeString,high+128,low+128,1)==BAD);
    fill(A,0,32,high);
    CHECK(CALL(RtlAnsiStringToUnicodeString,A,low+128,0)==BAD);
    matches(low,"hello",6);
    fill(low+128,4,6,low);
    CHECK(CALL(RtlDuplicateUnicodeString,1,low+128,high+128)==BAD);
    CHECK(CALL(RtlDuplicateUnicodeString,1,low+128,high)==BAD);
    CHECK(!client.state.count);
    CHECK(kwin_vm_section_unbind(vm,2));
    CHECK(kwin_vm_section_unbind(vm,1));
    CHECK(kwin_vm_section_unbind(vm,0));
    CHECK(kwin_vm_section_init(vm,0,KWIN_VM_SEC_BYTES/4096u,true));
    for (u32 i=0;i<3;i++)
        CHECK(kwin_vm_section_bind(vm,i,0,0,KWIN_VM_SEC_BYTES/4096u,RW));
    put(low,original,sizeof original);
    CHECK(CALL(memmove,high,low,KWIN_VM_SEC_BYTES)==high);
    CHECK(!memcmp(client.state.move_snapshot,empty,sizeof empty));
    DENY(memmove,high+1,low,KWIN_VM_SEC_BYTES+1);
    CHECK(kwin_vm_read(vm,actual,low,sizeof actual) && !memcmp(actual,original,sizeof actual));
    CHECK(!memcmp(client.state.move_snapshot,empty,sizeof empty));
    CHECK(kwin_vm_section_unbind(vm,2));
    CHECK(kwin_vm_section_bind(vm,2,0,65536,16,RW));
    memcpy(copy,original,sizeof copy);
    memmove(copy+65537,copy+65536,65535);
    CHECK(CALL(memmove,low+65537,ro,65535)==low+65537);
    CHECK(kwin_vm_read(vm,actual,low,sizeof actual) && !memcmp(actual,copy,sizeof actual));
    for (u32 i=0;i<3;i++) CHECK(kwin_vm_section_unbind(vm,i));
}
#endif

int main(void) {
    kwin_vm_test_cr3=(u64)(uintptr_t)root;
    init(&client); init(&other); vm=client.p.vm;
    gates(); strings(); bytes(); dup(); ansi();
#ifdef KWIN_VM_SEC_BASE
    aliases();
#endif
    release(&other); release(&client);
    CHECK(!live);
    printf("NT strings: %u checks, 14 exports, exact contract alias, two VMs, no leaked VM resources\n",assertions);
}
