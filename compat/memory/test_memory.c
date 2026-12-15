/* Host tests: use the real VM/kernel service implementation with simulated
 * physical memory and CPU registers. Do not execute arbitrary guest bytes. */
#include "kwin_memory.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static unsigned long tests;
static int live, fail_at = -1;
#define CHECK(e) do { ++tests; if (!(e)) { \
    fprintf(stderr, "memory failure %s:%d: %s\n", __FILE__, __LINE__, #e); exit(1); } } while (0)
#define ID(name,id) S_##name = id,
enum ids { KWIN_MEMORY_APIS(ID) };
#undef ID
u64 kwin_vm_test_cr3, kwin_vm_test_cr4, kwin_vm_test_efer;
bool kwin_vm_test_nx = true;
static _Alignas(4096) u64 root[512];
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void klog(const char *fmt, ...) { (void)fmt; CHECK(false); }
void *kmalloc_try(size_t n) {
    if (!fail_at) return NULL;
    if (fail_at > 0) --fail_at;
    void *p = malloc(n);
    CHECK(p);
    ++live;
    return p;
}
void kfree(void *p) { CHECK(p && live > 0); --live; free(p); }

#define PG UINT64_C(4096)
#define APP UINT64_C(0x400000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define R KWIN_VM_R
#define RW (KWIN_VM_R | KWIN_VM_W)
#define RX (KWIN_VM_R | KWIN_VM_X)
#define OUT (LOW + PG - 2)
#define VA KWIN_MEMORY_VA
#define END (VA + KWIN_MEMORY_BYTES)
#define RES 0x2000u
#define CMT 0x1000u
#define BOTH (RES | CMT)
#define DEC 0x4000u
#define REL 0x8000u
#define NA 1u
#define RO 2u
#define WR 4u
struct mbi {
    u64 base, allocation;
    u32 initial, partition;
    u64 region;
    u32 state, protect, type, pad;
};
struct guest { kwin_vm *vm; struct kwin_process p; struct kwin_memory *memory; };
static void construct(struct guest *g) {
    *g = (struct guest){0};
    g->vm = kwin_vm_create();
    CHECK(g->vm && kwin_vm_map(g->vm, APP, PG, R, "MZ", 2));
    CHECK(kwin_vm_map(g->vm, APP + PG, PG, RX, NULL, 0));
    CHECK(kwin_vm_map(g->vm, LOW, PG, RW, NULL, 0));
    CHECK(kwin_vm_map(g->vm, LOW + PG, 15 * PG, RW, NULL, 0));
    CHECK(kwin_process_fixture(&g->p, g->vm, "C:\\KamenOS\\Mem.exe",
                               APP, 2 * PG, 0x1000, LOW, TOP));
}
static void open_guest(struct guest *g) {
    construct(g);
    g->memory = kwin_memory_open(&g->p, 2 * PG);
    CHECK(g->memory);
    struct regs r = {.rax = S_GetProcessHeap};
    CHECK(!kwin_memory_call(g->memory, &r));
    CHECK(!kwin_vm_map(g->vm, VA + 3 * PG, PG, R, NULL, 0)); /* PTE absent, ownership not */
    CHECK(!kwin_vm_check(g->vm, VA, 1, R));
    CHECK(!kwin_vm_arena_map(g->vm, END - PG, 2 * PG));
    CHECK(kwin_vm_seal(g->vm) && kwin_process_ready(&g->p));
    CHECK(!kwin_memory_open(&g->p, 2 * PG));
    CHECK(!kwin_vm_arena_map(g->vm, END, PG));
}
static void close_guest(struct guest *g) {
    kwin_memory_close(g->memory);
    kwin_process_release(&g->p);
    kwin_vm_destroy(g->vm);
}
static u64 val(const kwin_vm *v, u64 address, size_t size) {
    u64 data = 0;
    CHECK(size <= 8 && kwin_vm_read(v, &data, address, size));
    return data;
}
static void store64(kwin_vm *v, u64 address, u64 value) {
    CHECK(kwin_vm_write(v, address, &value, 8));
}
static u64 call(struct guest *g, u32 op, u64 a, u64 b, u64 c, u64 d) {
    struct regs r = {.rax = op, .rcx = a, .rdx = b, .r8 = c, .r9 = d, .rip = 0x401000, .cs = 0x23};
    CHECK(kwin_memory_call(g->memory, &r));
    CHECK(r.rcx == a && r.rdx == b && r.r8 == c && r.r9 == d && r.rip == 0x401000 && r.cs == 0x23);
    return r.rax;
}
#define CALL(name,a,b,c,d) call(g,S_##name,a,b,c,d)
#define ALLOC(a,b,c,d) CALL(VirtualAlloc,a,b,c,d)
#define FREE(a,b,c) CALL(VirtualFree,a,b,c,0)
#define PROT(a,b,c,d) CALL(VirtualProtect,a,b,c,d)
#define QUERY(a,b,c) CALL(VirtualQuery,a,b,c,0)
static u32 error(struct guest *g) { u32 e; CHECK(kwin_process_read_error(&g->p,&e)); return e; }
static struct mbi query(struct guest *g, u64 address) {
    struct mbi data;
    CHECK(QUERY(address,OUT,sizeof(data)) == 48);
    CHECK(kwin_vm_read(g->vm,&data,OUT,sizeof(data)));
    CHECK(!data.partition && !data.pad && data.region && !(data.region % PG));
    CHECK(data.base == (address & ~(PG-1)));
    return data;
}
static void memory(struct guest *g) {
    kwin_vm *v = g->vm;
    struct mbi data = query(g,VA);
    CHECK(data.state == 0x10000 && !data.allocation && data.region == KWIN_MEMORY_BYTES);
    CHECK(!QUERY(VA,OUT,47) && error(g)==87);
    CHECK(!QUERY(VA,APP,48) && error(g)==998);
    CHECK(!QUERY(KWIN_VM_END,OUT,48) && error(g)==87);
    data = query(g,APP+PG+50);
    CHECK(data.state==CMT && data.type==0x1000000 && data.protect==0x20 && data.allocation==APP);
    CHECK(!ALLOC(0,0,BOTH,WR) && !ALLOC(0,1,0,WR) && !ALLOC(0,1,BOTH,0));
    CHECK(!ALLOC(0,PG,BOTH,0x40) && error(g)==87);
    CHECK(!ALLOC(0,UINT64_MAX,BOTH,WR) && error(g)==8);
    CHECK(!ALLOC(VA,PG,CMT,WR) && error(g)==487);
    CHECK(!ALLOC(END-1,2,BOTH,WR));
    CHECK(!ALLOC(UINT64_MAX,1,BOTH,WR));
    CHECK(!ALLOC(APP,PG,BOTH,WR));
    CHECK(!ALLOC(LOW-PG,PG,BOTH,WR));
    CHECK(ALLOC(VA+PG+1,2*PG,RES,WR)==VA);
    data = query(g,VA+5);
    CHECK(data.state==RES && data.initial==WR && !data.protect && data.region==4*PG);
    CHECK(!ALLOC(VA+PG,1,RES,WR));
    CHECK(!kwin_vm_check(v,VA,1,R));
    CHECK(!PROT(VA,1,WR,OUT) && error(g)==487);
    CHECK(ALLOC(VA+2*PG-1,2,CMT,WR)==VA+PG);
    CHECK(!kwin_vm_check(v,VA,1,R));
    CHECK(kwin_vm_check(v,VA+PG,2*PG,RW));
    CHECK(!kwin_vm_check(v,VA+3*PG,1,R));
    CHECK(!kwin_vm_check(v,VA+PG,1,KWIN_VM_X));
    CHECK(val(v,VA+2*PG-4,8)==0);
    store64(v,VA+2*PG-4,0x0102030405060708ull);
    CHECK(ALLOC(VA+PG,2*PG,CMT,RO)==VA+PG);
    CHECK(val(v,VA+2*PG-4,8)==0x0102030405060708ull && kwin_vm_check(v,VA+PG,1,RW));
    CHECK(!PROT(VA+PG,3*PG,RO,OUT));
    CHECK(!PROT(VA+PG,2*PG,RO,APP));
    CHECK(!PROT(VA+PG,PG,0x20,OUT));
    CHECK(kwin_vm_check(v,VA+PG,2*PG,RW));
    CHECK(PROT(VA+2*PG,1,RO,OUT) && val(v,OUT,4)==WR);
    CHECK(kwin_vm_check(v,VA+PG,2*PG,R));
    CHECK(!kwin_vm_check(v,VA+PG,2*PG,RW));
    CHECK(!kwin_vm_write(v,VA+2*PG-4,"12345678",8));
    CHECK(val(v,VA+2*PG-4,8)==0x0102030405060708ull);
    data = query(g,VA+2*PG+9);
    CHECK(data.region==PG && data.protect==RO && data.initial==WR && data.allocation==VA);
    CHECK(PROT(VA+PG,2*PG,NA,OUT) && val(v,OUT,4)==WR);
    CHECK(!kwin_vm_check(v,VA+PG,1,R));
    data = query(g,VA+PG);
    CHECK(data.region==2*PG && data.state==CMT && data.protect==NA);
    CHECK(PROT(VA+PG,2*PG,WR,OUT) && val(v,OUT,4)==NA);
    CHECK(val(v,VA+2*PG-4,8)==0x0102030405060708ull);
    CHECK(FREE(VA+PG,2*PG,DEC) && FREE(VA+PG,2*PG,DEC));
    CHECK(!kwin_vm_check(v,VA+PG,1,R));
    CHECK(ALLOC(VA+PG,2*PG,CMT,WR)==VA+PG);
    CHECK(!val(v,VA+2*PG-4,8));
    CHECK(!FREE(VA+PG,0,REL) && !FREE(VA+1,0,REL));
    CHECK(!FREE(VA,1,REL) && !FREE(VA,0,REL|DEC));
    CHECK(FREE(VA,0,DEC));
    CHECK(query(g,VA).state==RES);
    CHECK(FREE(VA,0,REL) && !FREE(VA,0,REL));
    CHECK(ALLOC(0,16*PG,BOTH,WR)==VA);
    CHECK(ALLOC(0,PG,CMT,WR)==VA+16*PG);
    CHECK(!PROT(VA+16*PG-1,2,RO,OUT));
    CHECK(!FREE(VA+16*PG-1,2,DEC));
    CHECK(!ALLOC(VA+16*PG-1,2,CMT,WR));
    CHECK(FREE(VA,0,REL) && FREE(VA+16*PG,0,REL));
    CHECK(ALLOC(0,KWIN_MEMORY_BYTES,BOTH,WR)==VA);
    store64(v,END-8,UINT64_MAX);
    CHECK(!ALLOC(0,1,BOTH,WR));
    CHECK(FREE(VA,0,REL));
    CHECK(ALLOC(END-PG,PG,BOTH,WR)==END-16*PG);
    CHECK(!val(v,END-8,8));
    CHECK(FREE(END-16*PG,0,REL));
    struct regs reg = {.rax=0x100000290ull};
    CHECK(!kwin_memory_call(g->memory,&reg));
}
static void heaps(struct guest *g) {
    kwin_vm *v = g->vm;
    u64 h = CALL(GetProcessHeap,0,0,0,0);
    CHECK(h && h == val(v,g->p.layout.peb+0x30,8));
    CHECK(!PROT(h,PG,RO,OUT));
    CHECK(!FREE(h,0,REL));
    CHECK(CALL(GetProcessHeaps,0,0,0,0)==1);
    CHECK(!CALL(HeapDestroy,h,0,0,0));
    CHECK(!CALL(HeapCreate,0x40000,0,0,0));
    CHECK(!CALL(HeapCreate,0,PG,1,0));
    u64 private = CALL(HeapCreate,0,0,PG,0);
    CHECK(private && h!=private);
    CHECK(CALL(GetProcessHeaps,2,OUT,0,0)==2 && val(v,OUT,8)==h && val(v,OUT+8,8)==private);
    CHECK(!CALL(GetProcessHeaps,2,APP,0,0));
    CHECK(CALL(HeapValidate,h,0,0,0));
    CHECK(!CALL(HeapValidate,0,0,0,0));
    u64 a = CALL(HeapAlloc,h,8,7,0), b = CALL(HeapAlloc,h,0,0,0);
    CHECK(a && b && a!=b && !((a|b)&15) && val(v,a,8)==0);
    CHECK(!kwin_vm_check(v,a,1,KWIN_VM_X));
    CHECK(CALL(HeapSize,h,0,a,0)==7 && !CALL(HeapSize,h,0,b,0));
    CHECK(CALL(HeapSize,h,0,a+1,0)==UINT64_MAX);
    CHECK(CALL(HeapSize,private,0,a,0)==UINT64_MAX);
    CHECK(!CALL(HeapFree,private,0,a,0));
    CHECK(CALL(HeapValidate,h,0,a,0));
    CHECK(!CALL(HeapValidate,private,0,a,0));
    CHECK(!CALL(HeapAlloc,h,0,UINT64_MAX,0));
    CHECK(!CALL(HeapAlloc,h,4,8,0));
    CHECK(!CALL(HeapReAlloc,h,8,0,32));
    CHECK(kwin_vm_write(v,a,"abcdefg",7));
    CHECK(!CALL(HeapReAlloc,h,16,a,8192) && val(v,a,7)==0x67666564636261ull);
    u64 c = CALL(HeapReAlloc,h,8,a,8192);
    CHECK(c && c!=a && val(v,c,7)==0x67666564636261ull);
    CHECK(!val(v,c+7,8) && !val(v,c+8184,8) && !val(v,a,8));
    CHECK(CALL(HeapReAlloc,h,16,c,4)==c && !val(v,c+4,4));
    CHECK(CALL(HeapReAlloc,h,8|16,c,31)==c && !val(v,c+4,8));
    CHECK(CALL(HeapFree,h,0,b,0) && !CALL(HeapFree,h,0,b,0));
    CHECK(CALL(HeapFree,h,0,c,0));
    a=CALL(HeapAlloc,private,0,PG,0);
    CHECK(a && !CALL(HeapAlloc,private,0,1,0));
    store64(v,a,UINT64_MAX);
    CHECK(CALL(HeapDestroy,private,0,0,0));
    CHECK(!val(v,a,8) && !CALL(HeapAlloc,private,0,1,0));
    CHECK(CALL(HeapCreate,0,0,0,0)!=private);
    CHECK(CALL(HeapValidate,h,0,0,0));
    u64 items[KWIN_HEAP_BLOCKS];
    for (unsigned i=0; i<KWIN_HEAP_BLOCKS; ++i) {
        items[i] = CALL(HeapAlloc,h,8,17,0);
        CHECK(items[i] && !val(v,items[i],8));
    }
    CHECK(!CALL(HeapAlloc,h,8,1,0));
    for (unsigned i=KWIN_HEAP_BLOCKS; i--;) CHECK(CALL(HeapFree,h,0,items[i],0));
    CHECK(CALL(HeapValidate,h,0,0,0));
}
static void isolation(struct guest *g) {
    struct guest other;
    open_guest(&other);
    u64 a=ALLOC(0,PG,BOTH,WR);
    CHECK(a==VA && !kwin_vm_check(other.vm,a,1,R));
    store64(g->vm,a,0xaabbccddu);
    CHECK(call(&other,S_VirtualAlloc,0,PG,BOTH,WR)==a);
    CHECK(!val(other.vm,a,8));
    CHECK(call(&other,S_VirtualFree,a,0,REL,0));
    CHECK(val(g->vm,a,8)==0xaabbccddu);
    u8 bad[2] = {KWIN_VM_R,RX};
    CHECK(!kwin_vm_arena_set(g->vm,a,2,bad,true));
    CHECK(val(g->vm,a,8)==0xaabbccddu && kwin_vm_check(g->vm,a,1,RW));
    CHECK(!kwin_vm_arena_set(g->vm,APP,1,bad,true));
    CHECK(!kwin_vm_arena_set(g->vm,LOW,1,bad,true));
    CHECK(!kwin_vm_arena_set(g->vm,END-PG,2,bad,true));
    CHECK(!kwin_vm_arena_set(g->vm,VA+1,1,bad,true));
    CHECK(!kwin_vm_arena_set(g->vm,VA,1,NULL,true));
    CHECK(!kwin_vm_arena_set(g->vm,VA,0,bad,true));
    CHECK(FREE(VA,0,REL));
    close_guest(&other);
}
static void oom(void) {
    for (int i=0;i<3;++i) {
        struct guest g;
        construct(&g);
        fail_at=i;
        CHECK(!kwin_memory_open(&g.p,2*PG));
        fail_at=-1;
        close_guest(&g);
        CHECK(!live);
    }
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    struct guest g;
    open_guest(&g);
    memory(&g);
    heaps(&g);
    isolation(&g);
    close_guest(&g);
    CHECK(!live);
    oom();
    printf("Win64 memory: %lu checks, 13 services, private NX arena, heaps, two-process isolation\n",tests);
}
