/* Host: the production kwin_vm implementation, with only physical address
 * and control-register access replaced by the OS's approved host backend.
 * Test actual signed-source bytes as data. Do not execute a PE or thunk. */
#include "kwin_ff_gate.h"
#include "kwin_vm.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned checks,active,attempts,fail_at;
static size_t used,peak;
#define CHECK(expr) do { ++checks; if (!(expr)) {     fprintf(stderr,"gate: %d: %s\n",__LINE__,#expr); exit(1); } } while (0)
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
static _Alignas(4096) u64 root[512];
static struct block { void *p;size_t len;bool private_copy; } objects[96];
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void klog(const char *fmt,...) { (void)fmt;CHECK(false); }
void *kmalloc_try(size_t n) {
    ++attempts;
    if (fail_at && attempts==fail_at) return NULL;
    CHECK(active<sizeof objects/sizeof *objects);
    void *p=malloc(n);
    CHECK(p);
    memset(p,0xbd,n);
    objects[active++]=(struct block){p,n,attempts<=6};
    used+=n; if (peak<used) peak=used;
    return p;
}
void kfree(void *p) {
    unsigned i=0;
    while (i<active && objects[i].p!=p) ++i;
    CHECK(i<active && used>=objects[i].len);
    if (objects[i].private_copy) {
        const u8 *data=p;
        u8 any=0;
        for (size_t j=0;j<objects[i].len;++j) any|=data[j];
        CHECK(!any);
    }
    used-=objects[i].len;
    objects[i]=objects[--active];
    free(p);
}
static enum kwin_gate_status probe(const struct kwin_guard_input *in,unsigned fail) {
    struct kwin_gate_proof proof;
    memset(&proof,0xcc,sizeof proof);
    attempts=0;fail_at=fail;
    enum kwin_gate_status rc=kwin_ff_gate_probe(in,&proof);
    CHECK(!active && !used && kwin_vm_test_cr3==(u64)(uintptr_t)root);
    for (unsigned i=0;i<512;++i) CHECK(!root[i]);
    if (rc==KWIN_GATE_REHEARSED) {
        CHECK(!fail && proof.images==5 && proof.slots==10 &&
              proof.checked==1311 && proof.dispatched==1311 &&
              proof.denied==1750 && proof.negative==4452);
    } else CHECK(!memcmp(&proof,&(struct kwin_gate_proof){0},sizeof proof));
    return rc;
}
int main(int argc,char **argv) {
    static const u32 lengths[]={1081984,736384,643512,178616,50112};
    static const u32 slots[]={0x6d9b0,0xa2458,0x63638,0x20148,0x5100};
    struct kwin_pe_plan plan[5],old[5];
    struct kwin_guard_input in[5];
    u8 *stage[5],*saved[5];
    if (argc!=6) return 2;
    kwin_vm_test_cr3=(u64)(uintptr_t)root;
    for (unsigned i=0;i<5;++i) {
        FILE *f=fopen(argv[i+1],"rb");
        u8 *raw=malloc(lengths[i]);
        CHECK(raw && f && fread(raw,1,lengths[i],f)==lengths[i] && fgetc(f)==EOF && !fclose(f));
        CHECK(!kwin_pe_parse(raw,lengths[i],plan+i));
        u32 n=plan[i].image_size;
        u64 base=plan[i].image_base+(i>1?(i-1)*0x1000000u:0);
        stage[i]=malloc(n);saved[i]=malloc(n);
        CHECK(stage[i] && saved[i] && !kwin_pe_stage(raw,lengths[i],plan+i,base,stage[i],n));
        memcpy(saved[i],stage[i],n);
        in[i]=(struct kwin_guard_input){plan+i,stage[i],n,base};
        free(raw);
    }
    memcpy(old,plan,sizeof old);
    struct kwin_gate_proof proof;
    CHECK(kwin_ff_gate_probe(in,NULL)==KWIN_GATE_ARGUMENT);
    CHECK(kwin_ff_gate_probe(NULL,&proof)==KWIN_GATE_ARGUMENT);
    CHECK(kwin_ff_gate_probe(in,(void *)in)==KWIN_GATE_ARGUMENT);
    for (unsigned i=0;i<5;++i) {
        CHECK(kwin_ff_gate_probe(in,(void *)stage[i])==KWIN_GATE_ARGUMENT);
        CHECK(kwin_ff_gate_probe(in,(void *)(plan+i))==KWIN_GATE_ARGUMENT);
        const size_t offset[]={32,slots[i],slots[i]+16,plan[i].entry_rva,in[i].bytes-1};
        for (unsigned j=0;j<sizeof offset/sizeof *offset;++j) {
            stage[i][offset[j]]^=1;
            CHECK(probe(in,0)==KWIN_GATE_POLICY);
            stage[i][offset[j]]^=1;
        }
        in[i].base+=0x10000;
        CHECK(probe(in,0)==KWIN_GATE_POLICY);
        in[i].base-=0x10000;
        in[i].bytes--;
        CHECK(probe(in,0)==KWIN_GATE_POLICY);
        in[i].bytes++;
        plan[i].sections[0].flags|=KWIN_PE_W;
        CHECK(probe(in,0)==KWIN_GATE_POLICY);
        plan[i]=old[i];
    }
    bool entropy=kwin_guard_entropy_available();
#ifdef KWIN_GUARD_DENY_RDRAND
    CHECK(!entropy);
#endif
    enum kwin_gate_status rc=probe(in,0);
    if (rc!=(entropy?KWIN_GATE_REHEARSED:KWIN_GATE_NO_ENTROPY))
        fprintf(stderr,"gate: unexpected status %u\n",(unsigned)rc);
    CHECK(rc==(entropy?KWIN_GATE_REHEARSED:KWIN_GATE_NO_ENTROPY));
    unsigned allocations=attempts;
    CHECK(entropy?allocations>40:allocations==1);
    /* Tampered or unavailable CPU state and any individual allocation
     * failure must leave neither an installed VM nor a partial result. */
    if (entropy) {
        kwin_vm_test_nx=false;
        CHECK(probe(in,0)==KWIN_GATE_MAP);
        kwin_vm_test_nx=true;
        kwin_vm_test_cr4=1u<<17;
        CHECK(probe(in,0)==KWIN_GATE_MAP);
        kwin_vm_test_cr4=0;
    }
    for (unsigned j=1;j<=allocations;++j) {
        rc=probe(in,j);
        CHECK(rc==(j<=6?KWIN_GATE_MEMORY:KWIN_GATE_MAP) && attempts==j);
    }
    CHECK(probe(in,0)==(entropy?KWIN_GATE_REHEARSED:KWIN_GATE_NO_ENTROPY));
    CHECK(!memcmp(old,plan,sizeof old));
    for (unsigned i=0;i<5;++i) {
        CHECK(!memcmp(stage[i],saved[i],in[i].bytes));
        free(stage[i]);free(saved[i]);
    }
    if (entropy)
        puts("gate: 5 images; 10 protected slots; modeled frames 1311 check / 1311 dispatch / 1750 denied / 4452 negative");
    else puts("gate: trusted CPU entropy unavailable, stopped before copies and page tables");
    printf("gate: %u assertions, %u allocation failures, %zu peak bytes, no leaks; originals unchanged, no activation, no entry\n",
           checks,allocations,peak);
    return 0;
}
