/* Win64 processor-group topology for the current uniprocessor KamenOS
 * profile. No host OS queries, presumed core counts or hand-entered cache
 * sizes: only the guest-visible CPUID cache descriptions are published.
 * https://learn.microsoft.com/windows/win32/api/sysinfoapi/nf-sysinfoapi-getlogicalprocessorinformationex
 * https://learn.microsoft.com/windows/win32/api/winbase/nf-winbase-setthreadaffinitymask */
#include "kwin_topology.h"
#include "kwin_primary.h"
enum { CORE=0, NODE=1, CACHE=2, PACKAGE=3, GROUP=4, NODE_EX=6, ALL=0xffff,
       UNIFIED=0, INSN=1, DATA=2, FULLY_ASSOCIATIVE=255, CACHE_MAX=16,
       BAD_HANDLE=6, UNSUPPORTED=50, INVALID=87, SHORT=122, NO_ACCESS=998 };
struct header { u32 type,size; };
struct group_mask { u64 affinity; u16 group,reserved[3]; };
struct cpu {
    struct header h;
    u8 flags,efficiency,reserved[20];
    u16 count;
    struct group_mask mask;
};
struct node {
    struct header h;
    u32 node_id;
    u8 reserved[18];
    u16 count;
    struct group_mask mask;
};
struct cache {
    struct header h;
    u8 level,ways;
    u16 line;
    u32 bytes,type;
    u8 reserved[18];
    u16 count;
    struct group_mask mask;
};
struct group {
    struct header h;
    u16 max_groups,active_groups;
    u8 reserved[20];
    u8 max_cpus,active_cpus,pad[38];
    u64 mask;
};
_Static_assert(sizeof(struct group_mask)==16 && sizeof(struct cpu)==48 &&
               sizeof(struct node)==48 && sizeof(struct cache)==56 &&
               sizeof(struct group)==80,"Win64 SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX");
_Static_assert(offsetof(struct cpu,mask)==32 && offsetof(struct node,mask)==32 &&
               offsetof(struct cache,mask)==40 && offsetof(struct group,mask)==72,
               "Win64 affinity offsets");
struct entry { const char *name; u32 op,argc; };
#define KTO_ROW(name,id,argc) {#name,id,argc},
static const struct entry methods[]={ KWIN_TOPOLOGY_APIS(KTO_ROW) };
#undef KTO_ROW
static const struct entry *method(u64 op) {
    for (u32 j=0;j<ARRAY_LEN(methods);j++) if (methods[j].op==op) return methods+j;
    return NULL;
}
static bool live(const struct kwin_topology *s) {
    return s && s->owner && s->active==1 && s->affinity==s->active;
}
bool kwin_topology_op(u64 op) { return method(op)!=NULL; }
bool kwin_topology_enable(struct kwin_topology *s,const kwin_vm *vm) {
    if (!s || s->owner || s->active || s->affinity || !vm || kwin_vm_cr3(vm)) return false;
    for (u32 j=0;j<ARRAY_LEN(methods);j++) {
        const u32 op=methods[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) || !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    *s=(struct kwin_topology){.owner=vm,.active=1,.affinity=1};
    return true;
}
void kwin_topology_release(struct kwin_topology *s) {
    if (s) *s=(struct kwin_topology){0};
}
u64 kwin_topology_import(const struct kwin_topology *s,const char *dll,const char *name,u16 ordinal) {
    if (!live(s) || !dll || !name || ordinal || strcmp(dll,"kernel32.dll")) return 0;
    for (u32 j=0;j<ARRAY_LEN(methods);j++)
        if (!strcmp(name,methods[j].name)) return kwin_invoke_address(methods[j].op);
    return 0;
}
static bool error(struct kwin_process *p,struct regs *r,u32 reason) {
    r->rax=0;
    return kwin_process_write_error(p,reason);
}
struct cpu_id { u32 a,b,c,d; };
#ifdef KWIN_VM_HOST_TEST
/* Only deterministic hardware inputs in unit tests. CPL3 fixtures run CPUID. */
extern void kwin_topology_test_leaf(u32,u32,u32 *,u32 *,u32 *,u32 *);
#endif
static struct cpu_id leaf(u32 id,u32 sub) {
    struct cpu_id x;
#ifdef KWIN_VM_HOST_TEST
    kwin_topology_test_leaf(id,sub,&x.a,&x.b,&x.c,&x.d);
#else
    __asm__ volatile ("cpuid" : "=a"(x.a),"=b"(x.b),"=c"(x.c),"=d"(x.d)
                      : "a"(id),"c"(sub));
#endif
    return x;
}
struct inventory {
    u32 used,caches;
    u8 bytes[2*sizeof(struct cpu)+sizeof(struct node)+sizeof(struct group)+
             CACHE_MAX*sizeof(struct cache)];
};
static void append(struct inventory *v,const void *record,u32 bytes) {
    /* At most one node, one core, one package, one group and CACHE_MAX
     * caches can be reached through the bounded producer below. */
    memcpy(v->bytes+v->used,record,bytes);
    v->used+=bytes;
}
static bool add_cache(struct inventory *v,u32 level,u32 kind,u32 ways,u32 line,u64 size) {
    if (v->caches==CACHE_MAX || !level || level>7 || !ways || ways>255 ||
        !line || line>UINT16_MAX || !size || size>UINT32_MAX) return false;
    const struct cache record={.h={CACHE,sizeof record},.level=(u8)level,.ways=(u8)ways,
        .line=(u16)line,.bytes=(u32)size,.type=kind,.count=1,.mask={.affinity=1}};
    append(v,&record,sizeof record);
    ++v->caches;
    return true;
}
/* Intel SDM CPUID 04H and AMD deterministic extended leaf 8000001DH.
 * Each encoded quantity is one less than the actual value. Explicit
 * overflow checks reject descriptors that cannot fit Win32's DWORD. */
static bool deterministic(struct inventory *v,u32 id) {
    for (u32 j=0;j<=CACHE_MAX;j++) {
        const struct cpu_id x=leaf(id,j);
        const u32 type=x.a&31u;
        if (!type) return true;
        if (type>3) return false;
        const u32 level=(x.a>>5)&7u,line=(x.b&4095u)+1,
                  partitions=((x.b>>12)&1023u)+1, ways=(x.b>>22)+1;
        const u64 sets=(u64)x.c+1,unit=(u64)ways*partitions*line;
        if (unit>UINT32_MAX || sets>UINT32_MAX/unit) return false;
        if (!add_cache(v,level,type==1?DATA:type==2?INSN:UNIFIED,
                       x.a&(1u<<9)?FULLY_ASSOCIATIVE:ways,line,unit*sets)) return false;
    }
    return false;
}
/* Older virtual AMD CPUs provide only the extended L1/L2/L3 descriptors. */
static bool caches(struct inventory *v) {
    const struct cpu_id base=leaf(0,0);
    const u32 maxext=leaf(0x80000000u,0).a;
    const bool amd=base.b==0x68747541u && base.d==0x69746e65u && base.c==0x444d4163u;
    if (amd && maxext>=0x8000001du && (leaf(0x80000001u,0).c&(1u<<22))) {
        if (!deterministic(v,0x8000001du)) return false;
        if (v->caches) return true;
    }
    if (base.a>=4) {
        if (!deterministic(v,4)) return false;
        if (v->caches) return true;
    }
    if (!amd || maxext<0x80000005u) return true;
    const struct cpu_id one=leaf(0x80000005u,0);
    for (u32 j=0;j<2;j++) {
        const u32 d=j?one.d:one.c;
        if ((d>>24) && !add_cache(v,1,j?INSN:DATA,(d>>16)&255u,d&255u,(d>>24)*1024u))
            return false;
    }
    if (maxext>=0x80000006u) {
        const struct cpu_id outer=leaf(0x80000006u,0);
        static const u8 ways[16]={0,1,2,3,4,6,8,0,16,0,32,48,64,96,128,255};
        if ((outer.c>>16) && !add_cache(v,2,UNIFIED,ways[(outer.c>>12)&15u],
                                        outer.c&255u,(outer.c>>16)*1024u)) return false;
        if ((outer.d>>18) && !add_cache(v,3,UNIFIED,ways[(outer.d>>12)&15u],
                                        outer.d&255u,(u64)(outer.d>>18)*524288u)) return false;
    }
    return true;
}
static bool query(const struct kwin_topology *s,struct kwin_process *p,struct regs *r,const u64 *a) {
    const u32 type=(u32)a[0];
    const u64 dest=a[1],length=a[2];
    u32 cap;
    if (!kwin_vm_check(p->vm,length,4,KWIN_VM_R|KWIN_VM_W) ||
        !kwin_vm_read(p->vm,&cap,length,4)) return error(p,r,NO_ACCESS);
    if (type>GROUP && type!=NODE_EX && type!=ALL) return error(p,r,INVALID);
    struct inventory v={0};
    struct cpu processor={.h={CORE,sizeof processor},.count=1,.mask={.affinity=s->active}};
    const struct node node={.h={NODE,sizeof node},.count=1,.mask={.affinity=s->active}};
    const struct group group={.h={GROUP,sizeof group},.max_groups=1,.active_groups=1,
                              .max_cpus=1,.active_cpus=1,.mask=s->active};
    if (type==CORE || type==ALL) append(&v,&processor,sizeof processor);
    if (type==NODE || type==NODE_EX || type==ALL) append(&v,&node,sizeof node);
    if (type==CACHE || type==ALL) {
        if (!caches(&v) || (!v.caches && type==CACHE)) return error(p,r,UNSUPPORTED);
    }
    processor.h.type=PACKAGE;
    if (type==PACKAGE || type==ALL) append(&v,&processor,sizeof processor);
    if (type==GROUP || type==ALL) append(&v,&group,sizeof group);
    if (cap<v.used) {
        if (!kwin_vm_write(p->vm,length,&v.used,4)) return false;
        return error(p,r,SHORT);
    }
    if (!kwin_vm_check(p->vm,dest,v.used,KWIN_VM_W)) return error(p,r,NO_ACCESS);
    if (kwin_vm_overlap(p->vm,dest,v.used,length,4)) return error(p,r,INVALID);
    if (!kwin_vm_write(p->vm,dest,v.bytes,v.used) || !kwin_vm_write(p->vm,length,&v.used,4))
        return false;
    r->rax=1;
    return true;
}
bool kwin_topology_call(struct kwin_topology *s,struct kwin_process *p,struct regs *r) {
    if (!live(s) || !p || p->vm!=s->owner || !kwin_process_ready(p) || !r || (r->cs&3)!=3)
        return false;
    const struct entry *e=method(r->rax);
    u64 a[12];
    if (!e || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    if (e->op==KTO_GetLogicalProcessorInformationEx) return query(s,p,r,a);
    if (e->op!=KTO_SetThreadAffinityMask || !kwin_primary_lane(p,r)) return false;
    if (a[0]!=UINT64_MAX-1) return error(p,r,BAD_HANDLE);
    if (!a[1] || (a[1]&~s->active)) return error(p,r,INVALID);
    r->rax=s->affinity;
    s->affinity=a[1];
    return true;
}
