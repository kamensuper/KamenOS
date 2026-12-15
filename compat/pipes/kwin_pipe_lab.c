/* One allow-listed PE loaded in independently allocated, sealed address
 * spaces. No host paths, inherited desktop state, network or host handles. */
#include "kwin_pipes.h"
#include "kwin_bind.h"
#include "kwin_invoke.h"
#include "kwin_time.h"
#include "../dll/kwin_link.h"
#include "kwin-pipes/fixture.h"

#define IMAGE UINT64_C(0x400000)
#define TOP UINT64_C(0x70000000)
#define SBYTES UINT64_C(65536)
enum { RW=KWIN_VM_R|KWIN_VM_W, RX=KWIN_VM_R|KWIN_VM_X };
struct side { kwin_vm *vm; struct kwin_process p; };
static u64 resolve_pipe(void *ctx, const char *dll, const char *name, u16 ordinal) {
    if (!name || ordinal || strcmp(dll,"kernel32.dll")) return 0;
    const bool child=*(const bool *)ctx;
    if (!child && !strcmp(name,"ExitProcess")) return KWIN_BRIDGE_VA+KWIN_EXITPROCESS_OFF;
    if (!strcmp(name,"GetTickCount64")) return kwin_invoke_address(KWIN_TIME_GetTickCount64);
#define KW_SELECT(n,id,...) if (!strcmp(name,#n)) return kwin_invoke_address(id);
    KWIN_PIPE_APIS(KW_SELECT)
#undef KW_SELECT
#define SYS(n,id) if (!strcmp(name,#n) && (id==0x200 || id==0x201 || id==0x204 || id==0x208 || id==0x20f || id==0x210 || id==0x211)) return kwin_invoke_address(id);
    KWIN_PROCESS_APIS(SYS)
#undef SYS
    return 0;
}
static bool prepare(struct side *out, const struct kwin_pe_plan *p, bool child, u32 n,
                    struct kwin_link_workspace *scratch, u8 *image) {
    kwin_vm *vm = out->vm = kwin_vm_create();
    if (!vm || kwin_pe_stage(ferry_pe,sizeof ferry_pe,p,IMAGE,image,p->image_size) ||
        kwin_link_bind(p,image,p->image_size,resolve_pipe,&child,scratch)!=KWIN_LINK_OK ||
        !kwin_vm_map(vm,IMAGE,p->headers_size,KWIN_VM_R,image,p->headers_size)) return false;
    for (u32 j=0; j<p->section_count; ++j) {
        const struct kwin_pe_section *s=&p->sections[j];
        u32 perm = KWIN_VM_R | ((s->flags&KWIN_PE_W) ? KWIN_VM_W : 0u) |
                              ((s->flags&KWIN_PE_X) ? KWIN_VM_X : 0u);
        if (!kwin_vm_map(vm,IMAGE+s->rva,s->size,perm,image+s->rva,s->size)) return false;
    }
    const char *env[]={n==1 ? "FERRY_CASE=F" : "FERRY_CASE=R"};
    const struct kwin_startup_module mod={KWIN_FERRY_IMAGE,IMAGE,p->image_size,p->entry_rva};
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=IMAGE,.image_bytes=p->image_size,
        .stack_limit=TOP-SBYTES,.stack_top=TOP,.pid=7101+2*n+child,.tid=8101+2*n+child,
        .image_path=KWIN_FERRY_IMAGE,.directory="C:\\KamenOS",.modules=&mod,.module_count=1,
        .env=env,.env_count=1
    };
    return (child || kwin_vm_map(vm,KWIN_BRIDGE_VA,4096,RX,kwin_bridge_page,4096)) &&
           (child || kwin_vm_map(vm,KWIN_FERRY_PRIVATE,4096,RW,NULL,0)) &&
           kwin_invoke_map(vm) && kwin_vm_map(vm,TOP-SBYTES,SBYTES,RW,NULL,0) &&
           kwin_process_map(&out->p,vm,&req) && kwin_vm_seal(vm) && kwin_process_ready(&out->p);
}

static bool one_pair(u32 n) {
    static const char *const labels[]={"first","private-page","repeat"};
    bool fault=n==1;
    struct kwin_pe_plan p;
    if (kwin_pe_parse(ferry_pe,sizeof ferry_pe,&p) || kwin_pe_check_start(&p,true) ||
        p.image_base!=IMAGE || p.image_size>(1u<<20) || !p.import_size) return false;
    u64 initial=mm_used_bytes;
    struct side sides[2]={0};
    struct kwin_pipe_stats report={0};
    kwin_result r={0};
    struct kwin_ferry *pair=NULL;
    struct kwin_link_workspace *scratch=kmalloc_try(sizeof *scratch);
    u8 *image=kmalloc_try(p.image_size);
    bool ok=false;
    int rc=KWIN_INVALID;
    if (!scratch || !image || !prepare(sides,&p,false,n,scratch,image) ||
        !prepare(sides+1,&p,true,n,scratch,image)) goto done;
    pair=kwin_ferry_open(&sides[0].p,&sides[1].p,IMAGE+p.entry_rva);
    if (!pair) goto done;
    const struct kwin_enter_options opts={
        .service=kwin_ferry_call,.teb=sides[0].p.layout.teb,.schedule=kwin_ferry_schedule,
        .tick_limit=750,.call_limit=512,.child_fault=fault?kwin_ferry_fault:NULL
    };
    rc=kwin_enter_ex(kwin_vm_cr3(sides[0].vm),IMAGE+p.entry_rva,sides[0].p.layout.rsp,
                     NULL,pair,&r,&opts);
    kwin_ferry_close(pair,&report);
    u32 private_word=0;
    ok=rc==KWIN_EXIT && r.exit_code==42 && (r.cs&3)==3 && r.vector==128 &&
       kwin_vm_read(sides[0].vm,&private_word,KWIN_FERRY_PRIVATE,4) && private_word==0x51be7329 &&
       !kwin_vm_check(sides[1].vm,KWIN_FERRY_PRIVATE,1,KWIN_VM_R) &&
       report.switches>=2 && !(report.switches&1) && report.switches==report.observed &&
       report.count[0] && report.count[1] && report.count[0]+report.count[1]+1==r.calls &&
       report.launched==1 && report.inherited==2 && report.retired==2 && !report.open_handles &&
       report.sent==report.received && report.broken==2 && report.bad_handle==2 &&
       report.bad_buffer==1 && report.denied==4;
    if (fault)
        ok=ok && report.sent==96 && report.stalled>=1 && report.child_code==0xc0000005 &&
           report.fault_vector==14 && report.fault_error==4 && report.fault_address==KWIN_FERRY_PRIVATE &&
           report.child_rip>=IMAGE && report.child_rip<IMAGE+p.image_size &&
           kwin_vm_check(sides[1].vm,report.child_rip,1,RX);
    else ok=ok && report.sent==2304 && report.stalled>=24 && report.switches>=24 &&
            report.child_code==81 && !report.fault_vector && !report.fault_address;
done:
    for (u32 i=0;i<2;++i) {
        kwin_process_release(&sides[i].p);
        kwin_vm_destroy(sides[i].vm);
    }
    if (scratch) kfree(scratch);
    if (image) kfree(image);
    bool reclaimed=mm_used_bytes==initial;
    klog("KWIN-PIPE: %s %s cpl=%u rc=%d code=%lu vec=%lu rip=%lx calls=%lu reclaimed=%u",
         labels[n],ok && reclaimed?"pass":"FAIL",(unsigned)(r.cs&3),rc,r.exit_code,
         r.vector,r.rip,r.calls,(unsigned)reclaimed);
    klog("KWIN-PIPE-SWITCH: %s switched=%u observed=%u parent=%u child=%u launch=%u inherit=%u retired=%u handles=%u",
         labels[n],report.switches,report.observed,report.count[0],report.count[1],
         report.launched,report.inherited,report.retired,report.open_handles);
    klog("KWIN-PIPE-IO: %s sent=%u read=%u stalled=%u broken=%u stale=%u denied=%u badptr=%u exit=%x vec=%u err=%x cr2=%lx rip=%lx",
         labels[n],report.sent,report.received,report.stalled,report.broken,report.bad_handle,
         report.denied,report.bad_buffer,report.child_code,report.fault_vector,report.fault_error,
         report.fault_address,report.child_rip);
    return ok && reclaimed;
}
void kwin_pipe_lab(void) {
    unsigned passed=0;
    for (u32 i=0;i<3;++i) passed+=one_pair(i);
    klog("KWIN-PIPE: summary pass=%u fail=%u",passed,3-passed);
}
