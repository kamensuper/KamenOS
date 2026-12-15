/* Fixed diagnostic payload, never arbitrary EXEs or browser files. */
#include "../threads/kwin_threads.h"
#include "kwin_bind.h"
#include "kwin_invoke.h"
#include "kwin_time.h"
#include "../dll/kwin_link.h"
#include "kwin-native-tls/fixture.h"

#define IMAGE UINT64_C(0x400000)
#define MAIN_TOP UINT64_C(0x70000000)
#define MAIN_BYTES UINT64_C(65536)
#define MAIN_LOW (MAIN_TOP - MAIN_BYTES)
enum { RW = KWIN_VM_R | KWIN_VM_W, RX = KWIN_VM_R | KWIN_VM_X };

static u64 resolve(void *ctx, const char *dll, const char *name, u16 ordinal) {
    (void)ctx;
    if (!name || ordinal || strcmp(dll,"kernel32.dll")) return 0;
    if (!strcmp(name,"ExitProcess")) return KWIN_BRIDGE_VA + KWIN_EXITPROCESS_OFF;
    if (!strcmp(name,"VirtualAlloc")) return kwin_invoke_address(0x290);
    if (!strcmp(name,"VirtualFree")) return kwin_invoke_address(0x291);
    if (!strcmp(name,"GetTickCount64")) return kwin_invoke_address(KWIN_TIME_GetTickCount64);
#define KW_SELECT(n,id,...) if (!strcmp(name,#n)) return kwin_invoke_address(id);
    KWIN_PROCESS_APIS(KW_SELECT)
    KWIN_THREAD_APIS(KW_SELECT)
#undef KW_SELECT
    return 0;
}
static bool map_pe(kwin_vm *vm, const struct kwin_pe_plan *p, const u8 *image) {
    if (!kwin_vm_map(vm,IMAGE,p->headers_size,KWIN_VM_R,image,p->headers_size)) return false;
    for (u32 i=0; i<p->section_count; ++i) {
        const struct kwin_pe_section *s = &p->sections[i];
        u32 perm = KWIN_VM_R | ((s->flags & KWIN_PE_W) ? KWIN_VM_W : 0u) |
                               ((s->flags & KWIN_PE_X) ? KWIN_VM_X : 0u);
        if (!kwin_vm_map(vm,IMAGE+s->rva,s->size,perm,image+s->rva,s->size)) return false;
    }
    return true;
}
/* Validate the final state independently from the guest's exit code. This
 * checks the exact reviewed fixture layout including the +64 SECREL. */
struct local_state { u64 base; u32 seed,count,zero[4]; };
static bool local_state(kwin_vm *vm,u64 teb,u64 vector,u32 counter,u32 marker) {
    u64 v,slot;
    struct local_state state;
    if (!kwin_vm_read(vm,&v,teb+0x58,8) || v!=vector) return false;
    if (!vector) return true;
    return kwin_vm_read(vm,&slot,v,8) && slot==vector+8*KWIN_TLS_MAX_MODULES &&
           kwin_vm_check(vm,slot+64,sizeof(state),RW) && !kwin_vm_check(vm,slot+64,1,KWIN_VM_X) &&
           kwin_vm_read(vm,&state,slot+64,sizeof(state)) && state.base==IMAGE &&
           state.seed==0x2ad7715bu && state.count==counter && state.zero[1]==marker &&
           !state.zero[0] && !state.zero[2] && !state.zero[3];
}
static bool one(u32 n) {
    static const char *const labels[] = {"first","bad-handles","guard","watchdog","repeat"};
    static const char modes[] = "RNGLR";
    u64 before = mm_used_bytes;
    struct kwin_pe_plan plan;
    int pe = kwin_pe_parse(native_pe,sizeof native_pe,&plan);
    /* This separate loader permits just the reviewed Relay EXE with
     * imports, IAT, DIR64 relocations and an explicitly handled static TLS
     * directory. Do not change the default PE gate or generic allowlist. */
    const u32 dirs=(1u<<1)|(1u<<5)|(1u<<9)|(1u<<12);
    if (pe || kwin_pe_check_start(&plan,true)!=KWIN_PE_UNSUPPORTED ||
        (plan.characteristics & 0x2000u) || plan.directory_mask!=dirs ||
        plan.image_base!=0x500000 || plan.image_size>(1u<<20) ||
        !plan.import_size || !plan.iat_size || !plan.reloc_size) return false;
    kwin_vm *vm = kwin_vm_create();
    u8 *buf = kmalloc_try(plan.image_size);
    struct kwin_link_workspace *scratch = kmalloc_try(sizeof *scratch);
    struct kwin_process p = {0};
    struct kwin_switches stats = {0};
    struct kwin_tls_callbacks calls={0};
    const struct kwin_tls_module module={IMAGE,&plan};
    const u32 main_count=(n==0 || n==4)?33:17;
    const u32 worker_count=n==1?0:(n==0 || n==4)?50:34;
    const u64 worker_vector=n==1?0:KWIN_TLS_WORKER_BASE;
    bool verified=false;
    struct kwin_memory *memory = NULL;
    struct kwin_relay *relay = NULL;
    kwin_result r = {0};
    bool ok = false;
    int rc = KWIN_INVALID;
    if (!vm || !buf || !scratch || kwin_pe_stage(native_pe,sizeof native_pe,&plan,IMAGE,buf,plan.image_size)
        || kwin_link_bind(&plan,buf,plan.image_size,resolve,NULL,scratch) != KWIN_LINK_OK) goto out;
    char environment[] = "RELAY_CASE=R";
    environment[sizeof environment-2] = modes[n];
    const char *env[] = {environment};
    const char *file = "C:\\KamenOS\\NativeRelay.exe";
    const struct kwin_startup_module mod = {file, IMAGE, plan.image_size, plan.entry_rva};
    const struct kwin_startup_request req = {
        .base=KWIN_PROCESS_BASE, .image_base=IMAGE, .image_bytes=plan.image_size,
        .stack_limit=MAIN_LOW, .stack_top=MAIN_TOP, .pid=7101+n, .tid=8101+2*n,
        .image_path=file, .directory="C:\\KamenOS", .modules=&mod, .module_count=1,
        .env=env, .env_count=1
    };
    if (!map_pe(vm,&plan,buf) ||
        !kwin_vm_map(vm,KWIN_BRIDGE_VA,4096,RX,kwin_bridge_page,4096) ||
        !kwin_invoke_map(vm) || !kwin_vm_map(vm,MAIN_LOW,MAIN_BYTES,RW,NULL,0) ||
        !kwin_process_map(&p,vm,&req)) goto out;
    memory = kwin_memory_open(&p,plan.image_size);
    relay = kwin_thread_open(&p,memory,plan.image_size);
    if (!memory || !relay || !kwin_tls_install(&p,&module,1,&calls) || calls.count ||
        !kwin_thread_enable_tls(relay,&module,1) || !kwin_vm_seal(vm) || !kwin_process_ready(&p) ||
        !kwin_vm_check(vm,IMAGE+plan.entry_rva,1,RX) ||
        kwin_vm_check(vm,KWIN_WORKER_LOW-1,1,KWIN_VM_R) ||
        kwin_vm_check(vm,KWIN_MEMORY_VA,1,KWIN_VM_R)) goto out;
    const struct kwin_enter_options opts = {
        .service=kwin_thread_service, .teb=p.layout.teb, .schedule=kwin_thread_schedule,
        .tick_limit=(n == 3 ? 60 : 750), .call_limit=512
    };
    rc = kwin_enter_ex(kwin_vm_cr3(vm),IMAGE+plan.entry_rva,p.layout.rsp,NULL,relay,&r,&opts);
    kwin_thread_stats(relay,&stats);
    verified=local_state(vm,p.layout.teb,KWIN_TLS_BASE,main_count,0x1111) &&
             local_state(vm,KWIN_WORKER_TEB,worker_vector,worker_count,0x2222);
    ok = verified && (r.cs&3) == 3 && !kwin_vm_check(vm,KWIN_MEMORY_VA,1,KWIN_VM_X);
    if (n == 2 || n == 3) {
        ok = ok && stats.ran_worker && p.active && p.active->teb == KWIN_WORKER_TEB &&
             r.rip >= IMAGE && r.rip < IMAGE+plan.image_size && kwin_vm_check(vm,r.rip,1,RX);
        if (n == 2) ok = ok && rc == KWIN_FAULT && r.vector == 14 && r.cr2 == KWIN_WORKER_LOW-1 &&
                         r.error == 6;
        else ok = ok && rc == KWIN_TIMEOUT && r.vector == 32;
    } else {
        ok = ok && rc == KWIN_EXIT && r.exit_code == 42 && r.vector == 128 &&
             !stats.live_handles && !p.tls_allocated && !kwin_vm_check(vm,KWIN_MEMORY_VA,1,KWIN_VM_R);
        if (n == 1) ok = ok && !stats.ran_worker && stats.stale == 3 && stats.invalid_start == 1;
        else ok = ok && stats.worker_code == 73 && stats.preemptions >= 10 && stats.expirations == 1 &&
                  stats.wakes > 0 && stats.waits == stats.wakes+1 && stats.signal_count == 33 &&
                  !stats.invalid_start && !stats.stale;
    }
out:
    kwin_thread_close(relay);
    kwin_memory_close(memory);
    kwin_process_release(&p);
    kwin_vm_destroy(vm);
    if (buf) kfree(buf);
    if (scratch) kfree(scratch);
    bool reclaimed = before == mm_used_bytes;
    klog("KWIN-NATIVE-TLS: %s %s main=%u worker=%u",labels[n],verified?"pass":"FAIL",main_count,worker_count);
    klog("KWIN-NATIVE: %s %s cpl=%u rc=%d code=%lu vec=%lu err=%lx cr2=%lx rip=%lx calls=%lu reclaimed=%u",
        labels[n],ok && reclaimed ? "pass" : "FAIL",(unsigned)(r.cs&3),rc,r.exit_code,
        r.vector,r.error,r.cr2,r.rip,r.calls,(unsigned)reclaimed);
    klog("KWIN-NATIVE-STATS: %s switches=%u timer=%u waits=%u wakes=%u expired=%u signals=%u worker=%u handles=%u stale=%u denied=%u",
        labels[n],stats.switches,stats.preemptions,stats.waits,stats.wakes,stats.expirations,
        stats.signal_count,stats.worker_code,stats.live_handles,stats.stale,stats.invalid_start);
    return ok && reclaimed;
}
void kwin_native_tls_lab(void) {
    unsigned passed = 0;
    for (unsigned i=0; i<5; ++i) passed += one(i);
    klog("KWIN-NATIVE: summary pass=%u fail=%u",passed,5-passed);
}
