/* Host-only test: real Win64 PE parsing, relocation, binding, private VM and
 * static TLS adapter. Stop at a recording double of kwin_enter_ex; no guest
 * byte is interpreted or executed by the host. */
#include "kwin_tls_lifecycle.h"
#include "../dll/kwin_dll_vm.h"
#include "../dll/kwin_bytes.h"
#include "fixture.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(q) do { ++checks; if (!(q)) { \
    fprintf(stderr,"static TLS:%d: %s\n",__LINE__,#q); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x500000)
#define DLL UINT64_C(0x181000000)
#define CORE UINT64_C(0x60000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP-16*PG)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define ROOT "C:\\KamenOS\\"
static unsigned checks,allocations;
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
static _Alignas(4096) u64 root[512];
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void klog(const char *fmt,...) { (void)fmt; CHECK(false); }
void *kmalloc_try(size_t n) {
    void *p=malloc(n);
    CHECK(p);
    ++allocations;
    return p;
}
void kfree(void *p) { CHECK(p && allocations); --allocations; free(p); }

static struct kwin_tls_lifecycle state;
static struct kwin_life_vm guest;
static struct kwin_process process;
static struct kwin_dll_registry reg;
static struct kwin_link_workspace work;
static struct kwin_pe_plan exe,dll;
static unsigned call,fault_index,fault_kind;
static bool reject;
static char logbook[32];
static u8 ex[128u<<10],lib[128u<<10];
extern const u8 kwin_life_page[4096],kwin_life_return[];

static u64 resolve(void *ctx,const char *dllname,const char *name,u16 ordinal) {
    (void)ctx;
    const char *names[]={"GetStdHandle","WriteFile","TlsAlloc","TlsGetValue",
                         "TlsSetValue","TlsFree","ExitProcess"};
    if (!name || ordinal || strcmp(dllname,"kernel32.dll")) return 0;
    for (u32 i=0;i<ARRAY_LEN(names);i++) if (!strcmp(name,names[i])) return CORE+i*16;
    return 0;
}

int kwin_enter_ex(u64 cr3,u64 pc,u64 rsp,kwin_write_fn write,void *ctx,
                  kwin_result *result,const struct kwin_enter_options *opt) {
    CHECK(kwin_vm_cr3(process.vm)==cr3 && pc==KWIN_LIFE_CODE_VA);
    CHECK(!write && !ctx && opt && opt->teb==process.layout.teb && opt->tick_limit &&
          opt->call_limit && !opt->service);
    CHECK(rsp==process.layout.rsp && (rsp&15)==8 && kwin_vm_check(process.vm,rsp-48,88,RW));
    CHECK(reg.initializing && state.session.state==KWIN_LIFE_BUSY);
    CHECK(kwin_tls_attach(&state)==KWIN_LIFE_INVALID);
    CHECK(kwin_life_detach(&state.session)==KWIN_LIFE_INVALID);
    u64 frame[5];
    CHECK(kwin_vm_read(process.vm,frame,rsp,sizeof frame));
    CHECK(!frame[0] && frame[3]<=1 && kwin_vm_check(process.vm,frame[1],1,RX));
    char code=0;
    bool entry=frame[1]==DLL+dll.entry_rva;
    if (entry) {
        CHECK(frame[2]==DLL && frame[4]==(reject && !frame[3]?0:process.layout.peb));
        code=frame[3]?'D':'d';
    } else {
        for (u32 i=0;i<state.callbacks.count;i++) {
            const struct kwin_tls_callback *c=&state.callbacks.entries[i];
            if (frame[1]!=c->callback) continue;
            CHECK(!frame[4] && frame[2]==c->image_base);
            code=(frame[3]?"ABE":"abe")[i];
        }
    }
    CHECK(code && call<sizeof(logbook)-1);
    logbook[call++]=code;
    *result=(kwin_result){
        .cs=0x23,
        .exit_code=(entry && frame[3] && !reject)?1:0, /* void TLS returns ignored */
        .rip=pc+(uintptr_t)kwin_life_return-(uintptr_t)kwin_life_page
    };
    if (call==fault_index) switch (fault_kind) {
        case 0: return KWIN_FAULT;
        case 1: return KWIN_TIMEOUT;
        case 2: return KWIN_PROTOCOL;
        case 3: result->rip++; break; /* early ExitProcess is not a return */
        case 4: result->cs=8; break;
    }
    return KWIN_EXIT;
}

static void stage(bool fail) {
    CHECK(!allocations);
    memset(&state,0,sizeof state);
    memset(&guest,0,sizeof guest);
    memset(logbook,0,sizeof logbook);
    call=0; reject=fail; fault_index=0;
    CHECK(!kwin_pe_parse(tls_client,sizeof tls_client,&exe));
    CHECK(kwin_pe_check_start(&exe,true)==KWIN_PE_UNSUPPORTED);
    CHECK(kwin_tls_main(&exe) && exe.image_base!=APP);
    CHECK(!kwin_pe_stage(tls_client,sizeof tls_client,&exe,APP,ex,sizeof ex));
    CHECK(!kwin_dll_init(&reg,ROOT "thread_store.exe",APP,exe.image_size,
                          exe.entry_rva,resolve,NULL));
    CHECK(!kwin_dll_builtin(&reg,"C:\\Windows\\System32\\KERNEL32.dll",CORE,PG));
    const u8 *file=fail?tls_reject:tls_store;
    size_t n=fail?sizeof tls_reject:sizeof tls_store;
    CHECK(kwin_dll_stage(&reg,ROOT "store.dll",file,n,DLL,&dll,lib,sizeof lib)==
          KWIN_DLL_UNSUPPORTED);
    CHECK(kwin_dll_stage_initializable(&reg,ROOT "store.dll",file,n,DLL,&dll,lib,sizeof lib)==
          KWIN_DLL_UNSUPPORTED);
    CHECK(!kwin_dll_stage_tls(&reg,ROOT "store.dll",file,n,DLL,&dll,lib,sizeof lib));
    CHECK(!kwin_tls_main(&dll));
    CHECK(dll.image_base!=DLL && reg.count==3);
    CHECK(!kwin_dll_link(&reg,&work) && work.table_count==1 && work.slot_count==6);
    CHECK(!kwin_link_bind(&exe,ex,sizeof ex,kwin_dll_resolve,&reg,&work));
    CHECK(work.table_count==2 && work.slot_count==5);
    kwin_vm *vm=kwin_vm_create();
    CHECK(vm && kwin_vm_map(vm,APP,exe.headers_size,KWIN_VM_R,ex,exe.headers_size));
    for (u32 i=0;i<exe.section_count;i++) {
        const struct kwin_pe_section *s=&exe.sections[i];
        u32 perms=(s->flags&KWIN_PE_X)?RX:(s->flags&KWIN_PE_W)?RW:KWIN_VM_R;
        CHECK(kwin_vm_map(vm,APP+s->rva,s->size,perms,ex+s->rva,s->size));
    }
    CHECK(kwin_vm_map(vm,CORE,PG,RX,NULL,0));
    CHECK(kwin_dll_map(&reg,vm) && kwin_life_map(vm));
    CHECK(kwin_vm_map(vm,LOW,TOP-LOW,RW,NULL,0));
    const struct kwin_startup_module mod[]={
        {ROOT "thread_store.exe",APP,exe.image_size,exe.entry_rva},
        {ROOT "store.dll",DLL,dll.image_size,dll.entry_rva}
    };
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=exe.image_size,
        .stack_limit=LOW,.stack_top=TOP,.pid=1,.tid=2,.image_path=mod[0].name,
        .directory="C:\\KamenOS",.modules=mod,.module_count=2
    };
    CHECK(kwin_process_map(&process,vm,&req));
    guest.process=&process;
    CHECK(kwin_life_attach(&state.session,&reg,kwin_life_invoke,&guest)==KWIN_LIFE_INVALID);
    CHECK(kwin_life_attach_tls(&state.session,&reg,kwin_life_invoke,NULL,&guest)==KWIN_LIFE_INVALID);
    CHECK(!reg.lifecycle_used && !call && !state.prepared);
    CHECK(kwin_tls_prepare(&state,&guest,&reg,&exe));
    CHECK(!kwin_tls_prepare(&state,&guest,&reg,&exe)); /* single initialization */
    CHECK(kwin_tls_attach(&state)==KWIN_LIFE_INVALID); /* not sealed */
    CHECK(kwin_vm_seal(vm));
    CHECK(state.callbacks.count==3 && state.count==2);
    CHECK(state.callbacks.entries[0].image_base==DLL &&
          state.callbacks.entries[1].image_base==DLL &&
          state.callbacks.entries[2].image_base==APP);
    CHECK(kwin_life_invoke_tls(&guest,DLL,&dll,DLL,KWIN_LIFE_ATTACH)==KWIN_LIFE_INVALID);
    CHECK(kwin_life_invoke_tls(&guest,DLL,&dll,APP+exe.entry_rva,KWIN_LIFE_ATTACH)==KWIN_LIFE_INVALID);
    CHECK(!call);
}

static void close_all(void) {
    kwin_vm *vm=process.vm;
    u64 after[5];
    CHECK(kwin_vm_read(vm,after,process.layout.rsp,sizeof after));
    for (unsigned i=0;i<5;i++) CHECK(!after[i]);
    kwin_process_release(&process);
    kwin_vm_destroy(vm);
    CHECK(!allocations);
}
static void valid(void) {
    stage(false);
    CHECK(kwin_tls_attach(&state)==KWIN_LIFE_OK);
    CHECK(state.notifications==3 && guest.returned==4 && !strcmp(logbook,"ABDE"));
    CHECK(kwin_tls_attach(&state)==KWIN_LIFE_INVALID);
    CHECK(!kwin_life_detach(&state.session));
    CHECK(state.notifications==6 && guest.returned==8 && !strcmp(logbook,"ABDEabde"));
    CHECK(state.session.state==KWIN_LIFE_CLOSED && !reg.initializing && !reg.failed);
    CHECK(kwin_life_detach(&state.session)==KWIN_LIFE_INVALID);
    close_all();
    stage(true);
    CHECK(kwin_tls_attach(&state)==KWIN_LIFE_REJECTED);
    CHECK(state.notifications==4 && guest.returned==6 && !strcmp(logbook,"ABDabd"));
    CHECK(state.session.state==KWIN_LIFE_FAILED && reg.failed && !reg.initializing);
    CHECK(kwin_life_detach(&state.session)==KWIN_LIFE_INVALID);
    close_all();
}
static void faults(void) {
    for (u32 mode=0;mode<2;mode++) for (u32 i=1;i<=(mode?6u:8u);i++)
        for (u32 j=0;j<5;j++) {
            stage(mode!=0);
            fault_index=i;
            fault_kind=j;
            enum kwin_life_status rc=kwin_tls_attach(&state);
            if (!mode && i>4) {
                CHECK(rc==KWIN_LIFE_OK);
                rc=kwin_life_detach(&state.session);
            }
            CHECK(rc==KWIN_LIFE_FAULT && call==i && guest.returned==i-1);
            CHECK(state.session.state==KWIN_LIFE_FAILED && reg.failed && !reg.initializing);
            CHECK(kwin_tls_attach(&state)==KWIN_LIFE_INVALID);
            CHECK(kwin_life_detach(&state.session)==KWIN_LIFE_INVALID);
            close_all();
        }
}
static void invalid(void) {
    stage(false);
    struct kwin_tls_callbacks clean=state.callbacks;
    for (u32 i=0;i<3;i++) {
        u64 base=clean.entries[i].image_base;
        const u64 bad[]={0,base,base-1,base+0x2000,CORE,UINT64_MAX,TOP,APP,DLL};
        for (u32 j=0;j<ARRAY_LEN(bad);j++) {
            state.callbacks.entries[i].callback=bad[j];
            CHECK(kwin_tls_attach(&state)==KWIN_LIFE_INVALID && !reg.lifecycle_used && !call);
        }
        state.callbacks=clean;
        state.callbacks.entries[i].image_base=CORE;
        CHECK(kwin_tls_attach(&state)==KWIN_LIFE_INVALID && !call);
        state.callbacks=clean;
    }
    state.callbacks.count=KWIN_TLS_MAX_CALLBACKS+1;
    CHECK(kwin_tls_attach(&state)==KWIN_LIFE_INVALID && !call);
    state.callbacks=clean;
    state.callbacks.entries[0]=clean.entries[2];
    CHECK(kwin_tls_attach(&state)==KWIN_LIFE_INVALID && !call);
    state.callbacks=clean;
    struct kwin_pe_plan temp=exe;
    temp.directory_mask&=~(1u<<9);
    CHECK(!kwin_tls_main(&temp));
    for (u32 i=7;i<32;i++) if (i!=9 && i!=12) {
        temp=exe;
        temp.directory_mask|=1u<<i;
        CHECK(!kwin_tls_main(&temp));
    }
    CHECK(!kwin_tls_main(NULL));
    CHECK(!kwin_tls_attach(&state));
    CHECK(!kwin_life_detach(&state.session));
    close_all();
}
int main(void) {
    kwin_vm_test_cr3=virt_to_phys(root);
    valid(); faults(); invalid(); valid();
    printf("kwin_tls_lifecycle: %u checks, 70 bounded callback failures, 0 live mappings\n",checks);
    return 0;
}
