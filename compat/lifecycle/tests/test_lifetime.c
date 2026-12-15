/* Host-only: private PE graph planning and callback state-machine checks.
 * No PE instruction executes on the build host. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kwin_lifetime.h"

static unsigned tests;
#define CHECK(q) do { ++tests; if (!(q)) { \
    fprintf(stderr,"kwin_lifetime:%d: %s\n",__LINE__,#q); exit(1); } } while (0)
#define BIT(i) (UINT32_C(1)<<(i))
#define CORE 0x60000000ull
#define EXE 0x400000ull
#define BASE 0x181000000ull
#define CHAIN 0x184000000ull
#define CAP (128u<<10)
#define DIR "C:\\KamenOS\\"
static struct kwin_dll_registry reg;
static struct kwin_link_workspace work;
static struct kwin_lifetime session,other;
static struct kwin_pe_plan base_plan,chain_plan,exe_plan;
static uint8_t input[CAP], base[CAP], chain[CAP], exe[CAP];
static int calls;
static unsigned failed_at,fault_at;
static char logbook[128];

static uint64_t resolve(void *ctx,const char *dll,const char *name,uint16_t ord) {
    (void)ctx;
    static const char *allowed[]={
        "TlsAlloc","TlsSetValue","TlsFree","TlsGetValue","WriteFile","GetStdHandle",
        "ExitProcess","GetModuleHandleA","GetModuleHandleW","GetProcAddress"
    };
    if (strcmp(dll,"kernel32.dll") || !name || ord) return 0;
    for (unsigned i=0;i<sizeof(allowed)/sizeof(*allowed);i++)
        if (!strcmp(allowed[i],name)) return CORE+16*i;
    return 0;
}
static size_t read_file(const char *path) {
    FILE *f=fopen(path,"rb"); CHECK(f);
    size_t n=fread(input,1,sizeof input,f); CHECK(feof(f) && n); fclose(f);
    return n;
}
static void reset(void) {
    memset(&session,0,sizeof session);
    memset(&other,0,sizeof other);
    memset(logbook,0,sizeof logbook);
    calls=0; failed_at=0; fault_at=0;
    CHECK(!kwin_dll_init(&reg,DIR "life.exe",EXE,0x7000,0x1000,resolve,NULL));
    CHECK(!kwin_dll_builtin(&reg,"C:\\Windows\\System32\\kernel32.dll",CORE,4096));
}
static void graph(unsigned count) {
    reset();
    reg.count=count;
    for (unsigned i=2;i<count;i++) {
        reg.modules[i].kind=KWIN_DLL_PRIVATE;
        reg.modules[i].entry_rva=0x1000;
        reg.modules[i].dependencies=i+1<count ? BIT(i+1) : 0;
    }
}
static void topological(void) {
    for (unsigned n=2; n<=KWIN_DLL_MAX_MODULES; ++n) {
        graph(n);
        CHECK(kwin_dll_order(&reg));
        CHECK(reg.order_count==n-2);
        for (unsigned j=0;j<n-2;j++) CHECK(reg.order[j]==n-1-j);
        if (n>2) {
            reg.modules[n-1].dependencies=BIT(2);
            CHECK(!kwin_dll_order(&reg) && reg.order_count==0); /* cycle */
            reg.modules[n-1].dependencies=BIT(1);
            CHECK(!kwin_dll_order(&reg)); /* unexpected builtin bit */
        }
    }
    graph(5);
    reg.modules[2].dependencies=BIT(3)|BIT(4);
    reg.modules[3].dependencies=0;
    CHECK(kwin_dll_order(&reg) && reg.order[2]==2);
    /* Exhaust every labelled directed graph on four distinct private DLLs.
     * If cyclic, the transitive closure has a set diagonal; compare that
     * independent criterion to the linker's ordering decision. */
    unsigned dag=0;
    for (unsigned mask=0;mask<4096;mask++) {
        graph(6);
        unsigned next=0;
        uint32_t reach[6]={0};
        for (unsigned i=2;i<6;i++) for (unsigned j=2;j<6;j++)
            if (i!=j && (mask&BIT(next++))) reach[i]|=BIT(j);
        for (unsigned i=2;i<6;i++) reg.modules[i].dependencies=reach[i];
        for (unsigned k=2;k<6;k++) for (unsigned i=2;i<6;i++)
            if (reach[i]&BIT(k)) reach[i]|=reach[k];
        bool cycle=false;
        for (unsigned i=2;i<6;i++) if (reach[i]&BIT(i)) cycle=true;
        CHECK(kwin_dll_order(&reg)==!cycle);
        if (!cycle) {
            ++dag;
            uint32_t seen=0;
            for (unsigned j=0;j<4;j++) {
                unsigned i=reg.order[j];
                CHECK(i>=2 && i<6 && !(seen&BIT(i)) && !(reach[i]&~seen));
                seen|=BIT(i);
            }
            CHECK(seen==0x3c);
        }
    }
    CHECK(dag==543);
}
static enum kwin_life_status invoke(void *ctx,const struct kwin_dll_module *m,
                                    enum kwin_life_notice notice) {
    CHECK(ctx==&reg && m && reg.initializing);
    CHECK(kwin_life_attach(&session,&reg,invoke,ctx)==KWIN_LIFE_INVALID);
    CHECK(kwin_life_attach(&other,&reg,invoke,ctx)==KWIN_LIFE_INVALID);
    CHECK(kwin_life_detach(&session)==KWIN_LIFE_INVALID);
    unsigned idx=(unsigned)(m-reg.modules);
    CHECK(calls<(int)sizeof(logbook)-1);
    logbook[calls++]=(char)((notice==KWIN_LIFE_ATTACH?'A':
                             notice==KWIN_LIFE_TERMINATE?'a':'0')+idx);
    if ((unsigned)calls==fault_at) return KWIN_LIFE_FAULT;
    if ((unsigned)calls==failed_at || notice!=KWIN_LIFE_ATTACH) return KWIN_LIFE_REJECTED;
    return KWIN_LIFE_OK;
}
static void mock(void) {
    graph(6);
    CHECK(kwin_dll_order(&reg));
    reg.linked=true;
}
static void state_machine(void) {
    mock();
    CHECK(kwin_life_detach(&session)==KWIN_LIFE_INVALID);
    CHECK(kwin_life_attach(NULL,&reg,invoke,&reg)==KWIN_LIFE_INVALID);
    CHECK(kwin_life_attach(&session,&reg,NULL,&reg)==KWIN_LIFE_INVALID);
    CHECK(kwin_life_attach(&session,&reg,invoke,&reg)==KWIN_LIFE_OK);
    CHECK(!strcmp(logbook,"FEDC") && !reg.initializing && !reg.failed);
    CHECK(kwin_life_attach(&other,&reg,invoke,&reg)==KWIN_LIFE_INVALID);
    CHECK(kwin_life_detach(&session)==KWIN_LIFE_OK);
    CHECK(!strcmp(logbook,"FEDCcdef") && session.state==KWIN_LIFE_CLOSED);
    CHECK(kwin_life_detach(&session)==KWIN_LIFE_INVALID);
    CHECK(kwin_life_attach(&other,&reg,invoke,&reg)==KWIN_LIFE_INVALID);
    mock(); reg.modules[4].entry_rva=0;
    CHECK(!kwin_life_attach(&session,&reg,invoke,&reg));
    CHECK(!kwin_life_detach(&session));
    CHECK(!strcmp(logbook,"FDCcdf"));
    for (unsigned i=1;i<=4;i++) {
        mock(); failed_at=i;
        CHECK(kwin_life_attach(&session,&reg,invoke,&reg)==KWIN_LIFE_REJECTED);
        CHECK(session.state==KWIN_LIFE_FAILED && reg.failed && !reg.initializing);
        CHECK(session.attempts==i && session.detachments==i && calls==(int)(2*i));
        CHECK(!memcmp(logbook,"FEDC",i));
        CHECK(!memcmp(logbook+i,"2345"+4-i,i));
        CHECK(kwin_life_detach(&session)==KWIN_LIFE_INVALID);
    }
    for (unsigned i=1;i<=8;i++) {
        mock(); fault_at=i;
        enum kwin_life_status rc=kwin_life_attach(&session,&reg,invoke,&reg);
        if (i>4) { CHECK(!rc); rc=kwin_life_detach(&session); }
        CHECK(rc==KWIN_LIFE_FAULT && calls==(int)i);
        CHECK(reg.failed && !reg.initializing && session.state==KWIN_LIFE_FAILED);
    }
    mock(); reg.order[0]=255;
    CHECK(kwin_life_attach(&session,&reg,invoke,&reg)==KWIN_LIFE_INVALID && !calls);
    mock(); reg.order[0]=reg.order[1];
    CHECK(kwin_life_attach(&session,&reg,invoke,&reg)==KWIN_LIFE_INVALID && !calls);
    mock(); reg.order_count=0;
    CHECK(kwin_life_attach(&session,&reg,invoke,&reg)==KWIN_LIFE_INVALID && !calls);
}

static void physical_graph(const char *chain_path) {
    reset();
    size_t n=read_file(chain_path);
    CHECK(kwin_dll_stage(&reg,DIR "chain.dll",input,n,CHAIN,&chain_plan,chain,CAP)==
          KWIN_DLL_UNSUPPORTED);
    CHECK(!kwin_dll_stage_initializable(&reg,DIR "chain.dll",input,n,CHAIN,&chain_plan,chain,CAP));
    n=read_file("fixtures/base.dll");
    CHECK(!kwin_dll_stage_initializable(&reg,DIR "base.dll",input,n,BASE,&base_plan,base,CAP));
    CHECK(!kwin_dll_link(&reg,&work));
    CHECK(reg.order_count==2 && reg.order[0]==3 && reg.order[1]==2);
    CHECK(reg.modules[2].dependencies==BIT(3) && !reg.modules[3].dependencies);
    uint64_t f=kwin_dll_resolve(&reg,"chain","BasePulseAlias",0);
    CHECK(f==kwin_dll_resolve(&reg,"base","Pulse",0) && f>BASE && f<BASE+base_plan.image_size);
    n=read_file("fixtures/life.exe");
    CHECK(!kwin_pe_parse(input,n,&exe_plan));
    CHECK(!kwin_pe_check_start(&exe_plan,true));
    CHECK(!kwin_pe_stage(input,n,&exe_plan,EXE,exe,CAP));
    CHECK(!kwin_link_bind(&exe_plan,exe,CAP,kwin_dll_resolve,&reg,&work));
    CHECK(work.slot_count==8 && work.table_count==2 && work.slots[0].target==f);
    CHECK(!kwin_life_attach(&session,&reg,invoke,&reg));
    CHECK(!kwin_life_detach(&session));
    CHECK(!strcmp(logbook,"DCcd"));
}
int main(void) {
    topological(); state_machine();
    physical_graph("fixtures/chain.dll");
    physical_graph("fixtures/reject/chain.dll");
    printf("kwin_lifetime: %u assertions, all 4096 labelled four-node dependency graphs, 543 DAGs\n",tests);
    return 0;
}
