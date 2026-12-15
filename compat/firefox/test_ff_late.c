/* Host-only fixture for the dynamic-call ABI, not a launch proof. All five
 * private sources are authenticated and staged; no ordinary import, compiled
 * helper, EXE, TLS callback or other PE instruction executes. The test only
 * simulates compiler stores in the mapped RW/NX data pages. */
#include "test_crt_shared.h"
#include "kwin_ff_late.h"
#include "kwin_ff_moz.h"
#include "kwin_ff_manifest.h"
#include "kwin_ff_scratch_private.h"
#include "../dll/kwin_dll_vm.h"
#include "../delay/kwin_delay.h"
#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
#define REGISTRY_EXTRA 2u
#else
#define REGISTRY_EXTRA 0u
#endif
static struct kwin_ff_late s;
static struct kwin_dll_registry g;
static struct kwin_ff_scratch volume;
static struct kwin_ff_token token;
static struct kwin_ff_registry keys;
static struct kwin_userobjects objects;
static struct kwin_winrt com;
static struct kwin_ff_identity ids;
static struct kwin_ff_handles handles;
static struct kwin_profile *profile;
static struct kwin_pe_plan plans[5];
static struct kwin_ff_pair_input items[5];
static u8 *assets[5],*image[5];
static const u64 bases[]={APP,KFM_BASE,KFC_BASE,KFR_BASE,KFP_BASE};
static const u32 positions[]={0,5,4,2,3};
static u64 uptime;
u64 time_ms(void) { return uptime; }
static void modules(const char *dir) {
    CHECK(!kwin_dll_init(&g,"C:\\Mozilla\\firefox.exe",APP,0x10a000,0x3aeb0,
                         kwin_ff_late_service,&s));
    CHECK(!kwin_dll_builtin(&g,"C:\\Windows\\System32\\kernel32.dll",KWIN_THUNK_VA,2*PG));
    for (u32 j=0;j<KFI_MAX;j++) {
        char file[2048];
        const struct kfi_asset *a=kfi_assets+j;
        int n=snprintf(file,sizeof file,"%s/%s",dir,a->name);
        CHECK(n>0 && (size_t)n<sizeof file);
        FILE *f=fopen(file,"rb");
        assets[j]=malloc(a->bytes+1);
        CHECK(f && assets[j] && fread(assets[j],1,a->bytes+1,f)==a->bytes && feof(f) && !fclose(f));
        CHECK(kwin_ff_identity_add(&ids,j,a->name,assets[j],a->bytes,a->sha256));
        struct kwin_pe_plan *p=plans+j;
        CHECK(!kwin_pe_parse(assets[j],a->bytes,p));
        image[j]=malloc(p->image_size);
        CHECK(image[j] && !kwin_pe_stage(assets[j],a->bytes,p,bases[j],image[j],p->image_size));
        items[j]=(struct kwin_ff_pair_input){p,assets[j],image[j],a->bytes,p->image_size};
        struct kwin_dll_module *m=g.modules+positions[j];
        m->plan=p; m->image=image[j]; m->base=bases[j]; m->image_size=p->image_size;
        m->entry_rva=p->entry_rva; m->kind=j?KWIN_DLL_PRIVATE:KWIN_DLL_MAIN;
        CHECK(snprintf(m->name,sizeof m->name,"%s",a->name)>0);
        CHECK(snprintf(m->path,sizeof m->path,"C:\\Mozilla\\%s",a->name)>0);
    }
    g.count=6;
    CHECK(!kwin_dll_builtin(&g,"C:\\Windows\\System32\\ntdll.dll",0x60100000,PG));
    CHECK(kwin_vm_map(vm,0x60100000,PG,KWIN_VM_R,"test-only identity",19));
    const struct kwin_pe_plan *plan=plans;
    CHECK(kwin_vm_map(vm,APP,plan->headers_size,KWIN_VM_R,image[0],plan->headers_size));
    for (u32 j=0;j<plan->section_count;++j) {
        const struct kwin_pe_section *a=plan->sections+j;
        u32 mode=(a->flags&KWIN_PE_X)?RX:(a->flags&KWIN_PE_W)?RW:KWIN_VM_R;
        CHECK(kwin_vm_map(vm,APP+a->rva,a->size,mode,image[0]+a->rva,a->size));
    }
}
static void setup(const char *dir) {
    (void)begin;
    kwin_vm_test_cr3=(u64)(uintptr_t)root;
    vm=kwin_vm_create();
    CHECK(vm && kwin_vm_map(vm,LOW,16*PG,RW,NULL,0));
    CHECK(kwin_invoke_map(vm) && kwin_crtstrings_enable(&crt,vm));
    modules(dir);
    const char app[]="C:\\Mozilla\\firefox.exe";
    const struct kwin_startup_module mod={app,APP,plans[0].image_size,plans[0].entry_rva};
    const char *const envp[]={"KAMENOS=1","USERPROFILE=C:\\KamenOS"};
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=plans[0].image_size,
        .stack_limit=LOW,.stack_top=TOP,.pid=106,.tid=105,
        .image_path=app,.directory="C:\\Mozilla",
        .env=envp,.env_count=2,.modules=&mod,.module_count=1
    };
    CHECK(kwin_process_map(&proc,vm,&req));
    profile=kwin_profile_open(&proc,&req);
    memory=kwin_memory_open(&proc,plans[0].image_size);
    CHECK(memory && profile && kwin_ff_handles_enable(&handles,vm));
    CHECK(kwin_ff_identity_enable(&ids,&handles) && kfs_storage_enable(&volume,&ids));
    CHECK(kwin_ff_token_enable(&token,&handles) && kwin_ff_registry_enable(&keys,vm));
    CHECK(kwin_userobjects_enable(&objects,vm) && kwin_winrt_enable(&com,vm));
    const struct kwin_ff_late_providers providers={&token,&keys,&objects,&com,&ids,NULL};
    CHECK(!kwin_ff_late_prepare(&s,NULL,&g,items,&providers));
    CHECK(!kwin_ff_late_prepare(&s,vm,&g,items,NULL));
    fail_after=0; CHECK(!kwin_ff_late_prepare(&s,vm,&g,items,&providers));
    fail_after=1; CHECK(!kwin_ff_late_prepare(&s,vm,&g,items,&providers));
    fail_after=-1;
    CHECK(kwin_ff_late_prepare(&s,vm,&g,items,&providers));
    CHECK(g.count==12 && s.available[0]==24+REGISTRY_EXTRA && s.available[1]==4);
    CHECK(!kwin_ff_late_prepare(&s,vm,&g,items,&providers));
    CHECK(!kwin_ff_late_validate(&s));
    /* This process models loaded identities for host ABI tests only; it has
     * no ordinary launch authority and never executes guest instructions. */
    CHECK(kwin_dll_order(&g) && g.order_count==4);
    g.linked=true;
    CHECK(kwin_dll_map(&g,vm));
    seal();
    CHECK(kwin_ff_late_validate(&s));
}
static u64 back(u32 i) { return bases[i]+plans[i].entry_rva; }
static u64 dynamic(u32 i,u32 op,u64 a,u64 b,u64 c,u32 expected) {
    u64 v=UINT64_MAX,argv[12],ret=back(i);
    u32 e=0xdeadbeef;
    struct regs r=frame(op,a,b,c,0);
    put(r.rsp,&ret,8);
    CHECK(kwin_invoke_args(vm,&r,3,argv));
    CHECK(kwin_dll_call(&g,vm,op,argv,&v,&e) && e==(expected?expected:0xdeadbeef));
    CHECK(kwin_ff_late_observe(&s,&r,v));
    return v;
}
static void negative(void) {
    for (u32 j=7;j<12;++j) {
        const struct kwin_dll_module *m=g.modules+j;
        CHECK(!kwin_vm_check(vm,m->base,1,KWIN_VM_W) && !kwin_vm_check(vm,m->base,1,KWIN_VM_X));
    }
    for (u32 i=0;i<2;++i) {
        u32 start=i?0xae300:0x75238,limit=i?0xae438:0x75518;
        for (u32 j=start;j<limit;j+=8) {
            u64 addr=bases[i]+j,was=ptr_at(addr),bad=was^1;
            put(addr,&bad,8);
            CHECK(!kwin_ff_late_validate(&s));
            put(addr,&was,8);
            CHECK(kwin_ff_late_validate(&s));
        }
    }
    CHECK(!kwin_ff_late_permits(&s,KFD_BEGIN,back(1)));
    CHECK(!kwin_ff_late_service(&s,"winmm.dll","timeBeginPeriod",0));
    CHECK(!kwin_ff_late_service(&s,"oleaut32.dll",NULL,327));
    CHECK(!kwin_ff_late_service(&s,"user32.dll","PeekMessageW",0));
    CHECK(!dynamic(0,0x24a,APP+0x6e474,0,KDS_APP,126));
    g.initializing=true;
    CHECK(!dynamic(0,0x24a,APP+0x6e474,0,KDS_SYSTEM,170));
    g.initializing=false;
}
static void resolve_table(u32 i) {
    static struct kwin_delay_plan d;
    CHECK(kwin_delay_inspect(plans+i,image[i],plans[i].image_size,bases[i],&d)==KWIN_DELAY_OK);
    u32 hits=0,misses=0;
    for (u32 j=0;j<d.tables;++j) {
        const struct kwin_delay_table *t=d.table+j;
        u64 base=bases[i];
        const char *dll=(const char *)image[i]+t->dll;
        struct kwin_dll_module *m=kwin_dll_find(&g,dll);
        u64 h=dynamic(i,0x24a,base+t->dll,0,KDS_SYSTEM,m?0:126);
        if (!m) { CHECK(!h); misses+=t->count; continue; }
        CHECK(h==m->base && !ptr_at(base+t->handle));
        put(base+t->handle,&h,8);
        CHECK(kwin_ff_late_validate(&s));
        for (u32 k=0;k<t->count;++k) {
            const struct kwin_delay_slot *a=d.slot+t->first+k;
            CHECK(a->name && !a->ordinal);
            const char *sym=(const char *)image[i]+a->name;
            u64 va=kwin_dll_resolve(&g,m->name,sym,0);
            u64 cell=base+t->iat+8*k;
            CHECK(ptr_at(cell)==base+a->initial);
            if (!va) {
                CHECK(!dynamic(i,0x242,h,base+a->name,0,127));
                ++misses;
                continue;
            }
            u32 op=KWIN_OP_LOW+(u32)((va-KWIN_THUNK_VA)/KWIN_THUNK_LEN);
            CHECK(va==kwin_invoke_address(op));
            u64 original=ptr_at(cell);
            put(cell,&va,8);
            CHECK(!kwin_ff_late_validate(&s));
            put(cell,&original,8);
            struct regs malformed=frame(0x242,h,base+a->name,0,0);
            u64 unrelated=back(1-i);
            put(malformed.rsp,&unrelated,8);
            CHECK(!kwin_ff_late_observe(&s,&malformed,va));
            malformed.rip+=8;
            CHECK(!kwin_ff_late_observe(&s,&malformed,va));
            CHECK(dynamic(i,0x242,h,base+a->name,0,0)==va);
            CHECK(ptr_at(cell)==original && !kwin_ff_late_permits(&s,op,back(i)));
            put(cell,&va,8);
            CHECK(kwin_ff_late_permits(&s,op,back(i)));
            CHECK(!kwin_ff_late_permits(&s,op,0x60100000));
            ++hits;
        }
    }
    CHECK(hits==s.available[i] && hits==s.granted[i] && misses+hits==d.slots);
}
static u64 dispatch(u32 i,u32 op,const u64 a[9]) {
    u64 ret=back(i);
    struct regs r=frame(op,a[0],a[1],a[2],a[3]);
    r.rsp=TOP-88;
    put(r.rsp,&ret,8); put(r.rsp+40,a+4,40);
    CHECK(kwin_ff_late_call(&s,&proc,profile,&r));
    return r.rax;
}
#define GO(i,op,...) dispatch(i,op,(const u64[9]){__VA_ARGS__})
static void exercise(void) {
    CHECK(!kwin_ff_late_permits(&s,KFD_BEGIN,back(0)));
    CHECK(!kwin_ff_late_permits(&s,KFD_TIME,back(1)));
    uptime=1003;
    CHECK(GO(0,KFD_TIME,0)==992);
    CHECK(!GO(1,KFD_BEGIN,1) && GO(0,KFD_TIME,0)==1003 && !GO(1,KFD_END,1));
    CHECK(GO(0,KUO_GetProcessWindowStation,0)==objects.station);
    CHECK(GO(0,KUO_GetThreadDesktop,proc.tid)==objects.desktop);
    CHECK(!GO(0,KWR_CoInitializeEx,0,0) && GO(1,KWR_CoInitializeEx,0,0)==1);
    CHECK(!GO(0,KWR_CoUninitialize,0) && !GO(1,KWR_CoUninitialize,0) && !com.count);
    CHECK(!GO(0,KFFD_SHGetFolderPathW,0,0x1c,0,0,DATA));
    want_wide(DATA,"C:\\KamenOS\\AppData\\Local");
    const u8 roaming[]={0xdb,0x85,0xb6,0x3e,0xf9,0x65,0xf6,0x4c,0xa0,0x3a,0xe3,0xef,0x65,0x72,0x9f,0x3d};
    put(A,roaming,sizeof roaming);
    CHECK(!GO(0,KFFD_SHGetKnownFolderPath,A,0,0,DATA));
    u64 task=ptr_at(DATA);
    want_wide(task,"C:\\KamenOS\\AppData\\Roaming");
    CHECK(!GO(0,KFFD_CoTaskMemFree,task) && !ptr_at(task));
    CHECK(GO(0,KFT_OpenProcessToken,UINT64_MAX,8,DATA)==1 && ptr_at(DATA));
    wide(WIDE,"Software\\KamenTest");
    const u64 hkcu=UINT64_C(0xffffffff80000001);
    CHECK(!GO(0,KFREG_RegCreateKeyExW,hkcu,WIDE,0,0,0,0x20019,0,DATA,OTHER));
    CHECK(ptr_at(DATA) && error_at(OTHER)==1);
#ifdef KWIN_FF_REGISTRY_LATE_ENABLED
    CHECK(!kwin_ff_late_permits(&s,KFREG_RegDeleteValueW,back(1)));
    CHECK(!kwin_ff_late_permits(&s,KFREG_RegDisablePredefinedCache,back(1)));
    CHECK(GO(0,KFREG_RegDeleteValueW,ptr_at(DATA),0)==5);
    CHECK(!GO(0,KFREG_RegSetValueExW,hkcu,WIDE,0,4,OTHER,4));
    CHECK(!GO(0,KFREG_RegDisablePredefinedCache,0));
    CHECK(!GO(0,KFREG_RegQueryValueExW,hkcu,WIDE,0,0,0,0));
    CHECK(!GO(0,KFREG_RegDeleteValueW,hkcu,WIDE));
    CHECK(GO(0,KFREG_RegQueryValueExW,hkcu,WIDE,0,0,0,0)==2);
#endif
    CHECK(!GO(0,KFREG_RegCloseKey,ptr_at(DATA)));
    CHECK(!GO(0,KFREG_RegOpenKeyExW,hkcu,WIDE,0,0x20019,DATA));
    CHECK(!GO(0,KFREG_RegCloseKey,ptr_at(DATA)));
    CHECK(kwin_ff_late_validate(&s));
    u64 at=APP+0x754b8,undo=APP+0x626e9,detected=ptr_at(at);
    put(at,&undo,8);
    CHECK(!kwin_ff_late_validate(&s));
    put(at,&detected,8);
    CHECK(kwin_ff_late_validate(&s));
}
int main(int argc,char **argv) {
    CHECK(argc==2);
    setup(argv[1]);
    negative();
    resolve_table(0);
    resolve_table(1);
    exercise();
    u32 calls=s.calls[0]+s.calls[1],matched=s.available[0]+s.available[1];
    kwin_ff_late_release(&s);
    CHECK(!kwin_ff_late_validate(&s));
    kwin_winrt_release(&com);
    kwin_userobjects_release(&objects);
    kwin_ff_registry_release(&keys);
    kfs_storage_release(&volume);
    kwin_ff_handles_release(&handles);
    kwin_profile_close(profile);
    finish();
    for (u32 j=0;j<5;++j) { free(image[j]); free(assets[j]); }
    printf("EXE + Mozilla: %u checks, 105 delay sites, %u supported, %u unresolved, "
           "%u backend calls. Host-only ABI fixture; no PE instructions executed.\n",assertions,matched,105-matched,calls);
    return 0;
}
