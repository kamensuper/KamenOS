/* Host-only test: include the registry translation unit to inspect private
 * cache state and budgets. Production builds have no instrumentation. */
#include "test_crt_shared.h"
#include "kwin_ff_token.h"
#include "kwin_ff_registry.c"

static struct kwin_ff_registry reg;
static struct kwin_ff_handles handles;
static struct kwin_ff_token token;
static const u64 hkcu=ROOT+HKCU,hku=ROOT+HKU,hklm=ROOT+HKLM;
static char sidtext[96];
static u64 invoke(u32 op,const u64 a[9]) {
    struct regs r=frame(op,a[0],a[1],a[2],a[3]);
    r.rsp=TOP-88;
    put(r.rsp+40,a+4,40);
    if (kwin_ff_registry_op(op)) {
        CHECK(!kwin_ff_registry_late_call(&reg,&proc,&r));
        CHECK(kwin_ff_registry_call(&reg,&proc,NULL,&r));
    } else if (kwin_ff_token_op(op)) {
        CHECK(kwin_ff_token_call(&token,&proc,&r));
    } else {
        CHECK(!kwin_ff_registry_call(&reg,&proc,NULL,&r));
        CHECK(kwin_ff_registry_late_call(&reg,&proc,&r));
    }
    u32 e=0;
    CHECK(kwin_process_read_error(&proc,&e) && e==0xdeadbeef);
    return r.rax;
}
#define RUN(op,...) invoke((op),(const u64[9]){__VA_ARGS__})
#define REG(id,...) RUN(KFREG_##id,__VA_ARGS__)
#define DROP(k,n) REG(RegDeleteValueW,k,n)
#define READ(k,n) REG(RegQueryValueExW,k,n,0,0,0,0)
#define SAVE(k,n) REG(RegSetValueExW,k,n,0,4,OTHER,4)

static void guest_sid(void) {
    CHECK(RUN(KFT_OpenProcessToken,UINT64_MAX,8,DATA));
    CHECK(RUN(KFT_GetTokenInformation,ptr_at(DATA),1,OTHER,128,DATA+16));
    CHECK(error_at(DATA+16)==44);
    const u64 a=ptr_at(OTHER);
    u8 prefix[8]={1,5,0,0,0,0,0,5};
    u32 rid[5];
    matches(a,prefix,sizeof prefix);
    CHECK(kwin_vm_read(vm,rid,a+8,sizeof rid));
    const int n=snprintf(sidtext,sizeof sidtext,"S-1-5-%u-%u-%u-%u-%u",
                         rid[0],rid[1],rid[2],rid[3],rid[4]);
    CHECK(n>0 && (size_t)n<sizeof sidtext);
}
static void setup(void) {
    const char *const env[]={"USERPROFILE=C:\\KamenOS"};
    begin(env,1);
    CHECK(kwin_ff_registry_enable(&reg,vm) && !reg.store);
    CHECK(kwin_ff_handles_enable(&handles,vm) && kwin_ff_token_enable(&token,&handles));
    seal();
    guest_sid();
    u32 sample=0x1234;
    put(OTHER,&sample,4);
}
static void teardown(void) {
    kwin_ff_registry_release(&reg);
    CHECK(!reg.store && !reg.owner);
    kwin_ff_handles_release(&handles);
    token=(struct kwin_ff_token){0};
    finish();
}
static void inputs(void) {
    const char *del="RegDeleteValueW";
    CHECK(kwin_ff_registry_late_import(&reg,"ADVAPI32.dll",del,0)==
          kwin_invoke_address(KFREG_RegDeleteValueW));
    CHECK(!kwin_ff_registry_late_import(&reg,"advapi32.dll",del,1));
    CHECK(!kwin_ff_registry_late_import(&reg,"advapi32.dll","RegDeleteKeyW",0));
    CHECK(!kwin_ff_registry_late_import(&reg,"advapi32.dll","RegDeleteValueA",0));
    CHECK(!kwin_ff_registry_late_import(&reg,"advapi32.dll","regdeletevaluew",0));
    CHECK(!kwin_ff_registry_late_import(&reg,CONTRACT,del,0));
    CHECK(!kwin_ff_registry_import(&reg,CONTRACT,del,0));
    CHECK(!kwin_ff_registry_late_import(&reg,"advapi32.dll","RegQueryValueExW",0));
    CHECK(!kwin_ff_registry_late_import(NULL,"advapi32.dll",del,0));
    struct regs r=frame(KFREG_RegDeleteValueW,hkcu,0,0,0);
    CHECK(!kwin_ff_registry_late_call(&reg,NULL,&r));
    CHECK(!kwin_ff_registry_late_call(&reg,&proc,NULL));
    struct kwin_process foreign=proc;
    foreign.vm=NULL;
    CHECK(!kwin_ff_registry_late_call(&reg,&foreign,&r));
    --r.rip;
    CHECK(!kwin_ff_registry_late_call(&reg,&proc,&r));
    ++r.rip; ++r.rsp;
    CHECK(!kwin_ff_registry_late_call(&reg,&proc,&r));
    --r.rsp; r.cs=0x08;
    CHECK(!kwin_ff_registry_late_call(&reg,&proc,&r) && !reg.store);
    fail_after=0;
    CHECK(REG(RegDisablePredefinedCache,0)==MEMORY && !reg.store);
    CHECK(DROP(hkcu,0)==MEMORY && !reg.store);
    fail_after=-1;
    CHECK(DROP(0,0)==BAD_HANDLE);
    CHECK(!reg.store->current.token && !reg.store->uncached);
    CHECK(DROP(hklm,0)==DENIED && DROP(hku,0)==DENIED);
    CHECK(DROP(hkcu,0)==MISSING);
    CHECK(reg.store->current.token==hkcu && reg.store->current.key==HKCU);
}
static void identity(void) {
    wide(WIDE,"Software\\Private");
    CHECK(!REG(RegCreateKeyExW,hkcu,WIDE,0,0,0,QUERY|SET,0,DATA,0));
    const u64 rw=ptr_at(DATA);
    CHECK(!SAVE(rw,0));
    wide(A,"First");
    CHECK(!SAVE(rw,A));
    char path[128];
    CHECK(snprintf(path,sizeof path,"%s\\Software\\Private",sidtext)>0);
    wide(WIDE,path);
    CHECK(REG(RegOpenKeyExW,hku,WIDE,0,SET,DATA)==DENIED);
    CHECK(!REG(RegOpenKeyExW,hku,WIDE,0,QUERY,DATA));
    const u64 ro=ptr_at(DATA);
    CHECK(ro!=rw && ro!=hku && ro!=hkcu);
    CHECK(!READ(ro,0) && !READ(ro,A) && DROP(ro,A)==DENIED && SAVE(ro,A)==DENIED);
    wide(WIDE,sidtext);
    CHECK(!REG(RegOpenKeyExW,hku,WIDE,0,QUERY,DATA));
    const u64 root_ro=ptr_at(DATA);
    CHECK(root_ro!=hku && root_ro!=hkcu);
    CHECK(!SAVE(hkcu,A) && !READ(root_ro,A));
    CHECK(DROP(root_ro,A)==DENIED && SAVE(root_ro,A)==DENIED);
    wide(WIDE,"S-1-5-21-99-99-99-99");
    CHECK(REG(RegOpenKeyExW,hku,WIDE,0,QUERY,DATA)==MISSING);
    CHECK(!REG(RegDisablePredefinedCache,0));
    CHECK(reg.store->uncached && !reg.store->current.token);
    CHECK(!READ(hkcu,A) && !READ(root_ro,A) && !READ(ro,A));
    CHECK(!reg.store->current.token && !REG(RegDisablePredefinedCache,0));
    CHECK(!DROP(hkcu,A) && READ(root_ro,A)==MISSING && !READ(ro,A));
    wide(A,"fIRsT");
    CHECK(!DROP(rw,A) && DROP(rw,A)==MISSING && READ(ro,A)==MISSING);
    wide(A,"");
    CHECK(!DROP(rw,A) && READ(ro,0)==MISSING && !SAVE(rw,A));
    CHECK(!DROP(rw,0) && !reg.store->values && !reg.store->bytes);
    CHECK(!REG(RegCloseKey,rw) && DROP(rw,0)==BAD_HANDLE);
    CHECK(!REG(RegCloseKey,ro) && !REG(RegCloseKey,root_ro));
    CHECK(!reg.store->current.token && reg.store->uncached);
}
static void errors(void) {
    CHECK(!SAVE(hkcu,0));
    CHECK(DROP(hkcu,HOLE)==ACCESS && DROP(hkcu,UINT64_MAX)==ACCESS);
    u16 namebuf[257]={0};
    for (u32 j=0;j<256;++j) namebuf[j]='a';
    put(WIDE,namebuf,sizeof namebuf);
    CHECK(DROP(hkcu,WIDE)==RANGE);
    namebuf[0]=0x1234;
    put(WIDE,namebuf,4);
    CHECK(DROP(hkcu,WIDE)==NOT_SUPPORTED);
    CHECK(!READ(hkcu,0));
    fail_after=0;
    CHECK(!DROP(hkcu,0));
    fail_after=-1;
    CHECK(!REG(RegSetValueExW,hkcu,0,0,T_BINARY,0,0));
    CHECK(reg.store->values==1 && !reg.store->bytes && !DROP(hkcu,0));
}
static void quotas(void) {
    for (u32 i=0;i<VALUES;i++) {
        char label[32];
        CHECK(snprintf(label,sizeof label,"n%u",i)>0);
        wide(A,label);
        CHECK(!SAVE(hkcu,A));
    }
    CHECK(reg.store->values==VALUES && reg.store->bytes==4*VALUES);
    CHECK(SAVE(hkcu,0)==MEMORY);
    wide(A,"n22"); CHECK(!DROP(hkcu,A));
    wide(A,"n127"); CHECK(!READ(hkcu,A));
    CHECK(!SAVE(hkcu,0) && !DROP(hkcu,0));
    for (u32 i=0;i<VALUES;i++) {
        if (i==22) continue;
        char label[32];
        CHECK(snprintf(label,sizeof label,"N%u",i)>0);
        wide(A,label); CHECK(!DROP(hkcu,A));
    }
    CHECK(!reg.store->values && !reg.store->bytes);
    for (u32 i=0;i<4;i++) {
        char label[2]={(char)('a'+i),0};
        wide(A,label); CHECK(!REG(RegSetValueExW,hkcu,A,0,T_BINARY,HUGE,ONE_VALUE));
    }
    CHECK(reg.store->bytes==BANK_LIMIT && SAVE(hkcu,0)==MEMORY);
    wide(A,"b"); CHECK(!DROP(hkcu,A));
    CHECK(reg.store->bytes==BANK_LIMIT-ONE_VALUE);
    CHECK(!REG(RegSetValueExW,hkcu,0,0,T_BINARY,HUGE,ONE_VALUE));
    CHECK(reg.store->bytes==BANK_LIMIT);
}
int main(void) {
    setup(); inputs(); identity(); errors(); quotas(); teardown();
    setup();
    CHECK(!reg.store && !REG(RegDisablePredefinedCache,0));
    CHECK(!reg.store->current.token && reg.store->uncached);
    CHECK(READ(hkcu,0)==MISSING && !reg.store->current.token);
    teardown();
    printf("EXE private registry: %u checks, real token SID, uncached HKCU, "
           "read-only HKU alias, independent deletion and quota recovery. Host-only ABI.\n",assertions);
    return 0;
}
