#include "kwin_crtlocale.h"
#include "test_crt_shared.h"
static struct kwin_crtlocale state;
static u64 resolve(const char *dll,const char *sym,u16 ord) {
    return kwin_crtlocale_import(&state,dll,sym,ord);
}
static u64 go(u32 op,u64 a,u64 b,bool expected) {
    struct regs r=frame(op,a,b,0,0);
    CHECK(kwin_crtlocale_call(&state,&proc,&crt,&r)==expected);
    CHECK(r.rcx==a && r.rdx==b && r.rsp==TOP-40);
    return r.rax;
}
#define CALL(symbol,a,b) go(KLOC_##symbol,a,b,true)
#define DENY(symbol,a,b) go(KLOC_##symbol,a,b,false)
static void bounds(void) {
    const char *dll="api-ms-win-crt-locale-l1-1-0.dll";
    CHECK(resolve(dll,"setlocale",0)==kwin_invoke_address(KLOC_setlocale));
    CHECK(!resolve(dll,"setlocale",1) && !resolve(dll,"SetLocale",0));
    CHECK(!resolve("kernel32.dll","setlocale",0));
    struct regs r=frame(KLOC_setlocale,0,0,0,0);
    r.cs=0x8; CHECK(!kwin_crtlocale_call(&state,&proc,&crt,&r));
    r.cs=0x23; ++r.rip; CHECK(!kwin_crtlocale_call(&state,&proc,&crt,&r));
    --r.rip; r.rax|=UINT64_C(1)<<32; CHECK(!kwin_crtlocale_call(&state,&proc,&crt,&r));
    CHECK(!kwin_crtlocale_op(0x25a) && !kwin_crtlocale_op(0x266));
    DENY(setlocale,6,0); DENY(setlocale,3,UINT64_MAX); DENY(_wsetlocale,1,TOP-1);
    DENY(_configthreadlocale,3,0);
    u8 chars[256]; memset(chars,'A',sizeof chars); put(DATA,chars,sizeof chars);
    DENY(setlocale,3,DATA);
    crt.initial_locale=false; DENY(localeconv,0,0); crt.initial_locale=true;
}
static void names(void) {
    const u64 c=CALL(setlocale,0,0),wc=CALL(_wsetlocale,0,0);
    CHECK(c!=wc && !kwin_vm_check(vm,c,1,KWIN_VM_W) && !kwin_vm_check(vm,wc,1,KWIN_VM_X));
    matches(c,"C",2); want_wide(wc,"C");
    ascii(A,"C"); wide(OTHER,"C"); ascii(DATA,"en-US"); wide(WIDE,".UTF8");
    for (u32 j=0;j<=5;j++) {
        CHECK(CALL(setlocale,j,A)==c && CALL(_wsetlocale,j,OTHER)==wc);
        CHECK(!CALL(setlocale,j,DATA) && !CALL(_wsetlocale,j,WIDE));
        CHECK(CALL(setlocale,j,0)==c && CALL(_wsetlocale,j,0)==wc);
    }
    const u64 names=CALL(___lc_locale_name_func,0,0);
    CHECK(names!=0);
    for (u32 j=0;j<=5;j++) CHECK(!ptr_at(names+8*j));
    CHECK(!CALL(___lc_codepage_func,0,0) && !CALL(___lc_collate_cp_func,0,0));
    CHECK(CALL(___mb_cur_max_func,0,0)==1);
    const u64 l=CALL(localeconv,0,0);
    CHECK(kwin_vm_check(vm,l,152,RW) && !kwin_vm_check(vm,l,152,KWIN_VM_X));
    for (u32 j=0;j<10;j++) matches(ptr_at(l+8*j),j?"":".",j?1:2);
    for (u32 j=0;j<8;j++) want_wide(ptr_at(l+88+8*j),j?"":".");
    CHECK(ptr_at(l+80)==UINT64_C(0x7f7f7f7f7f7f7f7f));
    const u64 bad=UINT64_MAX;
    put(l,&bad,8); CHECK(CALL(localeconv,0,0)==l); matches(ptr_at(l),".",2);
    put(l,&bad,8); CHECK(CALL(setlocale,4,A)==c); matches(ptr_at(l),".",2);
}
static void chars(void) {
    const u64 address=CALL(__pctype_func,0,0);
    CHECK(kwin_vm_check(vm,address-256,768,KWIN_VM_R) && !kwin_vm_check(vm,address,512,KWIN_VM_W));
    CHECK(!kwin_vm_check(vm,address,512,KWIN_VM_X));
    u16 table[384]; CHECK(kwin_vm_read(vm,table,address-256,sizeof table));
    for (u32 j=0;j<128;j++) CHECK(!table[j]);
    const u32 ops[]={KCRT_islower,KCRT_isupper,KCRT_isspace,KCRT_isxdigit};
    const u16 masks[]={2,1,8,128};
    for (u32 c=0;c<256;c++) {
        for (u32 j=0;j<ARRAY_LEN(ops);j++) {
            struct regs r=frame(ops[j],c,0,0,0);
            CHECK(kwin_crtstrings_call(&crt,&proc,memory,&r));
            CHECK((table[c+128]&masks[j])==r.rax);
        }
        CHECK(!!(table[c+128]&4)==(c>='0' && c<='9'));
        CHECK(!!(table[c+128]&32)==(c<32 || c==127));
    }
}
static void threads(void) {
    const struct kwin_thread_view other={HUGE,LOW,TOP,8888};
    CHECK(CALL(_configthreadlocale,0,0)==2 && CALL(_configthreadlocale,1,0)==2);
    const u64 l=CALL(localeconv,0,0);
    CALL(_lock_locales,0,0); CALL(_lock_locales,0,0); DENY(_configthreadlocale,7,0);
    CHECK(CALL(_configthreadlocale,0,0)==1 && !kwin_crtlocale_drop_thread(&state,&proc));
    proc.active=&other;
    DENY(_unlock_locales,0,0); DENY(_lock_locales,0,0); DENY(setlocale,0,A);
    CHECK(CALL(_configthreadlocale,0,0)==2);
    proc.active=NULL;
    CALL(_unlock_locales,0,0);
    CHECK(!kwin_crtlocale_drop_thread(&state,&proc));
    CALL(_unlock_locales,0,0); DENY(_unlock_locales,0,0);
    proc.active=&other;
    const u64 l2=CALL(localeconv,0,0); CHECK(l2!=l);
    CHECK(CALL(_configthreadlocale,1,0)==2 && kwin_crtlocale_drop_thread(&state,&proc));
    CHECK(!ptr_at(l2)); CHECK(CALL(_configthreadlocale,0,0)==2);
    proc.active=NULL;
    CHECK(CALL(_configthreadlocale,2,0)==1 && CALL(_configthreadlocale,0,0)==2);
    CHECK(kwin_crtlocale_drop_thread(&state,&proc) && !ptr_at(l));
}
int main(int argc,char **argv) {
    begin(NULL,0);
    fail_after=0; CHECK(!kwin_crtlocale_enable(&state,vm)); fail_after=-1;
    CHECK(kwin_crtlocale_enable(&state,vm) && !kwin_crtlocale_enable(&state,vm));
    seal(); bounds(); names(); chars(); threads();
#ifdef KWIN_CRT_GRAPH
    CHECK(argc==2); graph(argv[1],resolve,kwin_crtlocale_op,(u32[]){1,0,10,0,0});
    KWIN_CRTLOCALE_APIS(CRT_SEEN)
#else
    (void)argv; CHECK(argc==1);
#endif
    kwin_crtlocale_release(&state); kwin_crtlocale_release(&state); finish();
    printf("CRT locale: %u checks, 11 exact imports, no leaked VM resources\n",assertions);
}
