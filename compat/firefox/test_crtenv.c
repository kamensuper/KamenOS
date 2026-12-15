#include "kwin_crtenv.h"
#include "test_crt_shared.h"
static struct kwin_crtenv state;
static u64 now;
int tz_offset_min;
u64 time_us(void) { return 1234000; }
u64 clock_epoch_at(u64 ms) { CHECK(ms==1234); return now; }
static void setup(const char *const *env,u32 count) {
    begin(env,count);
    fail_after=0; CHECK(!kwin_crtenv_enable(&state,vm)); fail_after=-1;
    fail_after=1; CHECK(!kwin_crtenv_enable(&state,vm)); fail_after=-1;
    CHECK(!state.owner && !state.bank);
    CHECK(kwin_crtenv_enable(&state,vm) && !kwin_crtenv_enable(&state,vm));
    CHECK(kwin_vm_check(vm,KWIN_CRTENV_BASE,KWIN_CRTENV_BYTES,RW));
    CHECK(!kwin_vm_check(vm,KWIN_CRTENV_BASE,1,KWIN_VM_X));
    seal();
}
static void release(void) {
    kwin_crtenv_release(&state); kwin_crtenv_release(&state);
    CHECK(!state.owner && !state.bank);
    finish();
}
static u64 run(u32 op,u64 a,bool expected) {
    struct regs r=frame(op,a,111,222,333);
    CHECK(kwin_crtenv_call(&state,&proc,&crt,&r)==expected);
    CHECK(r.rcx==a && r.rdx==111 && r.r8==222 && r.r9==333 &&
          r.rsp==TOP-40 && r.rip==kwin_invoke_address(op)+7);
    return r.rax;
}
#define CALL(sym,a) run(KENV_##sym,a,true)
#define DENY(sym,a) run(KENV_##sym,a,false)
static u64 resolve(const char *dll,const char *symbol,u16 ord) {
    return kwin_crtenv_import(&state,dll,symbol,ord);
}
static void guard(void) {
    struct kwin_crtenv unowned={0};
    struct regs r=frame(KENV_getenv,DATA,0,0,0);
    CHECK(!kwin_crtenv_call(&unowned,&proc,&crt,&r));
    CHECK(!kwin_crtenv_call(&state,&proc,NULL,&r));
    CHECK(!kwin_crtenv_enable(&unowned,vm));
    ++r.rip; CHECK(!kwin_crtenv_call(&state,&proc,&crt,&r)); --r.rip;
    r.cs=0x8; CHECK(!kwin_crtenv_call(&state,&proc,&crt,&r)); r.cs=0x23;
    r.rsp+=1; CHECK(!kwin_crtenv_call(&state,&proc,&crt,&r)); r.rsp-=1;
    r.rax|=UINT64_C(1)<<32; CHECK(!kwin_crtenv_call(&state,&proc,&crt,&r));
    CHECK(!kwin_crtenv_op(0x3ec) && !kwin_crtenv_op(0x3f7));
    CHECK(!resolve("api-ms-win-crt-environment-l1-1-0.dll","getenv",1));
    CHECK(!resolve("api-ms-win-crt-environment-l1-1-1.dll","getenv",0));
    CHECK(!resolve("api-ms-win-crt-environment-l1-1-0.dll","GetEnv",0));
    CHECK(!resolve("kernel32.dll","getenv",0));
    CHECK(resolve("API-MS-WIN-CRT-ENVIRONMENT-L1-1-0.DLL","getenv",0)==kwin_invoke_address(KENV_getenv));
    DENY(getenv,0); DENY(_wgetenv,HOLE); DENY(_putenv,APP+2*PG);
    crt.initial_locale=false; DENY(getenv,DATA); crt.initial_locale=true;
    for (u32 i=0;i<256;i++) {
        u8 out=0;
        CHECK(kcrt_encode1252(kcrt_decode1252((u8)i),&out) && out==i);
    }
}
static void env_lifecycle(void) {
    /* Mutate the guest-side PEB, source block and vectors. None can
     * redirect a supervisor copy or change the search authority. */
    put(proc.layout.params+0x80,&(u64){APP},8);
    wide(proc.layout.environment,"Y=bad");
    const u64 cell=CALL(__p__environ,0); CHECK(!ptr_at(cell));
    CHECK(!CALL(_initialize_wide_environment,0));
    const u64 original=CALL(_get_initial_wide_environment,0);
    CHECK(original && !ptr_at(cell));
    want_wide(ptr_at(original),"A=1");
    want_wide(ptr_at(original+8),"Empty=");
    want_wide(ptr_at(original+16),"MOZ_APP=Firefox");
    CHECK(!ptr_at(original+32));
    wide(A,"moz_app");
    const u64 w=CALL(_wgetenv,A);
    CHECK(w==ptr_at(original+16)+16);
    want_wide(w,"Firefox");
    CHECK(!CALL(_initialize_narrow_environment,0));
    const u64 vector=ptr_at(cell);
    CHECK(vector && !ptr_at(vector+32));
    ascii(A,"empty"); CHECK(CALL(getenv,A)!=0); matches(CALL(getenv,A),"",1);
    ascii(A,"symbol"); matches(CALL(getenv,A),"\x80\xe9",3);
    ascii(A,"missing"); CHECK(!CALL(getenv,A));
    ascii(A,""); CHECK(!CALL(getenv,A));
    ascii(A,"MOZ_APP"); matches(CALL(getenv,A),"Firefox",8);
    put(cell,&(u64){APP},8); put(vector,&(u64){APP},8);
    ascii(A,"moz_APP=Gecko=ok"); CHECK(!CALL(_putenv,A));
    CHECK(ptr_at(cell)==vector); matches(ptr_at(vector),"A=1",4);
    wide(A,"MOZ_APP"); want_wide(CALL(_wgetenv,A),"Gecko=ok");
    CHECK(w!=CALL(_wgetenv,A));
    CHECK(original==CALL(_get_initial_wide_environment,0)); want_wide(w,"Firefox");
    ascii(A,"Added=99"); CHECK(!CALL(_putenv,A));
    ascii(A,"added"); matches(CALL(getenv,A),"99",3);
    ascii(A,"a="); CHECK(!CALL(_putenv,A)); CHECK(!CALL(_putenv,A));
    ascii(A,"A"); CHECK(!CALL(getenv,A));
    ascii(A,"SYMBOL=\x99"); CHECK(!CALL(_putenv,A));
    wide(A,"symbol"); matches(CALL(_wgetenv,A),(u16[]){0x2122,0},4);
    ascii(A,"NOEQUALS"); CHECK(CALL(_putenv,A)==UINT32_MAX);
    CHECK(error_at(KWIN_CRT_ERRNO_BASE)==22);
    ascii(A,"=oops"); DENY(_putenv,A);
    ascii(TOP-2,"x"); CHECK(!CALL(getenv,TOP-2));
    put(TOP-1,"x",1); DENY(getenv,TOP-1);
}
static void modes(void) {
    CHECK(state.fmode==0x4000 && !state.app_type);
    CHECK(!CALL(_set_app_type,2) && state.app_type==2); DENY(_set_app_type,3);
    CHECK(!CALL(_set_fmode,0x8000) && state.fmode==0x8000);
    CHECK(!CALL(_set_fmode,0x10000) && state.fmode==0x10000); DENY(_set_fmode,0x50);
    u64 c=CALL(__p__commode,0); CHECK(!error_at(c)); put(c,&(int){1},4);
    CHECK(error_at(CALL(__p__commode,0))==1);
    now=1800000000; tz_offset_min=180;
    CHECK(CALL(_time64,A)==now-10800 && ptr_at(A)==now-10800);
    tz_offset_min=-240; CHECK(CALL(_time64,0)==now+14400);
    now=UINT64_MAX; CHECK(CALL(_time64,A)==UINT64_MAX && ptr_at(A)==UINT64_MAX);
    now=1; tz_offset_min=180; CHECK(CALL(_time64,0)==UINT64_MAX);
    now=32535215999ULL; tz_offset_min=0; CHECK(CALL(_time64,A)==now);
    ++now; CHECK(CALL(_time64,A)==UINT64_MAX);
    DENY(_time64,APP); DENY(rand_s,0); DENY(rand_s,APP);
    put(A,&(u32){0xabcdef},4);
    const u64 status=CALL(rand_s,A);
#ifdef KWIN_GUARD_DENY_RDRAND
    CHECK(status==12 && !error_at(A) && error_at(KWIN_CRT_ERRNO_BASE)==12);
#else
    CHECK(!status || (status==12 && !error_at(A)));
#endif
}
static void other(void) {
    setup(NULL,0);
    CHECK(!CALL(_initialize_narrow_environment,0));
    CHECK(!ptr_at(ptr_at(CALL(__p__environ,0))));
    ascii(A,"X=42"); CHECK(!CALL(_putenv,A)); wide(A,"x");
    want_wide(CALL(_wgetenv,A),"42");
    CHECK(!ptr_at(CALL(_get_initial_wide_environment,0)));
    ascii(A,"X="); CHECK(!CALL(_putenv,A));
    CHECK(!ptr_at(ptr_at(CALL(__p__environ,0))));
    for (u32 i=0;i<KWIN_STARTUP_MAX_ENV;i++) {
        char buf[32]; snprintf(buf,sizeof buf,"A%u=%u",i,i);
        ascii(A,buf); CHECK(!CALL(_putenv,A));
    }
    ascii(A,"Extra=blocked"); CHECK(CALL(_putenv,A)==UINT32_MAX);
    CHECK(error_at(KWIN_CRT_ERRNO_BASE)==12);
    ascii(A,"a127"); matches(CALL(getenv,A),"127",4);
    ascii(A,"A0="); CHECK(!CALL(_putenv,A));
    ascii(A,"Extra=allowed"); CHECK(!CALL(_putenv,A));
    ascii(A,"extra"); matches(CALL(getenv,A),"allowed",8);
    release();
    const char *wide_only[]={"X=\xf0\x9f\x8c\x8d"};
    setup(wide_only,1);
    CHECK(!CALL(_initialize_wide_environment,0));
    DENY(_initialize_narrow_environment,0);
    CHECK(!ptr_at(CALL(__p__environ,0)));
    wide(A,"X"); matches(CALL(_wgetenv,A),(u16[]){0xd83c,0xdf0d,0},6);
    release();
    setup(NULL,0);
    static u8 huge[32768];
    memset(huge,'a',sizeof huge);
    huge[0]='X'; huge[1]='='; huge[32766]=0;
    put(HUGE,huge,sizeof huge); CHECK(!CALL(_putenv,HUGE));
    huge[32766]='x'; huge[32767]=0;
    put(HUGE,huge,sizeof huge); CHECK(CALL(_putenv,HUGE)==UINT32_MAX);
    ascii(A,"X"); u64 value=CALL(getenv,A);
    matches(value+32763,"a",2); release();
}
int main(int argc,char **argv) {
    const char *env[]={"MOZ_APP=Firefox","Empty=","A=1","Symbol=\xe2\x82\xac\xc3\xa9"};
    setup(env,ARRAY_LEN(env)); guard(); env_lifecycle(); modes();
#ifdef KWIN_CRT_GRAPH
    CHECK(argc==2); graph(argv[1],resolve,kwin_crtenv_op,(u32[]){10,4,2,0,0});
    KWIN_CRTENV_APIS(CRT_SEEN)
#else
    (void)argv; CHECK(argc==1);
#endif
    release(); other();
    printf("CRT environment: %u checks, 12 exact services, no leaked VM resources\n",assertions);
}
