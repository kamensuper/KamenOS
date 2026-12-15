/* No guest code executes. Use the actual VM, service frame decoder and
 * authoritative primary/secondary-thread TEB helpers on inert user data. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kwin_crtargs.h"
#include "../dll/kwin_bytes.h"

#define CHECK(v) do { ++assertions; if (!(v)) {fprintf(stderr,"crtargs:%u: %s\n",__LINE__,#v);exit(1);} } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP-16*PG)
#define A (LOW+PG-7)
#define B (LOW+PG+17)
#define DATA (LOW+PG*2)
#define OTHER (LOW+PG*4)
#define WIDE (LOW+PG*6)
#define HUGE UINT64_C(0x10000000)
#define HOLE UINT64_C(0x80000000)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define RX (KWIN_VM_R|KWIN_VM_X)

static unsigned assertions,live;
static int fail_after=-1;
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
static _Alignas(4096) u64 root[512];
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void klog(const char *msg,...) { (void)msg; CHECK(false); }
void *kmalloc_try(size_t n) {
    if (!fail_after) return NULL;
    if (fail_after>0) --fail_after;
    void *p=malloc(n);
    CHECK(p);
    ++live;
    return p;
}
void kfree(void *p) { CHECK(p && live); --live; free(p); }

struct process {
    struct kwin_process p;
    struct kwin_crtstrings crt;
    struct kwin_crtargs args;
};
static struct process client;
static kwin_vm *vm;
static const char name[]="C:\\Program Files\\Mozilla Firefox\\firefox.exe";
static void setup(const char *const *args,u32 count) {
    vm=kwin_vm_create();
    CHECK(vm && kwin_vm_map(vm,APP,PG,KWIN_VM_R,"MZ",2));
    CHECK(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    CHECK(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    CHECK(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    CHECK(kwin_vm_map(vm,HUGE,KWIN_CRT_SCAN_BYTES+PG,RW,NULL,0));
    const struct kwin_startup_module mod={name,APP,2*PG,PG};
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,.stack_limit=LOW,.stack_top=TOP,
        .pid=9001,.tid=9901,.image_path=name,.directory="C:\\Mozilla",
        .args=args,.arg_count=count,.modules=&mod,.module_count=1
    };
    CHECK(kwin_process_map(&client.p,vm,&req));
    CHECK(!kwin_crtargs_enable(&client.args,vm));
    CHECK(kwin_invoke_map(vm) && kwin_crtstrings_enable(&client.crt,vm));
    fail_after=0; CHECK(!kwin_crtargs_enable(&client.args,vm)); fail_after=-1;
    CHECK(!client.args.owner);
    CHECK(kwin_crtargs_enable(&client.args,vm));
    CHECK(!kwin_crtargs_enable(&client.args,vm));
    CHECK(kwin_vm_check(vm,KWIN_CRTARG_BASE,KWIN_CRTARG_BYTES,RW));
    CHECK(!kwin_vm_check(vm,KWIN_CRTARG_BASE,1,KWIN_VM_X));
    CHECK(kwin_vm_seal(vm) && kwin_process_ready(&client.p));
    CHECK(kwin_process_write_error(&client.p,0xdeadbeef));
    CHECK(kwin_crtstrings_error(&client.crt,&client.p,73));
}
static void release(void) {
    u32 e;
    CHECK(kwin_process_read_error(&client.p,&e) && e==0xdeadbeef);
    kwin_process_release(&client.p);
    kwin_vm_destroy(vm);
    client=(struct process){0}; vm=NULL;
    CHECK(!live);
}
static struct regs frame(u32 op,u64 a,u64 b,u64 c,u64 d) {
    return (struct regs){.rax=op,.rcx=a,.rdx=b,.r8=c,.r9=d,
                         .rip=kwin_invoke_address(op)+7,.cs=0x23,.rsp=TOP-40};
}
static bool service(struct regs *r) {
    return kwin_crtargs_call(&client.args,&client.p,&client.crt,r);
}
static u64 run(u32 op,u64 a,u64 b,u64 c,u64 d) {
    struct regs r=frame(op,a,b,c,d);
    CHECK(service(&r));
    CHECK(r.rcx==a && r.rdx==b && r.r8==c && r.r9==d &&
          r.rsp==TOP-40 && r.rip==kwin_invoke_address(op)+7);
    return r.rax;
}
static void denied(u32 op,u64 a,u64 b,u64 c,u64 d) {
    struct regs r=frame(op,a,b,c,d); CHECK(!service(&r));
}
#define CALL(name,a,b,c,d) run(KARG_##name,a,b,c,d)
#define DENY(name,a,b,c,d) denied(KARG_##name,a,b,c,d)
static void put(u64 at,const void *ptr,u32 n) { CHECK(kwin_vm_write(vm,at,ptr,n)); }
static void matches(u64 at,const void *expected,u32 n) {
    u8 data[2048];
    CHECK(n<=sizeof data && kwin_vm_read(vm,data,at,n));
    CHECK(!memcmp(data,expected,n));
}
static u64 ptr_at(u64 at) { u64 v; CHECK(kwin_vm_read(vm,&v,at,8)); return v; }
static i32 error_at(u64 at) { i32 v; CHECK(kwin_vm_read(vm,&v,at,4)); return v; }
static void ascii(u64 at,const char *s) { put(at,s,(u32)strlen(s)+1); }
static void wide(u64 at,const char *s) {
    u16 bytes[1024]={0};
    CHECK(strlen(s)<ARRAY_LEN(bytes));
    for (u32 j=0;s[j];j++) bytes[j]=(u8)s[j];
    put(at,bytes,(u32)(2*(strlen(s)+1)));
}
static void want_wide(u64 at,const char *s) {
    u16 bytes[1024]={0};
    CHECK(strlen(s)<ARRAY_LEN(bytes));
    for (u32 j=0;s[j];j++) bytes[j]=(u8)s[j];
    matches(at,bytes,(u32)(2*(strlen(s)+1)));
}
static void gates(void) {
    struct kwin_crtargs s={0};
    struct kwin_crtstrings crt={0};
    CHECK(!kwin_crtargs_enable(&s,vm));
    struct regs r=frame(KARG__getpid,0,0,0,0);
    CHECK(!kwin_crtargs_call(&s,&client.p,&client.crt,&r));
    CHECK(!kwin_crtargs_call(&client.args,&client.p,&crt,&r));
    ++r.rip; CHECK(!service(&r)); --r.rip;
    r.cs=0x8; CHECK(!service(&r)); r.cs=0x23;
    r.rsp+=1; CHECK(!service(&r)); r.rsp-=1;
    r.rax|=UINT64_C(1)<<32; CHECK(!service(&r));
    CHECK(!kwin_crtargs_op(0x3e1) && !kwin_crtargs_op(0x3ed));
    denied(0x3e1,0,0,0,0); denied(0x3ed,0,0,0,0);
    client.crt.initial_locale=false;
    DENY(atoi,DATA,0,0,0);
    client.crt.initial_locale=true;
    kwin_vm *v=kwin_vm_create();
    CHECK(v && kwin_vm_map(v,KWIN_THUNK_VA,KWIN_THUNK_BYTES,RX,NULL,0));
    CHECK(!kwin_crtargs_enable(&s,v)); kwin_vm_destroy(v);
    v=kwin_vm_create(); CHECK(v && kwin_invoke_map(v));
    CHECK(kwin_vm_map(v,KWIN_CRTARG_BASE+25*PG,PG,RW,NULL,0));
    CHECK(!kwin_crtargs_enable(&s,v)); kwin_vm_destroy(v);
#define CONVERT "API-MS-WIN-CRT-CONVERT-L1-1-0.dll"
#define RUNTIME "api-ms-win-crt-runtime-l1-1-0.dll"
#define VALID(sym,id,argc,provider) \
    CHECK(kwin_crtargs_op(id)); \
    CHECK(kwin_crtargs_import(&client.args,provider,#sym,0)==kwin_invoke_address(id)); \
    CHECK(!kwin_crtargs_import(&client.args,provider,#sym,1)); \
    CHECK(!kwin_crtargs_import(&client.args,"kernel32.dll",#sym,0)); \
    CHECK(!kwin_crtargs_import(&client.args,provider,NULL,0));
    KWIN_CRTARG_APIS(VALID)
#undef VALID
    CHECK(!kwin_crtargs_import(&client.args,RUNTIME,"_GetPid",0));
    CHECK(!kwin_crtargs_import(&client.args,CONVERT,"_getpid",0));
    CHECK(!kwin_crtargs_import(&client.args,"api-ms-win-crt-convert-l1-1-1.dll","atoi",0));
    CHECK(!kwin_crtargs_import(&client.args,RUNTIME,"_set_new_handler",0));
#undef RUNTIME
#undef CONVERT
}
static void check_args(const char *const *args,u32 count,bool wildcard) {
    const u64 argc_cell=CALL(__p___argc,0,0,0,0);
    const u64 argv_cell=CALL(__p___wargv,0,0,0,0);
    CHECK(kwin_vm_check(vm,argc_cell,4,RW) && kwin_vm_check(vm,argv_cell,8,RW));
    CHECK(!error_at(argc_cell) && !ptr_at(argv_cell));
    CHECK(CALL(_getpid,0,0,0,0)==9001);
    /* User PEB/TEB and public command-line edits are never authority. */
    put(client.p.layout.params+0x78,&(u64){HOLE},8);
    put(client.p.layout.teb+0x40,&(u64){76},8);
    put(client.p.layout.command_line,&(u16){0},2);
    CHECK(CALL(_getpid,0,0,0,0)==9001);
    CHECK(!CALL(_configure_wide_argv,0,0,0,0));
    CHECK(!client.args.configured && !error_at(argc_cell) && !ptr_at(argv_cell));
    DENY(_configure_narrow_argv,3,0,0,0);
    if (wildcard) {
        DENY(_configure_wide_argv,2,0,0,0);
        DENY(_configure_narrow_argv,2,0,0,0);
        CHECK(!client.args.configured && !error_at(argc_cell) && !ptr_at(argv_cell));
    }
    CHECK(!CALL(_configure_narrow_argv,wildcard?1:2,0,0,0));
    CHECK(client.args.configured==1 && !ptr_at(argv_cell));
    CHECK(error_at(argc_cell)==(i32)count+1);
    CHECK(!CALL(_configure_wide_argv,1,0,0,0));
    CHECK(client.args.configured==3 && error_at(argc_cell)==(i32)count+1);
    const u64 wide_vec=ptr_at(argv_cell),narrow_vec=ptr_at(KWIN_CRTARG_BASE+8);
    CHECK(wide_vec && narrow_vec && wide_vec!=narrow_vec);
    CHECK(!ptr_at(wide_vec+8u*(count+1)) && !ptr_at(narrow_vec+8u*(count+1)));
    for (u32 j=0;j<=count;j++) {
        const char *want=j?args[j-1]:name;
        want_wide(ptr_at(wide_vec+8u*j),want);
        matches(ptr_at(narrow_vec+8u*j),want,(u32)strlen(want)+1u);
    }
    /* Restore the canonical projection rather than following a rewritten
     * argument pointer, and reject malformed trusted input before writes. */
    put(argv_cell,&(u64){HOLE},8);
    put(wide_vec,&(u64){HOLE},8);
    CHECK(!CALL(_configure_wide_argv,1,0,0,0));
    CHECK(ptr_at(argv_cell)==wide_vec);
    want_wide(ptr_at(wide_vec),name);
    const u64 off=client.p.layout.command_line-client.p.layout.teb;
    client.p.snapshot[off]='?';
    DENY(_configure_wide_argv,1,0,0,0);
    want_wide(ptr_at(wide_vec),name);
    client.p.snapshot[off]='"';
    CHECK(error_at(KWIN_CRT_ERRNO_BASE)==73);
}

static void conversions(void) {
    const u64 e=KWIN_CRT_ERRNO_BASE;
    CHECK(error_at(e)==73);
    ascii(DATA," \n\t-2147483648z");
    CHECK((i32)CALL(strtol,DATA,A,0,0)==INT32_MIN && ptr_at(A)==DATA+14);
    CHECK((i32)CALL(atoi,DATA,0,0,0)==INT32_MIN && error_at(e)==73);
    ascii(DATA," \t+0XfF!"); CHECK(CALL(strtol,DATA,A,0,0)==255 && ptr_at(A)==DATA+7);
    ascii(DATA,"09"); CHECK(!CALL(strtol,DATA,A,0,0) && ptr_at(A)==DATA+1);
    ascii(DATA,"  -?"); CHECK(!CALL(strtol,DATA,A,10,0) && ptr_at(A)==DATA);
    ascii(DATA,"+"); CHECK(!CALL(_strtoui64,DATA,A,10,0) && ptr_at(A)==DATA);
    ascii(DATA,"0"); CHECK(!CALL(strtol,DATA,A,0,0) && ptr_at(A)==DATA+1);
    ascii(DATA,"0x"); DENY(strtol,DATA,A,0,0);
    ascii(DATA,"zz!"); CHECK(CALL(strtol,DATA,A,36,0)==1295 && ptr_at(A)==DATA+2);
    ascii(DATA,"-1"); CHECK(CALL(_strtoui64,DATA,A,10,0)==UINT64_MAX);
    ascii(DATA,"18446744073709551615!");
    CHECK(CALL(_strtoui64,DATA,A,10,0)==UINT64_MAX && ptr_at(A)==DATA+20);
    CHECK(error_at(e)==73);
    ascii(DATA,"18446744073709551616000!");
    CHECK(CALL(_strtoui64,DATA,A,10,0)==UINT64_MAX && ptr_at(A)==DATA+23);
    CHECK(error_at(e)==34);
    CHECK(kwin_crtstrings_error(&client.crt,&client.p,89));
    wide(LOW+PG-7," +0xff!");
    CHECK(CALL(wcstoul,LOW+PG-7,B,0,0)==255 && ptr_at(B)==LOW+PG-7+12);
    wide(WIDE,"-1"); CHECK(CALL(wcstoul,WIDE,A,0,0)==UINT32_MAX && ptr_at(A)==WIDE+4);
    wide(WIDE,"4294967295"); CHECK(CALL(wcstoul,WIDE,A,10,0)==UINT32_MAX && error_at(e)==89);
    wide(WIDE,"4294967296"); CHECK(CALL(wcstoul,WIDE,A,10,0)==UINT32_MAX && error_at(e)==34);
    ascii(DATA,"-99999999999999999999");
    CHECK((i32)CALL(atol,DATA,0,0,0)==INT32_MIN && error_at(e)==34);
    ascii(DATA,"2147483648");
    CHECK(CALL(atoi,DATA,0,0,0)==INT32_MAX && error_at(e)==34);
    ascii(DATA,"+015"); CHECK(CALL(atol,DATA,0,0,0)==15);
    CHECK(CALL(strtol,DATA,0,0,0)==13);
    ascii(TOP-2,"4"); CHECK(CALL(atoi,TOP-2,0,0,0)==4);
    put(TOP-1,"4",1); DENY(atoi,TOP-1,0,0,0);
    put(TOP-1,"?",1); CHECK(!CALL(strtol,TOP-1,A,10,0) && ptr_at(A)==TOP-1);
    DENY(strtol,DATA,A,1,0); DENY(strtol,DATA,A,37,0);
    DENY(strtol,DATA,APP,10,0); DENY(strtol,HOLE,A,10,0);
    DENY(wcstoul,UINT64_MAX,A,0,0); DENY(atol,0,0,0,0);
    put(WIDE,(u16[]){0x0661,0},4); DENY(wcstoul,WIDE,A,10,0);
    CHECK(!CALL(_ltoa_s,UINT64_C(0x1234567880000000),DATA,12,10));
    matches(DATA,"-2147483648",12);
    CHECK(!CALL(_ltoa_s,UINT32_MAX,DATA,9,16)); matches(DATA,"ffffffff",9);
    CHECK(!CALL(_ltoa_s,UINT32_MAX,DATA,33,2)); matches(DATA,"11111111111111111111111111111111",33);
    DENY(_ltoa_s,UINT32_MAX,DATA,32,2); DENY(_ltoa_s,7,APP,8,2);
    DENY(_ltoa_s,7,DATA,8,37); DENY(_ltoa_s,7,DATA,0,10);
    u32 seed=531;
    for (u32 radix=2;radix<=36;radix++) {
        for (u32 i=0;i<31;i++) {
            seed=1664525u*seed+1013904223u;
            CHECK(!CALL(_ltoa_s,seed,DATA,34,radix));
            char text[34]; CHECK(kwin_vm_read(vm,text,DATA,sizeof text));
            CHECK(memchr(text,0,sizeof text));
            char *end=NULL;
            if (radix==10) {
                CHECK(strtol(text,&end,10)==(i32)seed && end && !*end);
                CHECK(CALL(strtol,DATA,A,radix,0)==seed);
            } else {
                CHECK(strtoul(text,&end,(int)radix)==seed && end && !*end);
                CHECK(CALL(_strtoui64,DATA,A,radix,0)==seed);
            }
            CHECK(ptr_at(A)==DATA+strlen(text));
        }
    }
    u8 ones[4096]; memset(ones,'1',sizeof ones);
    for (u32 i=0;i<KWIN_CRT_SCAN_BYTES;i+=4096) put(HUGE+i,ones,4096);
    DENY(strtol,HUGE,A,10,0);
    put(HUGE+KWIN_CRT_SCAN_BYTES-1,"",1);
    CHECK(CALL(strtol,HUGE,A,10,0)==INT32_MAX);
    CHECK(ptr_at(A)==HUGE+KWIN_CRT_SCAN_BYTES-1);
}
static void cases(void) {
    setup(NULL,0); check_args(NULL,0,false); release();
    const char *args[]={""," \t","a b","a\"b","path\\","path\\\\","\\\"","\\\\\"","*","?"};
    setup(args,ARRAY_LEN(args)); check_args(args,ARRAY_LEN(args),true); release();
    static char values[KWIN_STARTUP_MAX_ARGS][65];
    const char *random[KWIN_STARTUP_MAX_ARGS];
    u32 seed=42;
    for (u32 j=0;j<KWIN_STARTUP_MAX_ARGS;j++) {
        random[j]=values[j];
        const char alphabet[]="abCD# \t\"\\\\^/5";
        for (u32 k=0;k<j%65;k++) {
            seed=1664525u*seed+1013904223u;
            values[j][k]=alphabet[(seed>>8)%(sizeof alphabet-1u)];
        }
    }
    setup(random,ARRAY_LEN(random)); check_args(random,ARRAY_LEN(random),false); release();
    const char *wide_only[]={"\xf0\x9f\x8c\x8d"};
    setup(wide_only,1);
    DENY(_configure_narrow_argv,1,0,0,0);
    CHECK(!client.args.configured && !error_at(CALL(__p___argc,0,0,0,0)));
    CHECK(!CALL(_configure_wide_argv,1,0,0,0));
    matches(ptr_at(ptr_at(CALL(__p___wargv,0,0,0,0))+8),(u16[]){0xd83c,0xdf0d,0},6);
    release();
    const char *ansi[]={"\xc3\xa9\xe2\x82\xac"};
    setup(ansi,1);
    CHECK(!CALL(_configure_narrow_argv,1,0,0,0));
    matches(ptr_at(ptr_at(KWIN_CRTARG_BASE+8)+8),(u8[]){0xe9,0x80,0},3);
    release();
}

#ifdef KWIN_CRT_GRAPH
#ifndef KWIN_HAVE_LINK_INSPECT
static uint64_t reject(void *ctx,const char *dll,const char *symbol,uint16_t ord) {
    (void)ctx; (void)dll; (void)symbol; (void)ord;
    return 0;
}
#endif
/* Audit using the original hashes and the launcher's PE inspector. Do not
 * publish a single IAT entry, map a PE, or execute a guest instruction. */
static struct kwin_link_workspace work;
static bool seen[0x400];
static void graph(const char *dir) {
    static const char *names[]={"firefox.exe","mozglue.dll","msvcp140.dll",
                                "vcruntime140.dll","vcruntime140_1.dll"};
    static const u32 counts[]={5,6,1,1,0};
    for (u32 j=0;j<ARRAY_LEN(names);j++) {
        char path[2048];
        int n=snprintf(path,sizeof path,"%s/%s",dir,names[j]);
        CHECK(n>0 && (size_t)n<sizeof path);
        FILE *f=fopen(path,"rb"); CHECK(f && !fseek(f,0,SEEK_END));
        long len=ftell(f); CHECK(len>0 && len<KWIN_PE_MAX_BYTES && !fseek(f,0,SEEK_SET));
        size_t bytes=(size_t)len;
        u8 *raw=malloc(bytes); CHECK(raw && fread(raw,1,bytes,f)==bytes && !fclose(f));
        struct kwin_pe_plan p;
        CHECK(!kwin_pe_parse(raw,bytes,&p));
        u8 *img=malloc(p.image_size); CHECK(img);
        CHECK(!kwin_pe_stage(raw,bytes,&p,p.image_base,img,p.image_size));
        free(raw);
        u8 *saved=malloc(p.iat_size); CHECK(saved); memcpy(saved,img+p.iat_rva,p.iat_size);
#ifdef KWIN_HAVE_LINK_INSPECT
        CHECK(kwin_link_inspect(&p,img,p.image_size,&work)==KWIN_LINK_OK);
#else
        CHECK(kwin_link_bind(&p,img,p.image_size,reject,NULL,&work)==KWIN_LINK_UNRESOLVED);
#endif
        u32 found=0,k=0;
        for (u32 i=0;i<work.table_count;i++) {
            const struct kwin_link_table *t=&work.tables[i];
            char dll[KWIN_LINK_MAX_DLL];
            CHECK(kdbasename((const char *)img+t->dll,t->dll_bytes,dll));
            for (u32 b=0;b+8<t->bytes;b+=8) {
                CHECK(k<work.slot_count);
                const struct kwin_link_slot *slot=&work.slots[k++];
                const char *symbol=slot->name_bytes?(const char *)img+slot->name_rva+2:NULL;
                const u16 ord=symbol?0:(u16)slot->name_rva;
                const u64 target=kwin_crtargs_import(&client.args,dll,symbol,ord);
                if (!target) continue;
                CHECK(!kwin_crtstrings_import(&client.crt,dll,symbol,ord));
                ++found;
                CHECK(target>=KWIN_THUNK_VA && target<KWIN_THUNK_VA+KWIN_THUNK_BYTES);
                CHECK((target-KWIN_THUNK_VA)%KWIN_THUNK_LEN==0);
                CHECK(kwin_vm_check(vm,target,KWIN_THUNK_LEN,RX));
                CHECK(!kwin_vm_check(vm,target,KWIN_THUNK_LEN,KWIN_VM_W));
                u32 op=(u32)((target-KWIN_THUNK_VA)/KWIN_THUNK_LEN)+KWIN_OP_LOW;
                CHECK(kwin_crtargs_op(op));
                seen[op]=true;
            }
        }
        printf("%s: %u CRT-args/conversion service slots of %u; IAT untouched\n",names[j],found,k);
        CHECK(k==work.slot_count && found==counts[j]);
        CHECK(!memcmp(saved,img+p.iat_rva,p.iat_size));
        free(saved); free(img);
    }
#define CRT_SEEN(symbol,id,argc,provider) CHECK(seen[id]);
    KWIN_CRTARG_APIS(CRT_SEEN)
#undef CRT_SEEN
}
#endif
int main(int argc,char **argv) {
    kwin_vm_test_cr3=(u64)(uintptr_t)root;
    const char *args[]={"--headless","-profile","C:\\KamenOS\\Firefox Profile\\"};
    setup(args,ARRAY_LEN(args));
    gates(); check_args(args,ARRAY_LEN(args),false); conversions();
#ifdef KWIN_CRT_GRAPH
    CHECK(argc==2); graph(argv[1]);
#else
    (void)argv; CHECK(argc==1);
#endif
    release(); cases();
    printf("CRT args: %u checks, 11 exact services, no leaked VM resources\n",assertions);
}
