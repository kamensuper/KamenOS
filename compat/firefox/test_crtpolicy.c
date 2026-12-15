#ifndef KWIN_CRT_GRAPH
#error Requires the authenticated five-file input directory.
#endif
#include "kwin_crtpolicy.h"
#include "kwin_crtcwd.h"
#include "kwin_ff_manifest.h"
#include "test_crt_shared.h"
#define F1 (APP+PG+16)
#define F2 (APP+PG+48)
#define RA (APP+PG+112)
#define CAP (KWIN_HEAP_BYTES-65536u)
static struct kwin_crtpath path;
static struct kwin_crtpolicy state;
static struct kwin_crtinit init;
static u64 deny;
static bool approved(void *ctx,const kwin_vm *owner,u64 dest) {
    CHECK(ctx==&state && owner==vm);
    return dest!=deny && (dest==F1 || dest==F2);
}
static struct kwin_ff_identity ids;
static struct kwin_ff_handles handles;
static u8 *assets[KFI_MAX];
#define CELL KWIN_CRT_ERRNO_BASE
static void setup(const char *dir) {
    begin(NULL,0);
    for (u32 j=0;j<KFI_MAX;j++) {
        char file[2048];
        const struct kfi_asset *a=kfi_assets+j;
        int n=snprintf(file,sizeof file,"%s/%s",dir,a->name);
        CHECK(n>0 && (size_t)n<sizeof file);
        FILE *f=fopen(file,"rb");
        assets[j]=malloc(a->bytes+1);
        CHECK(f && assets[j] && fread(assets[j],1,a->bytes+1,f)==a->bytes && feof(f) && !fclose(f));
        CHECK(kwin_ff_identity_add(&ids,j,a->name,assets[j],a->bytes,a->sha256));
    }
    CHECK(kwin_ff_handles_enable(&handles,vm) && kwin_ff_identity_enable(&ids,&handles));
    CHECK(kwin_crtpath_enable(&path,vm) && kwin_crtinit_enable(&init,vm));
    CHECK(kwin_crtpolicy_enable(&state,vm,&init,&crt,&path,&ids));
    CHECK(!kwin_crtpolicy_enable(&state,vm,&init,&crt,&path,&ids));
    seal();
}
static u64 resolve(const char *dll,const char *sym,u16 ord) {
    return kwin_crtpolicy_import(&state,dll,sym,ord);
}
static struct regs go(u64 sp,u32 op,u64 a,u64 b,bool expected) {
    struct regs r=frame(op,a,b,0,0);
    r.rsp=sp; put(sp,&(u64){RA},8);
    CHECK(kwin_crtpolicy_call(&state,&proc,memory,&r)==expected);
    return r;
}
#define CALL(op,a,b) go(TOP-40,op,a,b,true)
#define DENY(op,a,b) go(TOP-40,op,a,b,false)
#define INSIDE(op,a,b) go(TOP-152,op,a,b,true)
#define SET KPOLICY__set_new_handler
#define CLEAR() CHECK(kwin_crtstrings_error(&crt,&proc,73))
static struct regs resume(struct regs r,u32 result,bool expected) {
    CHECK(kwin_crtinit_pending(&init) && ptr_at(r.rsp)==KWIN_CRTINIT_RETURN);
    r.rip=KWIN_CRTINIT_RETURN+10; r.rsp+=8;
    r.r10=result; r.rax=KINIT_RETURN;
    r.rcx=1; r.rdx=2; r.r8=3; r.r9=4;
    CHECK(kwin_crtinit_call(&init,&proc,&r)==expected); return r;
}
static void registration(void) {
    const char *dll="api-ms-win-crt-runtime-l1-1-0.dll";
    CHECK(resolve(dll,"_set_new_handler",0)==kwin_invoke_address(SET));
    CHECK(!resolve(dll,"_set_new_handler",1) && !resolve(dll,"_SET_NEW_HANDLER",0));
    CHECK(!resolve("api-ms-win-crt-heap-l1-1-0.dll","_set_new_handler",0));
    DENY(SET,F1,0);
    CHECK(kwin_crtinit_guard(&init,&state,approved));
    CHECK(!CALL(KCRT__callnewh,5000,0).rax);
    CHECK(!CALL(SET,F1,0).rax);
    CHECK(CALL(SET,F2,0).rax==F1);
    DENY(SET,RA,0); DENY(SET,DATA,0);
    CHECK(CALL(SET,0,0).rax==F2);
    CHECK(!CALL(SET,F1,0).rax);
    struct regs r=CALL(KCRT__callnewh,0,0);
    CHECK(r.rip==F1 && r.rcx==0);
    struct regs child=INSIDE(KCRT__callnewh,400,0);
    CHECK(child.rip==F1 && child.rcx==400);
    CHECK(!resume(child,0,true).rax && kwin_crtinit_pending(&init));
    CHECK(resume(r,UINT32_MAX,true).rax==1 && !kwin_crtinit_pending(&init));
    deny=F1; DENY(KCRT__callnewh,16,0); deny=0;
    CHECK(!kwin_crtinit_pending(&init));
    CHECK(!CALL(KCRT_malloc,KWIN_HEAP_BYTES,0).rax && error_at(CELL)==12); /* old-mode */
    CHECK(!CALL(KCRT__set_new_mode,1,0).rax && !kwin_crtinit_pending(&init));
    CLEAR();
    CHECK(!CALL(KCRT_calloc,UINT64_MAX,2).rax && error_at(CELL)==12);
    CHECK(!kwin_crtinit_pending(&init)); CLEAR();
}
static u64 full(void) {
    const u64 block=CALL(KCRT_malloc,CAP,0).rax;
    CHECK(block && !kwin_crtinit_pending(&init)); return block;
}
static void recovered(void) {
    u64 block=full();
    struct regs r=CALL(KCRT_calloc,7,5);
    CHECK(r.rip==F1 && r.rcx==35 && error_at(CELL)==73);
    CHECK(!INSIDE(KCRT_free,block,0).rax);
    r=resume(r,1,true);
    CHECK(r.rax && r.rcx==7 && r.rdx==5 && r.rip==kwin_invoke_address(KCRT_calloc)+7);
    CHECK(r.rsp==TOP-40 && error_at(CELL)==73 && !kwin_crtinit_pending(&init));
    matches(r.rax,(u8[35]){0},35); CHECK(!CALL(KCRT_free,r.rax,0).rax);
    block=full();
    wide(A,"before");
    r=CALL(KCRT__wcsdup,A,0);
    CHECK(r.rip==F1 && r.rcx==14);
    wide(A,"changed");
    CHECK(!INSIDE(KCRT_free,block,0).rax);
    r=resume(r,1,true); CHECK(r.rax && r.rcx==A); want_wide(r.rax,"changed");
    CHECK(!CALL(KCRT_free,r.rax,0).rax);
    block=full();
    r=CALL(KPATH__wgetcwd,0,64);
    CHECK(r.rip==F1 && r.rcx==128);
    CHECK(!INSIDE(KCRT_free,block,0).rax);
    r=resume(r,1,true); CHECK(r.rax && !r.rcx && r.rdx==64); want_wide(r.rax,"C:\\Mozilla");
    CHECK(!CALL(KCRT_free,r.rax,0).rax);
    block=full();
    r=CALL(KCRT_realloc,block,KWIN_HEAP_BYTES);
    CHECK(r.rip==F1 && r.rcx==KWIN_HEAP_BYTES && error_at(CELL)==73);
    CHECK(INSIDE(SET,F2,0).rax==F1);
    r=resume(r,1,true); CHECK(r.rip==F2 && r.rcx==KWIN_HEAP_BYTES);
    r=resume(r,0,true); CHECK(!r.rax && error_at(CELL)==12 && r.rcx==block);
    CHECK(!CALL(KCRT_free,block,0).rax); CLEAR();
    r=CALL(KCRT_malloc,KWIN_HEAP_BYTES,0);
    CHECK(r.rip==F2 && INSIDE(SET,0,0).rax==F2);
    r=resume(r,1,true);
    CHECK(!r.rax && error_at(CELL)==12 && !kwin_crtinit_pending(&init));
}
static void bounded(void) {
    CHECK(!CALL(SET,F1,0).rax);
    struct regs r=CALL(KCRT_malloc,KWIN_HEAP_BYTES,0);
    for (u32 j=1;j<=KWIN_CRT_RETRIES;j++) {
        CHECK(r.rip==F1 && r.rcx==KWIN_HEAP_BYTES);
        r=resume(r,1,j<KWIN_CRT_RETRIES);
    }
    CHECK(!kwin_crtinit_pending(&init));
}
int main(int argc,char **argv) {
    CHECK(argc==2); setup(argv[1]);
    registration(); recovered(); bounded();
    graph(argv[1],resolve,kwin_crtpolicy_op,(u32[]){0,0,1,0,0});
    KWIN_CRTPOLICY_APIS(CRT_SEEN)
    kwin_crtpolicy_release(&state); kwin_crtinit_release(&init); kwin_crtpath_release(&path);
    kwin_ff_handles_release(&handles);
    for (u32 j=0;j<KFI_MAX;j++) free(assets[j]);
    finish();
    printf("CRT policy: %u checks, real guest heap exhaustion and retries, no leaked VM resources\n",assertions);
}
