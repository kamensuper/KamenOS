#ifndef KWIN_CRT_GRAPH
#error Requires the authenticated five-file input directory.
#endif
#include "kwin_crtpath.h"
#include "kwin_crtcwd.h"
#include "kwin_ff_manifest.h"
#include "test_crt_shared.h"
static struct kwin_crtpath state;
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
    CHECK(kwin_crtpath_enable(&state,vm) && !kwin_crtpath_enable(&state,vm));
    seal();
}
static u64 resolve(const char *dll,const char *sym,u16 ord) {
    return kwin_crtpath_import(&state,dll,sym,ord);
}
static u64 go(u32 op,u64 a,u64 b,u64 c,bool expected) {
    struct regs r=frame(op,a,b,c,0);
    CHECK(kwin_crtpath_call(&state,&proc,memory,&crt,&ids,&r)==expected);
    CHECK(r.rcx==a && r.rdx==b && r.r8==c && r.rsp==TOP-40);
    return r.rax;
}
#define CALL(symbol,a,b,c) go(KPATH_##symbol,a,b,c,true)
#define DENY(symbol,a,b,c) go(KPATH_##symbol,a,b,c,false)
static void release_ptr(u64 ptr) {
    struct regs r=frame(KCRT_free,ptr,0,0,0);
    CHECK(kwin_crtstrings_call(&crt,&proc,memory,&r));
}
static void check(const char *src,const char *want) {
    wide(A,src);
    CHECK(CALL(_wfullpath,DATA,A,261)==DATA); want_wide(DATA,want);
    u64 p=CALL(_wfullpath,0,A,0);
    CHECK(p>=KWIN_HEAP_VA && p<KWIN_HEAP_VA+KWIN_HEAP_BYTES);
    want_wide(p,want); release_ptr(p);
    CHECK(CALL(_wfullpath,A,A,261)==A); want_wide(A,want);
}
static void paths(void) {
    const char *dll="api-ms-win-crt-filesystem-l1-1-0.dll";
    CHECK(resolve(dll,"_wfullpath",0)==kwin_invoke_address(KPATH__wfullpath));
    CHECK(!resolve(dll,"_wfullpath",1) && !resolve(dll,"_wgetcwd",0));
    CHECK(!resolve("kernel32.dll","_wfullpath",0));
    u16 cwd[261]; u32 n=0;
    CHECK(kwin_crt_cwd(&proc,cwd,&n) && n==10 && !cwd[10]);
    wide(proc.layout.directory,"X:\\fake");
    CHECK(CALL(_wgetcwd,DATA,11,0)==DATA);
    want_wide(DATA,"C:\\Mozilla");
    CHECK(!CALL(_wgetcwd,DATA,10,0) && error_at(CELL)==34);
    u64 p=CALL(_wgetcwd,0,1,0); CHECK(p); want_wide(p,"C:\\Mozilla"); release_ptr(p);
    CHECK(!CALL(_wgetcwd,0,0x7fffffff,0) && error_at(CELL)==12);
    DENY(_wgetcwd,0,0,0); DENY(_wgetcwd,TOP-40,260,0);
    DENY(_wfullpath,DATA,HOLE,260); DENY(_wfullpath,APP,0,260);
    CHECK(CALL(_wfullpath,DATA,0,260)==DATA); want_wide(DATA,"C:\\Mozilla");
    check(".","C:\\Mozilla"); check("","C:\\Mozilla");
    check("..","C:\\"); check("/","C:\\");
    check("a/b/../file.js","C:\\Mozilla\\a\\file.js");
    check("..\\Windows\\System32\\","C:\\Windows\\System32\\");
    check("C:/Mozilla//folder/./mozglue.dll","C:\\Mozilla\\folder\\mozglue.dll");
    check("a/b/../..","C:\\Mozilla");
    const char *bad[]={"../../outside","C:relative","D:\\Else","\\\\server\\x","C:\\x:data","bad*","abc."};
    for (u32 j=0;j<ARRAY_LEN(bad);j++) {
        wide(A,bad[j]); wide(DATA,"preserved");
        CHECK(!CALL(_wfullpath,DATA,A,260)); want_wide(DATA,"preserved");
    }
    u16 words[262]; for (u32 i=0;i<ARRAY_LEN(words);i++) words[i]='A';
    put(A,words,sizeof words);
    CHECK(!CALL(_wfullpath,DATA,A,260) && error_at(CELL)==34);
    put(A,(u16[]){0x03b1,0x03b2,0},6);
    CHECK(CALL(_wfullpath,DATA,A,260)==DATA);
    matches(DATA+22,(u16[]){0x03b1,0x03b2,0},6);
}
static void readonly(void) {
    wide(A,"."); CHECK(!CALL(_wchdir,A,0,0));
    wide(A,"C:\\MOZILLA"); CHECK(!CALL(_wchdir,A,0,0));
    wide(A,".."); CHECK(CALL(_wchdir,A,0,0)==UINT32_MAX && error_at(CELL)==13);
    wide(A,"not-there"); CHECK(CALL(_wchdir,A,0,0)==UINT32_MAX && error_at(CELL)==2);
    CHECK(CALL(_wremove,A,0,0)==UINT32_MAX && error_at(CELL)==2);
    wide(A,"C:\\Mozilla"); CHECK(CALL(_wrmdir,A,0,0)==UINT32_MAX && error_at(CELL)==41);
    wide(OTHER,"other.exe");
    for (u32 j=0;j<KFI_MAX;j++) {
        wide(A,kfi_assets[j].name);
        CHECK(CALL(_wremove,A,0,0)==UINT32_MAX && error_at(CELL)==13);
        CHECK(CALL(_wrename,A,OTHER,0)==UINT32_MAX && error_at(CELL)==13);
        CHECK(ids.source[j]==assets[j] && ids.source[j][0]=='M' && ids.source[j][1]=='Z');
    }
    DENY(_wrename,A,HOLE,0);
    CHECK(CALL(_wgetcwd,DATA,260,0)==DATA); want_wide(DATA,"C:\\Mozilla");
}
int main(int argc,char **argv) {
    CHECK(argc==2); setup(argv[1]);
    paths(); readonly();
    graph(argv[1],resolve,kwin_crtpath_op,(u32[]){1,0,5,0,0});
    KWIN_CRTPATH_APIS(CRT_SEEN)
    kwin_crtpath_release(&state); kwin_ff_handles_release(&handles);
    for (u32 j=0;j<KFI_MAX;j++) free(assets[j]);
    finish();
    printf("CRT path: %u checks, 6 exact imports, private heap ownership, no leaked VM resources\n",assertions);
}
