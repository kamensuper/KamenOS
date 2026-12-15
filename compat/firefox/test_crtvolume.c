#ifndef KWIN_CRT_GRAPH
#error Requires the authenticated five-file input directory.
#endif
#include "kwin_crtio.h"
#include "kwin_crtinit.h"
#include "kwin_crtpath.h"
#include "kwin_ff_scratch_private.h"
#include "kwin_ff_manifest.h"
#include "test_crt_shared.h"
#define PATH A
#define MODE (LOW+3*PG)
#define OUT (LOW+5*PG)
#define POS (LOW+7*PG)
#define BUF (LOW+9*PG)
#define PATHNAME "C:\\MoZiLLa\\Firefox.ExE"
#define CELL KWIN_CRT_ERRNO_BASE
static struct kwin_crtio state;
static struct kwin_crtpath paths;
static struct kwin_ff_scratch scratch;
static struct kwin_crtenv env;
static struct kwin_crtfmt fmt;
static struct kwin_crtinit init;
static struct kwin_ff_identity ids;
static struct kwin_ff_handles handles;
static u8 *assets[KFI_MAX];
int tz_offset_min;
u64 time_us(void) { CHECK(false); return 0; }
u64 clock_epoch_at(u64 ms) { (void)ms; CHECK(false); return 0; }
static bool no_target(void *ctx,const kwin_vm *owner,u64 dest) {
    (void)ctx; (void)owner; (void)dest; CHECK(false); return false;
}
static void setup(const char *dir,bool capture) {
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
    CHECK(kwin_crtenv_enable(&env,vm) && kwin_crtfmt_enable(&fmt,vm) && kwin_crtinit_enable(&init,vm));
    CHECK(!kwin_crtio_enable(&state,vm,NULL,&env,&fmt));
    fail_after=0; CHECK(!kwin_crtio_enable(&state,vm,&ids,&env,&fmt)); fail_after=-1;
    CHECK(kwin_crtio_enable(&state,vm,&ids,&env,&fmt) && !kwin_crtio_enable(&state,vm,&ids,&env,&fmt));
    CHECK(kwin_vm_check(vm,KWIN_CRTIO_BASE,17*PG,RW));
    CHECK(!kwin_vm_check(vm,KWIN_CRTIO_BASE,1,KWIN_VM_X));
    if (capture) {
        CHECK(!kwin_crtio_capture(&state,0,false));
        fail_after=0; CHECK(!kwin_crtio_capture(&state,1,false)); fail_after=-1;
        CHECK(kwin_crtio_capture(&state,1,false) && kwin_crtio_capture(&state,2,true));
        CHECK(!kwin_crtio_capture(&state,1,true));
    }
    CHECK(kwin_crtpath_enable(&paths,vm));
    CHECK(kwin_ff_scratch_enable(&scratch,&ids) && !kwin_ff_scratch_enable(&scratch,&ids));
    seal();
    CHECK(!kwin_crtio_capture(&state,2,false));
    CHECK(kwin_crtinit_guard(&init,&ids,no_target));
    CHECK(kwin_crtinit_streams(&init,&state,kwin_crtio_flush_close));
}
static u64 resolve(const char *dll,const char *sym,u16 ord) {
    return kwin_crtio_import(&state,dll,sym,ord);
}
static u64 go(u32 op,u64 a,u64 b,u64 c,u64 d,bool expected) {
    struct regs r=frame(op,a,b,c,d);
    CHECK(kwin_crtio_call(&state,&proc,&crt,&r)==expected);
    CHECK(r.rcx==a && r.rdx==b && r.r8==c && r.r9==d && r.rsp==TOP-40);
    return r.rax;
}
#define CALL(symbol,a,b,c,d) go(KIO_##symbol,a,b,c,d,true)
#define DENY(symbol,a,b,c,d) go(KIO_##symbol,a,b,c,d,false)
#define GET(f) CALL(fgetc,f,0,0,0)
#define CLOSE(f) CHECK(!CALL(fclose,f,0,0,0))
#define P "C:\\KamenOS\\Temp\\prefs.tmp"
#define Q "C:\\KamenOS\\AppData\\Roaming\\prefs.js"
static u64 file(const char *path,const char *mode) {
    wide(PATH,path); wide(MODE,mode);
    return CALL(_wfopen,PATH,MODE,0,0);
}
static u64 move_file(u32 op,const char *a,const char *b) {
    wide(PATH,a); wide(OTHER,b?b:"");
    struct regs r=frame(op,PATH,b?OTHER:0,0,0);
    CHECK(kwin_crtpath_call(&paths,&proc,memory,&crt,&ids,&r));
    return r.rax;
}
static u64 handle(u64 f) {
    const u64 fd=CALL(_fileno,f,0,0,0);
    return CALL(_get_osfhandle,fd,0,0,0);
}
static void snapshot(u64 h,const void *want,u32 n,u64 position) {
    struct kwin_ffh_object *o=NULL;
    const u8 *bytes=NULL;
    u32 count=0;
    CHECK(!ids.scratch->view(ids.scratch->ctx,h,KFS_READ,&o,&bytes,&count));
    CHECK(o && count==n && o->cursor==position && (!n || !memcmp(bytes,want,n)));
}
static void binary(void) {
    CHECK(!file(P,"rb") && error_at(CELL)==2);
    u64 f=file(P,"w+bx"); CHECK(f);
    CHECK(!file(P,"wbx") && error_at(CELL)==17);
    const u64 h=handle(f);
    const u8 data[]={1,0,10,26,13,10,255,1};
    put(OUT,data,sizeof data);
    CHECK(CALL(fwrite,OUT,4,2,f)==2);
    snapshot(h,data,sizeof data,8);
    CHECK(GET(f)==UINT32_MAX && error_at(CELL)==22); /* update mode requires fflush or seek */
    CHECK(!CALL(fflush,f,0,0,0));
    CHECK(GET(f)==UINT32_MAX);
    CHECK(!CALL(fseek,f,0,0,0));
    CHECK(GET(f)==1);
    CHECK(CALL(fputc,7,f,0,0)==UINT32_MAX && error_at(CELL)==22);
    CHECK(!CALL(fseek,f,0,0,0));
    CHECK(CALL(fread,BUF,2,9,f)==4); matches(BUF,data,sizeof data);
    CHECK(CALL(fputwc,0x4321,f,0,0)==0x4321); /* intervening EOF */
    CHECK(!CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==10);
    CHECK(!CALL(_fseeki64,f,(u64)-2,2,0));
    CHECK(CALL(fgetwc,f,0,0,0)==0x4321);
    CHECK(!CALL(fseek,f,15,0,0) && CALL(fputc,'z',f,0,0)=='z');
    CHECK(!CALL(fseek,f,10,0,0)); CHECK(CALL(fread,BUF,1,6,f)==6);
    matches(BUF,(u8[]){0,0,0,0,0,'z'},6);
    CHECK(!CALL(_fseeki64,f,KFS_FILE_LIMIT,0,0));
    CHECK(CALL(fputc,4,f,0,0)==UINT32_MAX && error_at(CELL)==28);
    CHECK(!CALL(fseek,f,0,2,0) && !CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==16);
    fail_after=0;
    CHECK(!CALL(fwrite,HUGE,1,5000,f) && error_at(CELL)==12); fail_after=-1;
    CHECK(!CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==16);
    DENY(fwrite,HOLE,1,3,f);
    CHECK(move_file(KPATH__wremove,P,NULL)==UINT32_MAX && error_at(CELL)==13);
    CLOSE(f);
    f=file("c:/KAMENOS/Temp/PREFS.tmp","rb"); CHECK(f);
    CHECK(!CALL(setvbuf,f,BUF,0,8));
    CHECK(GET(f)==1 && GET(f)==0);
    CHECK(CALL(fputc,42,f,0,0)==UINT32_MAX && error_at(CELL)==9);
    CHECK(!CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==2);
    CLOSE(f);
}
static void sharing(void) {
    wide(PATH,P); wide(MODE,"rb");
    const u64 locked=CALL(_wfsopen,PATH,MODE,0x10,0); CHECK(locked);
    CHECK(!file(P,"wb") && error_at(CELL)==13);
    CHECK(!file(P,"rb") && error_at(CELL)==13 && GET(locked)==1);
    CLOSE(locked);
    ascii(PATH,P); ascii(MODE,"r+b");
    const u64 f=CALL(_fsopen,PATH,MODE,0x20,0); CHECK(f);
    CHECK(!file(P,"rb+") && error_at(CELL)==13);
    const u64 g=file(P,"rb"); CHECK(g); CLOSE(g);
    const u64 h=handle(f);
    struct regs r=frame(KFFH_DuplicateHandle,UINT64_MAX,h,UINT64_MAX,POS);
    r.rsp=TOP-104; put(r.rsp+40,(u64[]){0,0,2},24);
    CHECK(kwin_ff_handles_call(&handles,&proc,&r) && r.rax && handles.active==2);
    const u64 other=ptr_at(POS); CHECK(other!=h);
    CHECK(GET(f)==1);
    put(OUT,(u8[]){7,8},2);
    r=frame(KFS_WriteFile,other,OUT,2,POS);
    r.rsp=TOP-104; put(r.rsp+40,&(u64){0},8);
    CHECK(kwin_ff_scratch_call(&scratch,&proc,&r) && r.rax && error_at(POS)==2);
    CHECK(!CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==3);
    CHECK(!CALL(fseek,f,1,0,0) && GET(f)==7 && GET(f)==8);
    CHECK(!CALL(fseek,f,1,0,0));
    r=frame(KFI_ReadFile,other,BUF,2,POS);
    r.rsp=TOP-104; put(r.rsp+40,&(u64){0},8);
    CHECK(kwin_ff_identity_call(&ids,&proc,&r) && r.rax && error_at(POS)==2);
    matches(BUF,(u8[]){7,8},2);
    CHECK(!CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==3);
    CLOSE(f); CHECK(handles.active==1);
    CHECK(!ids.scratch->close(ids.scratch->ctx,other) && !handles.active);
    CHECK(move_file(KPATH__wrename,P,Q)==0);
    CHECK(!file(P,"rb") && error_at(CELL)==2);
    CHECK(move_file(KPATH__wrename,Q,PATHNAME)==UINT32_MAX && error_at(CELL)==18);
    CHECK(move_file(KPATH__wrename,PATHNAME,Q)==UINT32_MAX && error_at(CELL)==18);
    CHECK(move_file(KPATH__wremove,PATHNAME,NULL)==UINT32_MAX && error_at(CELL)==13);
    CHECK(!file(PATHNAME,"wb") && error_at(CELL)==13);
    CHECK(!file("C:\\KamenOS\\Temp\\NUL","wb"));
    CHECK(!file("C:\\KamenOS\\Temp\\..\\..\\Mozilla\\firefox.exe","wb"));
    CHECK(!file("C:\\KamenOS\\Temp\\file.exe:alt","wb"));
    u64 bin=file(PATHNAME,"rb"); CHECK(bin && GET(bin)=='M' && GET(bin)=='Z'); CLOSE(bin);
}
static void textual(void) {
    u64 f=file(Q,"w+t"); CHECK(f);
    ascii(OUT,"ab\n");
    CHECK(!CALL(fputs,OUT,f,0,0));
    CHECK(CALL(fputwc,0x4040,f,0,0)==UINT16_MAX && error_at(CELL)==42);
    CHECK(CALL(fputc,26,f,0,0)==26);
    snapshot(handle(f),"ab\r\n\032",5,5);
    CLOSE(f);
    f=file(Q,"a+t"); CHECK(f);
    snapshot(handle(f),"ab\r\n",4,0);
    CHECK(CALL(fgets,BUF,16,f,0)==BUF); matches(BUF,"ab\n",4);
    CHECK(!CALL(fseek,f,0,0,0));
    CHECK(CALL(fputc,'X',f,0,0)=='X'); /* still append */
    snapshot(handle(f),"ab\r\nX",5,5);
    CHECK(!CALL(fflush,0,0,0,0)); CLOSE(f);
    f=file(Q,"ab"); CHECK(f && !CALL(fseek,f,0,0,0));
    CHECK(CALL(_write,CALL(_fileno,f,0,0,0),OUT,3,0)==3);
    CHECK(GET(f)==UINT32_MAX && error_at(CELL)==9); CLOSE(f);
    f=file(Q,"r+b"); CHECK(f);
    snapshot(handle(f),"ab\r\nXab\n",8,0);
    CHECK(!CALL(_fseeki64,f,0,2,0));
    ascii(MODE,"%d-%s"); put(POS,(u64[]){42,OUT},16);
    struct regs r=frame(KIO___stdio_common_vfprintf,0,f,MODE,0);
    r.rsp=TOP-104; put(r.rsp+40,&(u64){POS},8);
    CHECK(kwin_crtio_call(&state,&proc,&crt,&r) && r.rax==6);
    snapshot(handle(f),"ab\r\nXab\n42-ab\n",14,14);
    CLOSE(f);
    CHECK(!move_file(KPATH__wremove,Q,NULL));
    CHECK(move_file(KPATH__wremove,Q,NULL)==UINT32_MAX && error_at(CELL)==2);
    u16 dir[260]={0}; const char path[]="C:\\KamenOS\\Temp\\nested";
    for (u32 j=0;j<sizeof path;j++) dir[j]=(u8)path[j];
    CHECK(!kfs_directory(&scratch,dir));
    CHECK(!move_file(KPATH__wrmdir,path,NULL));
    CHECK(move_file(KPATH__wrmdir,"C:\\KamenOS",NULL)==UINT32_MAX);
}
static void cleanup(void) {
    const u64 out=CALL(__acrt_iob_func,1,0,0,0);
    ascii(PATH,P); ascii(MODE,"w+b");
    CHECK(CALL(freopen,PATH,MODE,out,0)==out && CALL(_fileno,out,0,0,0)==1);
    ascii(OUT,"redirected");
    CHECK(CALL(_write,1,OUT,10,0)==10); snapshot(handle(out),"redirected",10,10);
    struct regs r=frame(KINIT__cexit,0,0,0,0);
    put(r.rsp,&(u64){APP+PG+40},8);
    CHECK(kwin_crtinit_call(&init,&proc,&r) && !handles.active);
    kwin_crtio_release(&state); kwin_crtpath_release(&paths);
    kwin_crtinit_release(&init); kwin_crtenv_release(&env); kwin_crtfmt_release(&fmt);
    kwin_ff_scratch_release(&scratch); kwin_ff_handles_release(&handles);
    for (u32 j=0;j<KFI_MAX;j++) free(assets[j]);
    finish(); ids=(struct kwin_ff_identity){0};
}
int main(int argc,char **argv) {
    CHECK(argc==2); setup(argv[1],false);
    binary(); sharing(); textual();
    graph(argv[1],resolve,kwin_crtio_op,(u32[]){9,19,22,0,0});
    KWIN_CRTIO_APIS(CRT_SEEN)
    cleanup();
    printf("CRT volume: %u checks, real scratch storage, duplicate cursor, no leaked VM resources\n",assertions);
}
