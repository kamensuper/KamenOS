#ifndef KWIN_CRT_GRAPH
#error Requires the authenticated five-file input directory.
#endif
#include "kwin_crtio.h"
#include "kwin_crtinit.h"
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
static u64 example(void) {
    wide(PATH,PATHNAME); wide(MODE,"rb");
    const u64 f=CALL(_wfopen,PATH,MODE,0,0); CHECK(f);
    return f;
}
static void bounds(void) {
    const char *dll="api-ms-win-crt-stdio-l1-1-0.dll";
    CHECK(resolve(dll,"fread",0)==kwin_invoke_address(KIO_fread));
    CHECK(!resolve(dll,"fread",1) && !resolve(dll,"Fread",0));
    CHECK(!resolve("kernel32.dll","fread",0) && !resolve(dll,"_lock_file",0));
    struct regs r=frame(KIO___acrt_iob_func,1,0,0,0);
    r.cs=0x8; CHECK(!kwin_crtio_call(&state,&proc,&crt,&r));
    r.cs=0x23; ++r.rip; CHECK(!kwin_crtio_call(&state,&proc,&crt,&r));
    --r.rip; r.rax|=UINT64_C(1)<<32; CHECK(!kwin_crtio_call(&state,&proc,&crt,&r));
    CHECK(!kwin_crtio_op(0x21f) && !kwin_crtio_op(0x23f));
    for (u32 j=0;j<3;j++) {
        u64 f=CALL(__acrt_iob_func,j,0,0,0); CHECK(f==KWIN_CRTIO_BASE+64*j);
        CHECK(CALL(_fileno,f,0,0,0)==UINT32_MAX-1u);
        CHECK(CALL(_get_osfhandle,j,0,0,0)==UINT64_MAX-1);
        DENY(fclose,f+1,0,0,0);
    }
    CHECK(CALL(_get_osfhandle,UINT32_MAX-1u,0,0,0)==UINT64_MAX-1);
    CHECK(error_at(CELL)==73);
    CHECK(GET(KWIN_CRTIO_BASE)==UINT32_MAX && error_at(CELL)==9);
    DENY(__acrt_iob_func,3,0,0,0);
    DENY(_get_osfhandle,UINT32_MAX,0,0,0);
    DENY(fclose,0,0,0,0);
    wide(MODE,"rb"); DENY(_wfopen,TOP-1,MODE,0,0);
    wide(PATH,"C:\\Mozilla\\..\\firefox.exe");
    CHECK(!CALL(_wfopen,PATH,MODE,0,0) && error_at(CELL)==2);
    wide(PATH,PATHNAME); wide(MODE,"w+b");
    CHECK(!CALL(_wfopen,PATH,MODE,0,0) && error_at(CELL)==13 && !handles.active);
    wide(MODE,"bogus"); DENY(_wfopen,PATH,MODE,0,0);
    wide(MODE,"rb"); DENY(_wfsopen,PATH,MODE,0x10,0);
    u64 metadata=0;
    CHECK(kwin_ffh_file_open(&handles,0,0x80,&metadata) && !kwin_ffh_file_close_read(&handles,metadata));
    r=frame(KFFH_CloseHandle,metadata,0,0,0);
    CHECK(kwin_ff_handles_call(&handles,&proc,&r) && r.rax && !handles.active);
}
static void data(void) {
    for (u32 j=0;j<KFI_MAX;j++) {
        char namebuf[64];
        int n=snprintf(namebuf,sizeof namebuf,"C:\\Mozilla\\%s",kfi_assets[j].name);
        CHECK(n>0 && (size_t)n<sizeof namebuf);
        ascii(PATH,namebuf); ascii(MODE,"rb");
        const u64 f=CALL(_fsopen,PATH,MODE,0x40,0);
        CHECK(f && GET(f)=='M' && GET(f)=='Z');
        CHECK(!CALL(fseek,f,0,0,0));
        CHECK(CALL(fread,OUT,4,50,f)==50); matches(OUT,assets[j],200);
        CHECK(!CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==200);
        CHECK(!CALL(_fseeki64,f,UINT64_MAX-4,2,0));
        CHECK(CALL(fread,OUT,2,5,f)==2);
        matches(OUT,assets[j]+kfi_assets[j].bytes-5,5);
        CHECK(GET(f)==UINT32_MAX);
        CHECK(!CALL(fsetpos,f,POS,0,0)); CHECK(GET(f)==assets[j][200]);
        CHECK(!CALL(fseek,f,0xffffffff,1,0) && GET(f)==assets[j][200]);
        CHECK(CALL(fseek,f,0xffffffff,0,0)==UINT32_MAX && error_at(CELL)==22);
        CHECK(!CALL(_fseeki64,f,INT64_MAX,0,0));
        CHECK(CALL(_fseeki64,f,1,1,0)==UINT32_MAX && GET(f)==UINT32_MAX);
        CHECK(!CALL(fseek,f,0,0,0));
        CHECK(CALL(fgetwc,f,0,0,0)==0x5a4d);
        CHECK(CALL(ungetwc,0x5678,f,0,0)==0x5678);
        CHECK(CALL(ungetwc,0xaaaa,f,0,0)==UINT16_MAX);
        CHECK(!CALL(fgetpos,f,POS,0,0) && !ptr_at(POS));
        CHECK(CALL(fgetwc,f,0,0,0)==0x5678 && GET(f)==assets[j][2]);
        CHECK(CALL(ungetc,'X',f,0,0)=='X' && GET(f)=='X');
        DENY(fread,HOLE,8,2,f);
        DENY(fread,f,1,1,f);
        DENY(fread,TOP-40,1,1,f);
        DENY(fread,OUT,UINT64_MAX,2,f);
        CHECK(!CALL(fread,0,0,100,f));
        CHECK(!CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==3);
        CLOSE(f); DENY(fgetc,f,0,0,0);
    }
}
static void buffered(void) {
    const u64 f=example();
    CHECK(!CALL(setvbuf,f,BUF,0,17));
    CHECK(!CALL(_get_stream_buffer_pointers,f,OUT,OUT+8,OUT+16));
    CHECK(ptr_at(OUT)==f+8 && ptr_at(OUT+8)==f && ptr_at(OUT+16)==f+16);
    CHECK(ptr_at(ptr_at(OUT))==BUF && ptr_at(ptr_at(OUT+8))==BUF);
    DENY(_get_stream_buffer_pointers,f,OUT,OUT+4,0);
    CHECK(GET(f)=='M' && ptr_at(f)==BUF+1 && error_at(f+16)==15);
    matches(BUF,assets[0],16);
    /* Simulate basic_filebuf consuming exactly one more byte. */
    put(f,&(u64){BUF+2},8); put(f+16,&(u32){14},4);
    CHECK(!CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==2);
    CHECK(GET(f)==assets[0][2]);
    put(f,&(u64){HOLE},8); DENY(fgetc,f,0,0,0);
    put(f,&(u64){BUF+3},8);
    DENY(fread,BUF,1,1,f);
    CHECK(CALL(fread,OUT,1,44,f)==44); matches(OUT,assets[0]+3,44);
    CHECK(!CALL(fflush,f,0,0,0) && !CALL(fflush,0,0,0,0));
    CHECK(CALL(ungetc,'Z',f,0,0)=='Z');
    CHECK(GET(f)=='Z' && GET(f)==assets[0][47]);
    CALL(_lock_file,f,0,0,0); CALL(_lock_file,f,0,0,0);
    const struct kwin_thread_view other={HUGE,LOW,TOP,8888}; proc.active=&other;
    DENY(fgetc,f,0,0,0); DENY(_unlock_file,f,0,0,0);
    proc.active=NULL;
    CALL(_unlock_file,f,0,0,0); DENY(fclose,f,0,0,0);
    CALL(_unlock_file,f,0,0,0); DENY(_unlock_file,f,0,0,0);
    CLOSE(f);
    const u64 again=example();
    CHECK(!CALL(setvbuf,again,0,64,256));
    CHECK(CALL(fread,OUT,1,1024,again)==1024);
    matches(OUT,assets[0],1024);
    CLOSE(again);
}
static void shared_cursor(void) {
    const u64 f=example();
    CHECK(!CALL(setvbuf,f,0,4,0));
    const u64 fd=CALL(_fileno,f,0,0,0),h=CALL(_get_osfhandle,fd,0,0,0);
    CHECK(fd==3 && h && h<UINT32_MAX && handles.active==1);
    struct regs r=frame(KFFH_DuplicateHandle,UINT64_MAX,h,UINT64_MAX,POS);
    r.rsp=TOP-104; put(r.rsp+40,(u64[]){0,0,2},24);
    CHECK(kwin_ff_handles_call(&handles,&proc,&r) && r.rax && handles.active==2);
    const u64 other=ptr_at(POS); CHECK(other!=h);
    CHECK(GET(f)=='M');
    r=frame(KFI_ReadFile,other,OUT,7,POS);
    r.rsp=TOP-104; put(r.rsp+40,&(u64){0},8);
    CHECK(kwin_ff_identity_call(&ids,&proc,&r) && r.rax && error_at(POS)==7);
    matches(OUT,assets[0]+1,7);
    CHECK(!CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==8);
    r=frame(KFFH_SetHandleInformation,h,2,2,0);
    CHECK(kwin_ff_handles_call(&handles,&proc,&r) && r.rax);
    CHECK(CALL(fclose,f,0,0,0)==UINT32_MAX && handles.active==2);
    r=frame(KFFH_SetHandleInformation,h,2,0,0);
    CHECK(kwin_ff_handles_call(&handles,&proc,&r) && r.rax);
    CLOSE(f);
    struct kwin_ffh_object *o=NULL;
    CHECK(!kwin_ffh_file_access(&handles,other,&o) && o->cursor==8 && handles.active==1);
    CHECK(kwin_ffh_file_close_read(&handles,other) && !handles.active);
}
static void text_input(void) {
    wide(PATH,PATHNAME); wide(MODE,"rt");
    const u64 f=CALL(_wfsopen,PATH,MODE,0x20,0);
    u32 cr=0,eof=0;
    for (u32 j=0;j+1<kfi_assets[0].bytes;j++) {
        if (!cr && assets[0][j]==13 && assets[0][j+1]==10) cr=j;
        if (!eof && assets[0][j]==26) eof=j;
    }
    CHECK(cr && eof && f);
    CHECK(!CALL(fseek,f,cr,0,0));
    CHECK(CALL(fgets,OUT,32,f,0)==OUT); matches(OUT,"\n",2);
    CHECK(!CALL(fgetpos,f,POS,0,0) && ptr_at(POS)==cr+2);
    CHECK(!CALL(fseek,f,eof,0,0)); CHECK(GET(f)==UINT32_MAX && GET(f)==UINT32_MAX);
    ascii(OUT,"old"); CHECK(!CALL(fgets,OUT,4,f,0)); matches(OUT,"old",4);
    CHECK(!CALL(fseek,f,0,0,0) && CALL(fgets,OUT,3,f,0)==OUT); matches(OUT,"MZ",3);
    ascii(PATH,PATHNAME); ascii(MODE,"rb");
    CHECK(CALL(freopen,PATH,MODE,f,0)==f && GET(f)=='M');
    ascii(PATH,"C:\\Mozilla\\not-found.bin");
    CHECK(!CALL(freopen,PATH,MODE,f,0) && !handles.active); DENY(fgetc,f,0,0,0);
}
static void cleanup(void) {
    for (u32 i=3;i<KWIN_CRTIO_COUNT;i++) CHECK(example());
    CHECK(handles.active==KWIN_CRTIO_COUNT-3);
    CHECK(!CALL(_wfopen,PATH,MODE,0,0) && error_at(CELL)==24);
    CHECK(!kwin_crtio_flush_close(&state,NULL));
    struct regs r=frame(KINIT__cexit,0,0,0,0);
    put(r.rsp,&(u64){APP+PG+40},8);
    CHECK(kwin_crtinit_call(&init,&proc,&r) && !handles.active);
    CHECK(!kwin_crtio_flush_close(&state,vm)); DENY(__acrt_iob_func,0,0,0,0);
    kwin_crtio_release(&state); kwin_crtio_release(&state);
    kwin_crtinit_release(&init); kwin_crtenv_release(&env); kwin_crtfmt_release(&fmt);
    kwin_ff_handles_release(&handles);
    for (u32 j=0;j<KFI_MAX;j++) free(assets[j]);
    finish(); ids=(struct kwin_ff_identity){0};
}
static u64 formatted(u32 op,u64 f,u64 fmtva,u64 args,bool expected) {
    struct regs r=frame(op,0,f,fmtva,0);
    r.rsp=TOP-104; put(r.rsp+40,&args,8);
    CHECK(kwin_crtio_call(&state,&proc,&crt,&r)==expected);
    return r.rax;
}
static void detached(void) {
    const u64 f=CALL(__acrt_iob_func,1,0,0,0);
    CHECK(CALL(fputc,'A',f,0,0)==UINT32_MAX && error_at(CELL)==9);
    CHECK(CALL(fputwc,'B',f,0,0)==UINT16_MAX && error_at(CELL)==9);
    ascii(OUT,"abc");
    CHECK(CALL(fwrite,OUT,1,3,f)==0 && error_at(CELL)==9);
    CHECK(CALL(_write,1,OUT,3,0)==UINT32_MAX && error_at(CELL)==9);
    CHECK(CALL(_write,UINT32_MAX-1u,OUT,3,0)==UINT32_MAX);
    const u8 *ptr=NULL; u32 n=0;
    CHECK(!kwin_crtio_collected(&state,vm,1,&ptr,&n));
    CHECK(!CALL(AttachConsole,UINT32_MAX,0,0,0));
    CHECK(kwin_process_read_error(&proc,&n) && n==87);
    CHECK(!CALL(AttachConsole,proc.pid,0,0,0));
    CHECK(kwin_process_read_error(&proc,&n) && n==6);
    CHECK(kwin_process_write_error(&proc,0xdeadbeef));
    const u64 input=example();
    CHECK(CALL(fputs,OUT,input,0,0)==UINT32_MAX && GET(input)=='M');
    CLOSE(input);
}
static void outputs(void) {
    const u64 f=CALL(__acrt_iob_func,1,0,0,0),b=CALL(__acrt_iob_func,2,0,0,0);
    const u8 *ptr=NULL; u32 n=0;
    CHECK(!kwin_crtio_collected(&state,NULL,1,&ptr,&n));
    CHECK(kwin_crtio_collected(&state,vm,1,&ptr,&n) && !n);
    CHECK(CALL(_fileno,f,0,0,0)==1 && CALL(_fileno,b,0,0,0)==2);
    DENY(_get_osfhandle,1,0,0,0);
    CHECK(CALL(fputc,'A',f,0,0)=='A');
    CHECK(CALL(fputwc,10,f,0,0)==10);
    CHECK(CALL(fputwc,0x2345,f,0,0)==UINT16_MAX && error_at(CELL)==42);
    ascii(OUT,"xy\n");
    CHECK(!CALL(fputs,OUT,f,0,0));
    CHECK(CALL(_write,1,OUT,3,0)==3);
    CHECK(CALL(fwrite,OUT,3,1,f)==1);
    ascii(MODE,"%04d:%s"); put(POS,(u64[]){42,OUT},16);
    CHECK(formatted(KIO___stdio_common_vfprintf,f,MODE,POS,true)==8);
    static const char expected[]="A\r\nxy\r\nxy\r\nxy\r\n0042:xy\r\n";
    CHECK(kwin_crtio_collected(&state,vm,1,&ptr,&n));
    CHECK(n==sizeof expected-1 && !memcmp(ptr,expected,n));
    CHECK(CALL(fputwc,0x4321,b,0,0)==0x4321);
    wide(MODE,"%d\n");
    CHECK(formatted(KIO___stdio_common_vfwprintf_s,b,MODE,POS,true)==3);
    CHECK(CALL(fwrite,OUT,1,3,b)==3);
    CHECK(kwin_crtio_collected(&state,vm,2,&ptr,&n) && n==11);
    CHECK(!memcmp(ptr,(u8[]){0x21,0x43,'4',0,'2',0,10,0,'x','y',10},11));
    DENY(fwrite,HOLE,1,3,b);
    DENY(fwrite,OUT,UINT64_MAX,2,b);
    ascii(MODE,"%n"); formatted(KIO___stdio_common_vfprintf,f,MODE,POS,false);
    CHECK(CALL(_write,2,HUGE,KWIN_CRTIO_CAPTURE,0)==UINT32_MAX && error_at(CELL)==28);
    CHECK(kwin_crtio_collected(&state,vm,2,&ptr,&n) && n==11);
    CHECK(CALL(_write,2,HUGE,KWIN_CRTIO_CAPTURE-11,0)==KWIN_CRTIO_CAPTURE-11);
    CHECK(CALL(fputc,'Z',b,0,0)==UINT32_MAX && error_at(CELL)==28);
    CHECK(kwin_crtio_collected(&state,vm,2,&ptr,&n) && n==KWIN_CRTIO_CAPTURE);
    CHECK(!CALL(fflush,0,0,0,0));
}
int main(int argc,char **argv) {
    CHECK(argc==2); setup(argv[1],false); detached();
    CHECK(kwin_crtstrings_error(&crt,&proc,73)); bounds(); data(); buffered(); shared_cursor(); text_input();
    graph(argv[1],resolve,kwin_crtio_op,(u32[]){9,19,22,0,0});
    KWIN_CRTIO_APIS(CRT_SEEN)
    cleanup(); setup(argv[1],true); outputs(); cleanup();
    printf("CRT I/O: %u checks, 31 exact imports, broker cursor + cleanup, no leaked VM resources\n",assertions);
}
