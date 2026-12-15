/* Read pinned inputs as data only, exercise real private VM and NT handlers. */
#include "compat/firefox/kwin_ff_find.h"
#include "compat/firefox/kwin_ff_manifest.h"
#ifdef KWIN_FF_SCRATCH_TEST
#include "compat/firefox/kwin_ff_scratch.h"
#include "compat/firefox/kwin_ff_filemeta.h"
#include "compat/firefox/kwin_ff_query.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"find.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define OUT (LOW+PG-8)
#define RET (LOW+PG*3-4)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
static unsigned tests,live;
static bool deny_alloc;
static _Alignas(4096) u64 root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { if (deny_alloc) return NULL; void *p=malloc(n); C(p); ++live; return p; }
void kfree(void *p) { C(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; C(false); }
void panic(const char *fmt,...) { (void)fmt; abort(); }

struct scenario {
    struct kwin_process p;
    struct kwin_ff_handles handles;
    struct kwin_ff_identity ids;
    struct kwin_ff_find find;
#ifdef KWIN_FF_SCRATCH_TEST
    struct kwin_ff_scratch scratch;
    struct kwin_ff_filemeta metadata;
    struct kwin_ff_query query;
#endif
};
static struct scenario a,b;
static const struct pair { const char *dll, *name; u32 op; unsigned image; } pairs[]={
#include <find_rows.inc>
};
static u8 *blobs[KFI_MAX];
static void originals(const char *dir) {
    for (unsigned j=0;j<KFI_MAX;j++) {
        char file[4096];
        int n=snprintf(file,sizeof file,"%s/%s",dir,kfi_assets[j].name);
        C(n>0 && (size_t)n<sizeof file);
        FILE *fp=fopen(file,"rb");
        C(fp);
        u32 bytes=kfi_assets[j].bytes;
        blobs[j]=malloc(bytes+1);
        C(blobs[j] && fread(blobs[j],1,bytes+1,fp)==bytes && feof(fp) && !fclose(fp));
    }
}
static void setup(struct scenario *s,u32 pid,unsigned count,const char *path) {
    *s=(struct scenario){0};
    kwin_vm *vm=kwin_vm_create();
    C(vm && !kwin_ff_find_enable(&s->find,&s->ids));
    C(kwin_invoke_map(vm) && kwin_ff_handles_enable(&s->handles,vm));
    for (unsigned j=0;j<count;j++) {
        const struct kfi_asset *asset=&kfi_assets[j];
        C(kwin_ff_identity_add(&s->ids,j,asset->name,blobs[j],asset->bytes,asset->sha256));
    }
    C(!kwin_ff_find_enable(&s->find,&s->ids));
    C(kwin_ff_identity_enable(&s->ids,&s->handles));
    C(kwin_ff_find_enable(&s->find,&s->ids));
    C(!kwin_ff_find_enable(&s->find,&s->ids));
#ifdef KWIN_FF_SCRATCH_TEST
    deny_alloc=true;
    C(!kwin_ff_scratch_enable(&s->scratch,&s->ids) && !s->ids.scratch);
    deny_alloc=false;
    C(kwin_ff_scratch_enable(&s->scratch,&s->ids));
    C(!kwin_ff_scratch_enable(&s->scratch,&s->ids));
    C(kwin_ff_filemeta_enable(&s->metadata,&s->ids));
    C(kwin_ff_query_enable(&s->query,&s->ids));
#endif
    C(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    C(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    C(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    C(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    C(kwin_vm_sections_reserve(vm));
    const struct kwin_startup_request req={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path=path,.directory="C:\\Mozilla"
    };
    C(kwin_process_map(&s->p,vm,&req));
    C(kwin_vm_seal(vm) && kwin_process_ready(&s->p));
    C(kwin_vm_section_init(vm,0,1,true));
    C(kwin_vm_section_bind(vm,0,0,0,1,RW));
    C(kwin_vm_section_bind(vm,1,0,0,1,RW));
    C(!kwin_ff_find_enable(&(struct kwin_ff_find){0},&s->ids));
}
static void release(struct scenario *s) {
    kwin_vm *vm=s->p.vm;
#ifdef KWIN_FF_SCRATCH_TEST
    kwin_ff_scratch_release(&s->scratch);
    C(!s->ids.scratch && !kwin_ff_scratch_import(&s->scratch,"kernel32.dll","WriteFile",0));
    kwin_ff_scratch_release(&s->scratch);
#endif
    kwin_ff_handles_release(&s->handles);
    C(!kwin_ff_find_import(&s->find,"kernel32.dll","FindClose",0));
    C(!kwin_ff_find_import(&s->find,"kernel32.dll","FindNextFileW",0));
    kwin_process_release(&s->p);
    kwin_vm_destroy(vm);
}
static void check_names(void) {
    unsigned totals[5]={0},hits[5]={0};
    const unsigned counts[]={324,235,185,35,27},matched[]={7,0,10,0,0};
    for (unsigned j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair e=pairs[j];
        ++totals[e.image];
        u64 va=kwin_ff_find_import(&a.find,e.dll,e.name,0);
        C(va==kwin_invoke_address(e.op));
        C(!kwin_ff_find_import(&a.find,e.dll,e.name,1));
        if (va) {
            C(kwin_ff_find_op(e.op));
            C(kwin_vm_check(a.p.vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(a.p.vm,va,1,KWIN_VM_W));
            ++hits[e.image];
        }
    }
    for (unsigned j=0;j<5;j++) C(totals[j]==counts[j] && hits[j]==matched[j]);
    C(!kwin_ff_find_import(&a.find,"ntdll.dll","FindClose",0));
    C(!kwin_ff_find_import(&a.find,"kernel32.dll","FindFirstFileExA",0));
    C(!kwin_ff_find_import(&a.find,"kernel32.dll","createfile2",0));
    C(!kwin_ff_find_import(&a.find,"kernel32.dll",NULL,0));
    C(!kwin_ff_find_op(UINT64_C(0x100000294)));
}
static struct regs frame(struct scenario *s,u32 op,u64 x,u64 y,u64 z,u64 w,u64 last,u64 sixth) {
    const u64 args[3]={last,sixth,0};
    C(kwin_vm_write(s->p.vm,TOP-104+40,args,sizeof args));
    return (struct regs){.rax=op,.rcx=x,.rdx=y,.r8=z,.r9=w,.rsp=TOP-104,
                         .cs=0x23,.ss=0x1b,.rflags=0x202,.vec=128,.rip=kwin_invoke_address(op)+7};
}
static u64 read64(struct scenario *s,u64 at) {
    u64 v;
    C(kwin_vm_read(s->p.vm,&v,at,8));
    return v;
}
#define PATH (LOW+112)
#define BUFFER (LOW+4*PG)
#define FAIL UINT64_MAX
static u32 err(struct scenario *s) { u32 q=0; C(kwin_process_read_error(&s->p,&q)); return q; }
static void wide_at(struct scenario *s,u64 at,const char *src) {
    u16 text[300];
    unsigned n=(unsigned)strlen(src); C(n<ARRAY_LEN(text));
    for (unsigned i=0;i<=n;i++) text[i]=(u8)src[i];
    C(kwin_vm_write(s->p.vm,at,text,2*(n+1)));
}
static void wide(struct scenario *s,const char *src) {
    wide_at(s,PATH,src);
}
static u64 issue(struct scenario *s,u32 op,const u64 *v) {
    struct regs r=frame(s,op,v[0],v[1],v[2],v[3],v[4],v[5]);
    if (kwin_ff_identity_op(op)) C(kwin_ff_identity_call(&s->ids,&s->p,&r));
    else if (kwin_ff_handles_op(op)) C(kwin_ff_handles_call(&s->handles,&s->p,&r));
#ifdef KWIN_FF_SCRATCH_TEST
    else if (kwin_ff_scratch_op(op)) C(kwin_ff_scratch_call(&s->scratch,&s->p,&r));
    else if (kwin_ff_filemeta_op(op)) C(kwin_ff_filemeta_call(&s->metadata,&s->p,&r));
    else if (kwin_ff_query_op(op)) C(kwin_ff_query_call(&s->query,&s->p,&r));
#endif
    else C(kwin_ff_find_call(&s->find,&s->p,&r));
    return r.rax;
}
#define CALL(s,op,...) issue(s,op,(const u64[6]){__VA_ARGS__})
#define FIRST(s) CALL(s,KFFD_FindFirstFileExW,PATH,0,OUT)
#define NEXT(s,h) CALL(s,KFFD_FindNextFileW,h,OUT)
#define CLOSE(s,h) CALL(s,KFFD_FindClose,h)
#define OPEN(s,h) CALL(s,KFFD_CreateFile2,PATH,0x80000000u,1,3,h)
#define DISK(s,p) CALL(s,KFFD_GetDiskFreeSpaceExW,p,OUT,OUT+8,OUT+16)
static void expect(struct scenario *s,unsigned asset) {
    u8 bytes[592]; C(kwin_vm_read(s->p.vm,bytes,OUT,sizeof bytes));
    const char *name=asset==KFI_MAX?"Mozilla":kfi_assets[asset].name;
    u32 count=asset==KFI_MAX?0:kfi_assets[asset].bytes;
    C(bytes[0]==(asset==KFI_MAX?17:1));
    for (unsigned i=1;i<32;i++) C(!bytes[i]);
    C(!memcmp(bytes+32,&count,4));
    for (unsigned i=36;i<44;i++) C(!bytes[i]);
    unsigned n=(unsigned)strlen(name);
    for (unsigned i=0;i<n;i++) C(bytes[44+2*i]==(u8)name[i] && !bytes[45+2*i]);
    for (unsigned i=44+2*n;i<592;i++) C(!bytes[i]);
}
static void guards(void) {
    struct regs r=frame(&a,KFFD_FindFirstFileExW,PATH,0,OUT,0,0,0);
    r.rip++; C(!kwin_ff_find_call(&a.find,&a.p,&r)); r.rip--;
    r.cs=0; C(!kwin_ff_find_call(&a.find,&a.p,&r)); r.cs=0x23;
    r.rsp++; C(!kwin_ff_find_call(&a.find,&a.p,&r)); r.rsp--;
    C(!kwin_ff_find_call(&a.find,&b.p,&r)); r.rsp=TOP-40;
    C(!kwin_ff_find_call(&a.find,&a.p,&r));
    C(CALL(&a,KFFD_FindFirstFileExW,UINT64_MAX,0,OUT)==FAIL && err(&a)==998);
    wide(&a,"C:\\Mozilla\\*.dll");
    C(CALL(&a,KFFD_FindFirstFileExW,PATH,2,OUT)==FAIL && err(&a)==87);
    C(CALL(&a,KFFD_FindFirstFileExW,PATH,0,OUT,0,1)==FAIL && err(&a)==87);
    C(CALL(&a,KFFD_FindFirstFileExW,PATH,0,OUT,0,0,4)==FAIL && err(&a)==50);
    C(CALL(&a,KFFD_FindFirstFileExW,PATH,0,OUT,1)==FAIL && err(&a)==2);
    C(CALL(&a,KFFD_FindFirstFileExW,PATH,0,APP)==FAIL && err(&a)==998);
    C(CALL(&a,KFFD_FindFirstFileExW,PATH,0,TOP-128)==FAIL && err(&a)==998);
    for (unsigned j=0;j<ARRAY_LEN(a.find.cursors);j++) C(!a.find.cursors[j].number);
    const char *bad[]={"C:\\Mozilla\\..\\*","D:\\Mozilla\\*","C:\\Mozilla\\","",
        "C:\\mozilla\\firefox.exe:ads","\\\\server\\*","C:/Mozilla/*","\\\\?\\C:\\Mozilla\\*",
        "C:\\Mozilla\\foo\\*","missing","..",".","C:*.dll"};
    for (unsigned i=0;i<ARRAY_LEN(bad);i++) { wide(&a,bad[i]); C(FIRST(&a)==FAIL); }
    char longname[261]; memset(longname,'?',260); longname[260]=0;
    wide(&a,longname); C(FIRST(&a)==FAIL && err(&a)==206);
    C(!CLOSE(&a,0) && err(&a)==6 && !NEXT(&a,UINT64_MAX) && err(&a)==6);
}
static void iterate(void) {
    wide(&a,"c:\\MoZiLLA\\*.*"); wide(&b,"*.dll");
    C(kwin_process_write_error(&a.p,0xc0ffee));
    u64 first=FIRST(&a),second=FIRST(&b);
    C(first!=FAIL && second!=FAIL && first!=second && err(&a)==0xc0ffee);
    expect(&a,0); expect(&b,1);
    C(!NEXT(&b,first) && err(&b)==6);
    C(!CLOSE(&a,second) && err(&a)==6);
    C(!CALL(&a,KFFH_CloseHandle,first) && err(&a)==6);
    C(!NEXT(&b,second) && err(&b)==18);
    C(CLOSE(&b,second) && !CLOSE(&b,second) && err(&b)==6);
    C(!CALL(&a,KFFD_FindNextFileW,first,APP) && err(&a)==998);
    for (unsigned i=1;i<KFI_MAX;i++) { C(NEXT(&a,first)); expect(&a,i); }
    C(!NEXT(&a,first) && err(&a)==18); expect(&a,4);
    C(CLOSE(&a,first) && !NEXT(&a,first) && err(&a)==6);
    wide(&a,"C:\\*.*");
    u64 h=CALL(&a,KFFD_FindFirstFileExW,PATH,1,OUT,1,0,2);
    C(h!=FAIL && h!=first); expect(&a,KFI_MAX);
    if (a.ids.scratch) C(NEXT(&a,h) && (u32)read64(&a,OUT)==16);
    C(!NEXT(&a,h) && CLOSE(&a,h));
    wide(&a,"C:\\Mozilla"); h=FIRST(&a); C(h!=FAIL); expect(&a,KFI_MAX); C(CLOSE(&a,h));
    wide(&a,"C:\\Mozilla\\*.DLL");
    C(CALL(&a,KFFD_FindFirstFileExW,PATH,1,OUT,0,0,1)==FAIL && err(&a)==2);
    h=FIRST(&a); C(h!=FAIL); expect(&a,1); C(CLOSE(&a,h));
    wide(&a,"*runtime14?_?.dll"); h=FIRST(&a); C(h!=FAIL); expect(&a,4);
    C(!NEXT(&a,h) && err(&a)==18 && CLOSE(&a,h));
    u64 cursors[32]; wide(&a,"*");
    for (unsigned i=0;i<32;i++) C((cursors[i]=FIRST(&a))!=FAIL);
    C(FIRST(&a)==FAIL && err(&a)==4);
    for (unsigned i=0;i<32;i++) C(CLOSE(&a,cursors[i]));
    C(!a.handles.active && !b.handles.active);
}
static void disk(void) {
    u64 total=0; for (unsigned j=0;j<KFI_MAX;j++) total+=kfi_assets[j].bytes;
    wide(&a,"C:\\"); C(DISK(&a,PATH));
    C(!read64(&a,OUT) && read64(&a,OUT+8)==total && !read64(&a,OUT+16));
    wide(&a,"C:\\Mozilla\\"); C(DISK(&a,PATH) && read64(&a,OUT+8)==total);
    C(DISK(&b,0) && read64(&b,OUT+8)==kfi_assets[0].bytes+kfi_assets[1].bytes);
    C(CALL(&a,KFFD_GetDiskFreeSpaceExW,0,0,OUT,0) && read64(&a,OUT)==total);
    C(!CALL(&a,KFFD_GetDiskFreeSpaceExW,0,OUT,APP,0) && err(&a)==998 && read64(&a,OUT)==total);
    C(!CALL(&a,KFFD_GetDiskFreeSpaceExW,0,OUT,OUT+4,0) && err(&a)==87);
    C(!CALL(&a,KFFD_GetDiskFreeSpaceExW,0,KWIN_VM_SEC_BASE,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES,0) && err(&a)==87);
    wide(&a,"C:\\Mozilla\\firefox.exe"); C(!DISK(&a,PATH) && err(&a)==3);
    wide(&a,"D:\\"); C(!DISK(&a,PATH) && err(&a)==3);
}
static void files(void) {
    for (unsigned j=0;j<KFI_MAX;j++) {
        char file[96]; int n=snprintf(file,sizeof file,"C:\\Mozilla\\%s",kfi_assets[j].name);
        C(n>0 && (size_t)n<sizeof file);
        wide(&a,file);
        u64 h=OPEN(&a,0);
        C(h!=FAIL && a.handles.active==1 && !CLOSE(&a,h) && err(&a)==6);
        C(CALL(&a,KFI_ReadFile,h,BUFFER,256,RET,0));
        u8 buf[256]; u32 got;
        C(kwin_vm_read(a.p.vm,&got,RET,4) && got==sizeof buf);
        C(kwin_vm_read(a.p.vm,buf,BUFFER,sizeof buf) && !memcmp(buf,blobs[j],sizeof buf));
        C(CALL(&a,KFI_GetFileInformationByHandle,h,OUT));
        C((u32)read64(&a,OUT+36)==kfi_assets[j].bytes);
        C(CALL(&a,KFFH_CloseHandle,h) && !a.handles.active);
        C(!CALL(&a,KFI_ReadFile,h,BUFFER,2,RET,0) && err(&a)==6);
    }
    wide(&a,"C:\\mozilla\\MozGlue.DLL");
    C(OPEN(&a,UINT64_MAX)==FAIL && err(&a)==998);
    u32 opts[8]={32,0x80,0x08000000};
    C(kwin_vm_write(a.p.vm,OUT,opts,sizeof opts));
    u64 h=OPEN(&a,OUT); C(h!=FAIL && CALL(&a,KFFH_CloseHandle,h));
    opts[0]=24; C(kwin_vm_write(a.p.vm,OUT,opts,sizeof opts));
    C(OPEN(&a,OUT)==FAIL && err(&a)==87);
    opts[0]=32; opts[4]=1; C(kwin_vm_write(a.p.vm,OUT,opts,sizeof opts));
    C(OPEN(&a,OUT)==FAIL && err(&a)==50);
    opts[4]=0; opts[1]=0; opts[2]=0x02000000;
    C(kwin_vm_write(a.p.vm,OUT,opts,sizeof opts));
    h=CALL(&a,KFFD_CreateFile2,PATH,0,7,3,OUT);
    C(h!=FAIL && !CALL(&a,KFI_ReadFile,h,BUFFER,4,RET,0) && err(&a)==5);
    C(CALL(&a,KFFH_CloseHandle,h));
    C(CALL(&a,KFFD_CreateFile2,PATH,0x40000000u,1,3,0)==FAIL && err(&a)==5);
    C(CALL(&a,KFFD_CreateFile2,PATH,0x80000000u,1,2,0)==FAIL && err(&a)==5);
    C(CALL(&a,KFFD_CreateFile2,PATH,0x80000000u,8,3,0)==FAIL && err(&a)==87);
    C(CALL(&a,KFFD_CreateFile2,PATH,0x80000000u,0,3,0)==FAIL && err(&a)==50);
    wide(&a,"C:\\Mozilla\\absent.dll"); C(OPEN(&a,0)==FAIL && err(&a)==2);
    wide(&b,"C:\\Mozilla\\msvcp140.dll"); C(OPEN(&b,0)==FAIL && err(&b)==2);
    C(!a.handles.active && !b.handles.active);
}
#define HR(code) (UINT64_C(0x80070000)|(code))
#define DEST (BUFFER+64)
#define COPY(src,dst,opts) CALL(&a,KFFD_CopyFile2,src,dst,opts)
static void immutable(void) {
    const u32 names[]={KFFD_CreateDirectoryW,KFFD_RemoveDirectoryW,KFFD_DeleteFileW,
                       KFFD_SetFileAttributesW,KFFD_CreateHardLinkW,KFFD_CreateSymbolicLinkW};
    for (unsigned j=0;j<ARRAY_LEN(names);j++) {
        C(!CALL(&a,names[j],UINT64_MAX,0,0) && err(&a)==998);
        C(!CALL(&a,names[j],TOP-1,0,0) && err(&a)==998);
        wide(&a,"");
        C(!CALL(&a,names[j],PATH) && err(&a)==123);
        wide(&a,"C:\\Mozilla\\fi*.exe");
        C(!CALL(&a,names[j],PATH) && err(&a)==123);
        wide(&a,"C:\\missing\\x");
        C(!CALL(&a,names[j],PATH) && err(&a)==3);
        wide(&a,"C:\\Mozilla\\..\\firefox.exe");
        C(!CALL(&a,names[j],PATH) && err(&a)==3);
        wide(&a,"\\\\?\\C:\\Mozilla\\firefox.exe");
        C(!CALL(&a,names[j],PATH) && err(&a)==3);
        wide(&a,"C:\\Mozilla\\firefox.exe:ads");
        C(!CALL(&a,names[j],PATH) && err(&a)==123);
        wide(&a,"C:\\Mozilla\\..");
        C(!CALL(&a,names[j],PATH) && err(&a)==123);
    }
    wide(&a,"C:\\");
    C(!CALL(&a,KFFD_CreateDirectoryW,PATH) && err(&a)==183);
    C(!CALL(&a,KFFD_RemoveDirectoryW,PATH) && err(&a)==5);
    wide(&a,"C:\\MOZILLA\\");
    C(!CALL(&a,KFFD_CreateDirectoryW,PATH) && err(&a)==183);
    C(!CALL(&a,KFFD_RemoveDirectoryW,PATH) && err(&a)==145);
    C(!CALL(&a,KFFD_SetFileAttributesW,PATH,1) && err(&a)==5);
    wide(&a,"c:\\Mozilla\\New Folder\\");
    C(!CALL(&a,KFFD_CreateDirectoryW,PATH) && err(&a)==5);
    C(!CALL(&a,KFFD_RemoveDirectoryW,PATH) && err(&a)==3);
    C(!CALL(&a,KFFD_CreateDirectoryW,PATH,TOP-8) && err(&a)==998);
    u64 sec[]={16,0,0};
    C(kwin_vm_write(a.p.vm,OUT,sec,sizeof sec));
    C(!CALL(&a,KFFD_CreateDirectoryW,PATH,OUT) && err(&a)==87);
    sec[0]=24; sec[1]=APP;
    C(kwin_vm_write(a.p.vm,OUT,sec,sizeof sec));
    C(!CALL(&a,KFFD_CreateDirectoryW,PATH,OUT) && err(&a)==50);
    sec[1]=0;
    C(kwin_vm_write(a.p.vm,OUT,sec,sizeof sec));
    C(!CALL(&a,KFFD_CreateDirectoryW,PATH,OUT) && err(&a)==5);
    wide(&a,"C:\\Mozilla\\fireFOX.exe");
    C(!CALL(&a,KFFD_CreateDirectoryW,PATH) && err(&a)==183);
    C(!CALL(&a,KFFD_RemoveDirectoryW,PATH) && err(&a)==267);
    C(!CALL(&a,KFFD_DeleteFileW,PATH) && err(&a)==5);
    C(!CALL(&a,KFFD_SetFileAttributesW,PATH,0x80) && err(&a)==5);
    C(!CALL(&a,KFFD_SetFileAttributesW,PATH,0x10) && err(&a)==50);
    C(!CALL(&a,KFFD_SetFileAttributesW,PATH,UINT32_MAX) && err(&a)==50);
    wide(&a,"absent.dll");
    C(!CALL(&a,KFFD_DeleteFileW,PATH) && err(&a)==2);
    C(!CALL(&a,KFFD_SetFileAttributesW,PATH,0x80) && err(&a)==2);
    C(!CALL(&a,KFFD_RemoveDirectoryW,PATH) && err(&a)==3);
    C(!CALL(&a,KFFD_CreateDirectoryW,PATH) && err(&a)==5);
    wide(&a,"MSVCP140.dll"); wide(&b,"MSVCP140.dll");
    C(!CALL(&a,KFFD_DeleteFileW,PATH) && err(&a)==5);
    C(!CALL(&b,KFFD_DeleteFileW,PATH) && err(&b)==2);
    C(!CALL(&a,KFFD_CreateHardLinkW,PATH,TOP) && err(&a)==998);
    C(!CALL(&a,KFFD_CreateSymbolicLinkW,PATH,TOP) && err(&a)==998);
    wide_at(&a,DEST,"absent.dll");
    C(!CALL(&a,KFFD_CreateHardLinkW,PATH,DEST) && err(&a)==2);
    C(!CALL(&a,KFFD_CreateHardLinkW,DEST,PATH) && err(&a)==5);
    C(!CALL(&a,KFFD_CreateHardLinkW,DEST,PATH,1) && err(&a)==87);
    C(!CALL(&a,KFFD_CreateHardLinkW,PATH,PATH) && err(&a)==80);
    C(!CALL(&a,KFFD_CreateSymbolicLinkW,PATH,DEST) && err(&a)==80);
    C(!CALL(&a,KFFD_CreateSymbolicLinkW,DEST,DEST) && err(&a)==5);
    C(!CALL(&a,KFFD_CreateSymbolicLinkW,DEST,PATH,2) && err(&a)==5);
    C(!CALL(&a,KFFD_CreateSymbolicLinkW,DEST,PATH,4) && err(&a)==87);
    wide(&a,"C:\\Mozilla");
    C(!CALL(&a,KFFD_CreateHardLinkW,DEST,PATH) && err(&a)==5);
    C(!CALL(&a,KFFD_CreateSymbolicLinkW,DEST,PATH,1) && err(&a)==5);
    C(kwin_process_write_error(&a.p,0xabcdef));
    C(COPY(PATH,DEST,0)==HR(5));
    wide(&a,"C:\\Mozilla\\firefox.exe");
    C(COPY(PATH,DEST,0)==HR(5));
    C(COPY(DEST,PATH,0)==HR(2));
    C(COPY(UINT64_MAX,DEST,0)==HR(998));
    C(COPY(PATH,TOP,0)==HR(998));
    C(COPY(PATH,DEST,TOP-24)==HR(998));
    u64 opt[4]={24};
    C(kwin_vm_write(a.p.vm,OUT,opt,sizeof opt));
    C(COPY(PATH,DEST,OUT)==HR(87));
    opt[0]=32; opt[1]=UINT64_MAX;
    C(kwin_vm_write(a.p.vm,OUT,opt,sizeof opt));
    C(COPY(PATH,DEST,OUT)==HR(998));
    opt[1]=0; opt[2]=APP+PG;
    C(kwin_vm_write(a.p.vm,OUT,opt,sizeof opt));
    C(COPY(PATH,DEST,OUT)==HR(50));
    opt[2]=0; opt[0]=32|(UINT64_C(2)<<32);
    C(kwin_vm_write(a.p.vm,OUT,opt,sizeof opt));
    C(COPY(PATH,DEST,OUT)==HR(50));
    opt[0]=32|(UINT64_C(1)<<32);
    C(kwin_vm_write(a.p.vm,OUT,opt,sizeof opt));
    C(COPY(PATH,DEST,OUT)==HR(5));
    wide_at(&a,DEST,"mozglue.dll");
    C(COPY(PATH,DEST,OUT)==HR(80));
    wide_at(&a,DEST,"C:\\Mozilla");
    C(COPY(PATH,DEST,OUT)==HR(183));
    wide_at(&a,DEST,"C:\\Missing\\x");
    C(COPY(PATH,DEST,OUT)==HR(3));
    wide_at(&a,DEST,"copy.exe");
    opt[1]=RET;
    const u32 yes=1;
    C(kwin_vm_write(a.p.vm,RET,&yes,4) && kwin_vm_write(a.p.vm,OUT,opt,sizeof opt));
    C(COPY(PATH,DEST,OUT)==HR(1235));
    C(err(&a)==0xabcdef && !a.handles.active && !b.handles.active);
    u64 after=FIRST(&a); C(after!=FAIL); expect(&a,0); C(CLOSE(&a,after));
    C(!CALL(&a,KFFD_DeleteFileW,DEST) && err(&a)==2);
}
#ifdef KWIN_FF_SCRATCH_TEST
#include "scratch_cases.h"
#endif
int main(int argc,char **argv) {
    C(argc==2);
    kwin_vm_test_cr3=virt_to_phys(root);
    originals(argv[1]);
    setup(&a,100,5,"C:\\Mozilla\\firefox.exe");
    setup(&b,200,2,"C:\\Mozilla\\other.exe");
    check_names(); guards(); iterate(); disk(); immutable(); files();
#ifdef KWIN_FF_SCRATCH_TEST
    scratch_cases();
#endif
    release(&a); release(&b);
    C(!live);
    for (unsigned j=0;j<KFI_MAX;j++) free(blobs[j]);
    printf("Win64 install: %u checks, 17/806 exact imports, 5 pinned file round-trips, isolated cursors, quotas and cleanup: PASS\n",tests);
}
