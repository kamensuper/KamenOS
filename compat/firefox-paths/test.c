/* Host-only Win64 ABI regression. Uses the real process/VM, checked RX
 * gate and the same typed close/duplicate broker as the launcher. No PE
 * instructions, loader callbacks or software-installed system files. */
#include "kwin_ff_paths.h"
#include "kwin_ff_identity.h"
#include "kwin_ff_manifest.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr,"path line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define PATH (LOW + PG - 3)
#define OUT  (LOW + 2 * PG - 9)
#define PTR  (LOW + 3 * PG - 2)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define INVALID UINT64_MAX
static unsigned checks,live;
static _Alignas(4096) u64 root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); CHECK(p); ++live; return p; }
void kfree(void *p) { CHECK(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; CHECK(false); }
void panic(const char *fmt,...) { (void)fmt; abort(); }

struct context { struct kwin_process p; struct kwin_ff_handles h; struct kwin_ff_identity ids; struct kwin_ff_paths paths; };
static struct context a,b;
static u8 *blobs[KFI_MAX];
static void originals(const char *directory) {
    for (unsigned i=0;i<KFI_MAX;i++) {
        char file[4096];
        int n=snprintf(file,sizeof file,"%s/%s",directory,kfi_assets[i].name);
        CHECK(n>0 && (size_t)n<sizeof file);
        FILE *fp=fopen(file,"rb");
        CHECK(fp);
        u32 bytes=kfi_assets[i].bytes;
        blobs[i]=malloc(bytes+1);
        CHECK(blobs[i] && fread(blobs[i],1,bytes+1,fp)==bytes && feof(fp) && !fclose(fp));
    }
}
static void setup(struct context *s,u32 pid,unsigned count) {
    kwin_vm *vm=kwin_vm_create();
    CHECK(vm && !kwin_ff_identity_enable(&s->ids,&s->h));
    CHECK(!kwin_ff_paths_enable(&s->paths,vm));
    CHECK(kwin_invoke_map(vm));
    CHECK(kwin_ff_paths_enable(&s->paths,vm));
    CHECK(!kwin_ff_paths_enable(&s->paths,vm));
    CHECK(kwin_ff_handles_enable(&s->h,vm));
    CHECK(!kwin_ff_identity_enable(&s->ids,&s->h));
    for (unsigned i=0;i<count;i++) {
        const struct kfi_asset *f=kfi_assets+i;
        CHECK(kwin_ff_identity_add(&s->ids,i,f->name,blobs[i],f->bytes,f->sha256));
    }
    CHECK(kwin_ff_identity_enable(&s->ids,&s->h));
    static const u16 ro[]=u"C:\\Mozilla\\firefox.exe";
    CHECK(kwin_vm_map(vm,APP,PG,KWIN_VM_R,ro,sizeof ro));
    CHECK(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    CHECK(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    CHECK(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_request request={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path="C:\\Mozilla\\firefox.exe",.directory="C:\\Mozilla"
    };
    CHECK(kwin_process_map(&s->p,vm,&request));
    CHECK(kwin_vm_seal(vm) && kwin_process_ready(&s->p));
}
static void teardown(struct context *s) {
    kwin_vm *vm=s->p.vm;
    kwin_ff_handles_release(&s->h);
    CHECK(!s->h.owner && !s->h.active);
    CHECK(!kwin_ff_identity_import(&s->ids,"kernel32.dll","CreateFileW",0));
    kwin_process_release(&s->p);
    kwin_vm_destroy(vm);
}
static u64 call(struct context *s,u32 op,u64 x,u64 y,u64 z,u64 w,u64 u,u64 v,u64 q) {
    const u64 extra[]={u,v,q};
    struct regs r={.cs=0x23,.rax=op,.rip=kwin_invoke_address(op)+7,.rsp=TOP-520,
                   .rcx=x,.rdx=y,.r8=z,.r9=w};
    CHECK(kwin_vm_write(s->p.vm,r.rsp+40,extra,sizeof extra));
    if (kwin_ff_paths_op(op)) CHECK(kwin_ff_paths_call(&s->paths,&s->p,&r));
    else if (kwin_ff_identity_op(op)) CHECK(kwin_ff_identity_call(&s->ids,&s->p,&r));
    else CHECK(kwin_ff_handles_call(&s->h,&s->p,&r));
    return r.rax;
}

static size_t units(const u16 *s) { size_t n=0; while (s[n]) ++n; return n; }
static void put(u64 dst,const u16 *s) {
    CHECK(kwin_vm_write(a.p.vm,dst,s,(units(s)+1)*2));
}
static void expect(u64 dst,const u16 *s) {
    u16 w[300];
    size_t n=(units(s)+1)*2;
    CHECK(n<=sizeof w && kwin_vm_read(a.p.vm,w,dst,n) && !memcmp(w,s,n));
}
static u64 edit(u32 op,u64 dst,u64 suffix) {
    u32 e;
    CHECK(kwin_process_write_error(&a.p,0xface7654));
    u64 rv=call(&a,op,dst,suffix,0,0,0,0,0);
    CHECK(kwin_process_read_error(&a.p,&e) && e==0xface7654);
    return rv;
}
#define REMOVE(p) edit(KFP_PathRemoveFileSpecW,p,0)
#define APPEND(p,s) edit(KFP_PathAppendW,p,s)
#define MATCH(p,s) edit(KFP_PathMatchSpecW,p,s)
#define OPEN() call(&a,KFI_CreateFileW,PATH,0,7,0,3,0x02000000,0)
static void gate(void) {
    const struct kwin_ff_paths *s=&a.paths;
    CHECK(kwin_ff_paths_import(s,"shlwapi.dll","PathRemoveFileSpecW",0)==kwin_invoke_address(0x3b9));
    CHECK(kwin_ff_paths_import(s,"shlwapi.dll","PathAppendW",0)==kwin_invoke_address(0x3ba));
    CHECK(!kwin_ff_paths_import(s,"kernel32.dll","PathAppendW",0));
    CHECK(!kwin_ff_paths_import(s,"shlwapi.dll","PathAppendW",1));
    CHECK(!kwin_ff_paths_import(s,"shlwapi.dll","PathAppendA",0));
    CHECK(!kwin_ff_paths_import(s,"shlwapi.dll","PathCanonicalizeW",0));
    CHECK(!kwin_ff_paths_op(0x1000003b9));
    CHECK(!kwin_ff_paths_op(0x3bb));
    CHECK(kwin_ff_paths_import(s,"shlwapi.dll","PathMatchSpecW",0)==kwin_invoke_address(0x3c6));
    CHECK(!kwin_ff_paths_import(s,"shlwapi.dll","PathMatchSpecA",0));
    CHECK(!kwin_ff_paths_import(s,"shlwapi.dll","PathMatchSpecExW",0));
    CHECK(!kwin_ff_paths_import(s,"shlwapi.dll","PathMatchSpecW",1));
    CHECK(!kwin_ff_paths_import(s,"kernel32.dll","PathMatchSpecW",0));
    CHECK(!kwin_ff_paths_op(UINT64_C(0x1000003c6)));
    struct regs r={.cs=0x23,.rax=KFP_PathAppendW,.rip=kwin_invoke_address(KFP_PathAppendW)+7,
                   .rsp=TOP-104,.rcx=PATH,.rdx=OUT};
    CHECK(!kwin_ff_paths_call(s,&b.p,&r));
    r.cs=8;
    CHECK(!kwin_ff_paths_call(s,&a.p,&r));
    r.cs=0x23; ++r.rip;
    CHECK(!kwin_ff_paths_call(s,&a.p,&r));
    --r.rip; ++r.rsp;
    CHECK(!kwin_ff_paths_call(s,&a.p,&r));
    r.rsp=TOP-24;
    CHECK(!kwin_ff_paths_call(s,&a.p,&r));
    struct kwin_ff_paths other={0};
    CHECK(!kwin_ff_paths_enable(&other,a.p.vm));
}
static void launch_path(void) {
    /* Start from the process's actual packed ImagePathName. This checks the
     * lexical operations and metadata access, not an MSVC resource loader. */
    u16 exe[ARRAY_LEN(u"C:\\Mozilla\\firefox.exe")];
    CHECK(kwin_vm_read(a.p.vm,exe,a.p.layout.image_path,sizeof exe));
    CHECK(!memcmp(exe,u"C:\\Mozilla\\firefox.exe",sizeof exe));
    put(PATH,exe);
    put(OUT,u"msvcp140.dll");
    CHECK(REMOVE(PATH)==1);
    expect(PATH,u"C:\\Mozilla");
    CHECK(APPEND(PATH,OUT)==1);
    expect(PATH,u"C:\\Mozilla\\msvcp140.dll");
    /* The wildcard is not a file name. Keep the original OUT suffix
     * for the negative System32 case and verify both inputs stay intact. */
    put(PTR,u"*.sys;  C:\\mozilla\\MSVCP???.DLL");
    CHECK(MATCH(PATH,PTR));
    expect(PTR,u"*.sys;  C:\\mozilla\\MSVCP???.DLL");
    expect(OUT,u"msvcp140.dll");
    expect(PATH,u"C:\\Mozilla\\msvcp140.dll");
    u64 handle=OPEN();
    CHECK(handle && handle!=INVALID);
    u16 index=0;
    CHECK(kwin_ffh_file_lookup(&a.h,handle,&index) && index==2);
    CHECK(call(&a,KFI_GetFileInformationByHandleEx,handle,18,PTR,24,0,0,0));
    u64 record[3];
    CHECK(kwin_vm_read(a.p.vm,record,PTR,sizeof record));
    CHECK(record[0]==KFI_VOLUME && record[1]==kfi_assets[2].index && !record[2]);
    CHECK(call(&a,KFFH_CloseHandle,handle,0,0,0,0,0,0));
    put(PATH,u"C:\\Windows\\System32");
    CHECK(APPEND(PATH,OUT));
    expect(PATH,u"C:\\Windows\\System32\\msvcp140.dll");
    CHECK(OPEN()==INVALID && !a.h.active); /* no substitution from app dir */
}
static void cases(void) {
    static const struct { const u16 *src,*dst; u64 rv; } remove[]={
        {u"C:\\data\\file.txt",u"C:\\data",1},
        {u"D:\\notes.txt",u"D:\\",1},
        {u"D:\\",u"D:\\",0},
        {u"\\",u"\\",0},
        {u"",u"",0},
        {u"folder\\tail\\",u"folder\\tail",1},
        {u"file",u"",1},
        {u"C:\\Program Files\\Mozilla Firefox\\firefox.exe",u"C:\\Program Files\\Mozilla Firefox",1},
        {u"C:\\\u0442\u0435\u0441\u0442\\\U0001f34e.bin",u"C:\\\u0442\u0435\u0441\u0442",1},
        {u"\\\\?\\C:\\folder",u"\\\\?\\C:\\folder",0}
    };
    for (unsigned j=0;j<ARRAY_LEN(remove);j++) {
        put(PATH,remove[j].src);
        CHECK(REMOVE(PATH)==remove[j].rv);
        expect(PATH,remove[j].dst);
    }
    static const struct { const u16 *base,*more,*expected; u64 rv; } combine[]={
        {u"C:\\",u"one",u"C:\\one",1},
        {u"C:\\folder\\",u"one\\two",u"C:\\folder\\one\\two",1},
        {u"C:\\folder",u"\\one\\two",u"C:\\folder\\one\\two",1},
        {u"C:\\folder",u"one\\two\\",u"C:\\folder\\one\\two\\",1},
        {u"base",u"child",u"base\\child",1},
        {u"",u"sub\\dir",u"sub\\dir",1},
        {u"",u"",u"\\",1},
        {u"C:\\one",u"",u"C:\\one",1},
        {u"C:\\\u011f",u"\U0001f34e.log",u"C:\\\u011f\\\U0001f34e.log",1},
        {u"C:\\one",u"..\\foo",u"C:\\one",0},
        {u"C:\\one",u".\\foo",u"C:\\one",0},
        {u"C:\\one",u"\\??\\C:\\file",u"C:\\one",0},
        {u"C:\\one",u"x:stream",u"C:\\one",0},
        {u"C:\\one",u"\\\\host\\share",u"C:\\one",0},
        {u"C:\\one",u"D:\\else",u"C:\\one",0},
        {u"C:\\one",u"a/b",u"C:\\one",0},
        {u"\\\\server\\share",u"leaf",u"\\\\server\\share",0}
    };
    for (unsigned j=0;j<ARRAY_LEN(combine);j++) {
        put(PATH,combine[j].base); put(OUT,combine[j].more);
        CHECK(APPEND(PATH,OUT)==combine[j].rv);
        expect(PATH,combine[j].expected);
        expect(OUT,combine[j].more);
    }
    put(PATH,u"C:\\base");
    CHECK(APPEND(PATH,PATH+6));
    expect(PATH,u"C:\\base\\base");
}
static void limits(void) {
    u16 longpath[261];
    for (unsigned i=0;i<260;i++) longpath[i]='a';
    longpath[260]=0;
    put(PATH,longpath);
    CHECK(!REMOVE(PATH));
    expect(PATH,longpath);
    put(OUT,u"z");
    CHECK(!APPEND(PATH,OUT));
    expect(PATH,u"");
    put(PATH,u"C:\\");
    put(OUT,longpath);
    CHECK(!APPEND(PATH,OUT));
    expect(PATH,u"");
    put(OUT,u"z");
    longpath[258]=0; put(PATH,longpath);
    CHECK(!APPEND(PATH,OUT));
    expect(PATH,u"");
    longpath[257]=0; put(PATH,longpath);
    CHECK(APPEND(PATH,OUT));
    longpath[257]='\\'; longpath[258]='z'; longpath[259]=0;
    expect(PATH,longpath);
    CHECK(REMOVE(PATH));
    longpath[257]=0;
    expect(PATH,longpath);
    put(PATH,u"C:\\folder");
    CHECK(!APPEND(PATH,0));
    CHECK(!APPEND(PATH,TOP-1));
    CHECK(!APPEND(UINT64_MAX,OUT));
    CHECK(!REMOVE(0));
    CHECK(!REMOVE(TOP-1));
    CHECK(!REMOVE(APP));
    CHECK(!APPEND(APP,OUT));
    expect(APP,u"C:\\Mozilla\\firefox.exe");
    const u16 surrogates[2]={0xd801,0};
    put(OUT,surrogates);
    CHECK(!APPEND(PATH,OUT));
    expect(PATH,u"C:\\folder");
    put(OUT,u"z");
    put(TOP-8,u"C:\\");
    CHECK(!APPEND(TOP-8,OUT));
    expect(TOP-8,u"C:\\");
    put(TOP-10,u"C:\\");
    CHECK(APPEND(TOP-10,OUT));
    expect(TOP-10,u"C:\\z");
    CHECK(REMOVE(TOP-10));
    expect(TOP-10,u"C:\\");
}
static void patterns(void) {
    static const struct { const u16 *name,*pattern; u64 rv; } cases[]={
        {u"firefox.exe",u"firefox.exe",1},
        {u"firefox.exe",u"FireFox.ExE",1},
        {u"firefox.exe",u"fox.exe",0},
        {u"firefox.exe",u"*.dll;  *.exe",1},
        {u"firefox.exe",u"**.e?e",1},
        {u"firefox.exe",u"*.e??;",1},
        {u"firefox.exe",u"*.*x",0},
        {u"firefox.exe",u"fire?fox.exe",0},
        {u"firefox.exe",u"fire*fox.exe",1},
        {u"mozglue.dll",u"*.dl?",1},
        {u"mozglue.dll",u"*.dl??",0},
        {u"mozglue.dll",u"*.dll.exe",0},
        {u"C:\\Mozilla\\firefox.exe",u"firefox.exe",0},
        {u"C:\\Mozilla\\firefox.exe",u"C:\\*\\firefox.exe",1},
        {u"C:\\Mozilla\\firefox.exe",u"***.exe",1},
        {u"vcruntime140_1.dll",u"*1*4*0*_*1*.dll",1},
        {u"vcruntime140_1.dll",u"*1*4*0*_*2*.dll",0},
        {u"README",u"*.*",1},
        {u"README",u"*.txt; *.*",1},
        {u"abc",u"ab?d",0},
        {u"abc",u"a?c;",1},
        {u"[x].dll",u"[x].dll",1},
        {u"x.dll",u"[x].dll",0},
        {u"\u03b1.dat",u"\u03b1.*",1},
        {u"\U0001f60a.dat",u"??.dat",1},
        {u"firefox.exe",u"",0},
        {u"",u"*",1},
        {u"",u"?",0}
    };
    for (unsigned i=0;i<ARRAY_LEN(cases);i++) {
        put(PATH,cases[i].name);
        put(OUT,cases[i].pattern);
        CHECK(MATCH(PATH,OUT)==cases[i].rv);
        expect(PATH,cases[i].name);
        expect(OUT,cases[i].pattern);
    }
    put(OUT,u"*.exe");
    CHECK(MATCH(APP,OUT)); /* read-only path */
    CHECK(MATCH(APP,APP)); /* no mutation even when aliased */
    CHECK(!MATCH(0,OUT));
    CHECK(!MATCH(APP,0));
    CHECK(!MATCH(INVALID-1,OUT));
    CHECK(!MATCH(APP,TOP-1));
    put(TOP-2,u"");
    put(OUT,u"*");
    CHECK(MATCH(TOP-2,OUT));
    u16 limit[261];
    for (unsigned i=0;i<260;i++) limit[i]='a';
    limit[260]=0;
    put(PATH,limit);
    CHECK(!MATCH(PATH,OUT));
    limit[259]=0;
    put(PATH,limit);
    CHECK(MATCH(PATH,OUT));
    for (unsigned i=0;i<258;i++) limit[i]=(i&1)?'a':'*';
    limit[258]='b';
    put(OUT,limit);
    CHECK(!MATCH(PATH,OUT));
    const u16 malformed[2]={0xd800,0};
    put(OUT,malformed);
    CHECK(!MATCH(PATH,OUT));
}
int main(int argc,char **argv) {
    CHECK(argc==2);
    originals(argv[1]);
    kwin_vm_test_cr3=virt_to_phys(root);
    setup(&a,1001,5);
    setup(&b,2001,2);
    gate(); launch_path(); cases(); limits(); patterns();
    teardown(&b); teardown(&a);
    CHECK(!live);
    for (unsigned i=0;i<KFI_MAX;i++) free(blobs[i]);
    printf("KWIN-FF paths: %u checks, real image path to signed MSVCP140 identity, no System32 fallback, zero live allocations.\n",checks);
    return 0;
}
