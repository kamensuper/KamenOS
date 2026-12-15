/* Host-only Win64 ABI regression. Uses the real process/VM, checked RX
 * gate and the same typed close/duplicate broker as the launcher. No PE
 * instructions, loader callbacks or software-installed system files. */
#include "kwin_ff_identity.h"
#include "kwin_ff_manifest.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr,"identity line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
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

struct context { struct kwin_process p; struct kwin_ff_handles h; struct kwin_ff_identity ids; };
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
    CHECK(kwin_invoke_map(vm));
    CHECK(kwin_ff_handles_enable(&s->h,vm));
    CHECK(!kwin_ff_identity_enable(&s->ids,&s->h));
    for (unsigned i=0;i<count;i++) {
        const struct kfi_asset *f=kfi_assets+i;
        const struct kfi_asset *other=kfi_assets+((i+1)%KFI_MAX);
        CHECK(!kwin_ff_identity_add(&s->ids,i+1,f->name,blobs[i],f->bytes,f->sha256));
        CHECK(!kwin_ff_identity_add(&s->ids,i,other->name,blobs[i],f->bytes,f->sha256));
        CHECK(!kwin_ff_identity_add(&s->ids,i,f->name,blobs[i],f->bytes-1,f->sha256));
        CHECK(!kwin_ff_identity_add(&s->ids,i,f->name,blobs[i],f->bytes,other->sha256));
        CHECK(!kwin_ff_identity_add(&s->ids,i,f->name,NULL,f->bytes,f->sha256));
        CHECK(!kwin_ff_identity_add(&s->ids,i,f->name,(const u8 *)"!!",f->bytes,f->sha256));
        if (i) CHECK(!kwin_ff_identity_add(&s->ids,i,f->name,blobs[0],f->bytes,f->sha256));
        CHECK(kwin_ff_identity_add(&s->ids,i,f->name,blobs[i],f->bytes,f->sha256));
        CHECK(!kwin_ff_identity_add(&s->ids,i,f->name,blobs[i],f->bytes,f->sha256));
        if (i!=1 && i!=4) CHECK(!kwin_ff_identity_enable(&s->ids,&s->h));
    }
    CHECK(!kwin_ff_identity_import(&s->ids,"kernel32.dll","CreateFileW",0));
    CHECK(kwin_ff_identity_enable(&s->ids,&s->h));
    CHECK(!kwin_ff_identity_enable(&s->ids,&s->h));
    CHECK(!kwin_ff_identity_add(&s->ids,2,kfi_assets[2].name,blobs[2],kfi_assets[2].bytes,kfi_assets[2].sha256));
    CHECK(kwin_vm_map(vm,APP,PG,KWIN_VM_R,NULL,0));
    CHECK(kwin_vm_map(vm,APP+PG,PG,RX,NULL,0));
    CHECK(kwin_vm_map(vm,LOW,PG,RW,NULL,0));
    CHECK(kwin_vm_map(vm,LOW+PG,15*PG,RW,NULL,0));
    const struct kwin_startup_request request={
        .base=KWIN_PROCESS_BASE,.image_base=APP,.image_bytes=2*PG,
        .stack_limit=LOW,.stack_top=TOP,.pid=pid,.tid=pid+1,
        .image_path="C:\\Mozilla\\firefox.exe",.directory="C:\\Mozilla"
    };
    CHECK(kwin_process_map(&s->p,vm,&request));
    CHECK(kwin_vm_sections_reserve(vm));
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
    if (kwin_ff_identity_op(op)) CHECK(kwin_ff_identity_call(&s->ids,&s->p,&r));
    else CHECK(kwin_ff_handles_call(&s->h,&s->p,&r));
    return r.rax;
}
#define OPEN(s,p) call((s),KFI_CreateFileW,(p),0,7,0,3,0x02000000,0)
#define OPEN_R(s,p) call((s),KFI_CreateFileW,(p),0x80000000u,1,0,3,0x80,0)
#define READ(s,h,p,n,c) call((s),KFI_ReadFile,(h),(p),(n),(c),0,0,0)
#define SEEK(h,n,p,from) call(&a,KFI_SetFilePointerEx,(h),(n),(p),(from),0,0,0)
#define SEARCH(dir,file,ext,n,out,part) call(&a,KFI_SearchPathW,(dir),(file),(ext),(n),(out),(part),0)
#define ATTR(s,path) call((s),KFI_GetFileAttributesW,(path),0,0,0,0,0,0)
#define ATTR_EX(s,path,level,out) call((s),KFI_GetFileAttributesExW,(path),(level),(out),0,0,0,0)
#define CLOSE(s,h) call((s),KFFH_CloseHandle,(h),0,0,0,0,0,0)
#define NT_CLOSE(s,h) call((s),KFFH_NtClose,(h),0,0,0,0,0,0)
#define EXT(s,h,cls,dst,bytes) call((s),KFI_GetFileInformationByHandleEx,(h),(cls),(dst),(bytes),0,0,0)
#define BASIC(s,h,dst) call((s),KFI_GetFileInformationByHandle,(h),(dst),0,0,0,0,0)
#define DUP(s,h,rights,flags) call((s),KFFH_DuplicateHandle,UINT64_MAX,h,UINT64_MAX,PTR,rights,0,flags)
static u32 error(struct context *s) { u32 v; CHECK(kwin_process_read_error(&s->p,&v)); return v; }
static void wide(struct context *s,const char *src) {
    u16 w[300]; unsigned n=0;
    do { CHECK(n<ARRAY_LEN(w)); w[n]=(u8)src[n]; } while (src[n++]);
    CHECK(kwin_vm_write(s->p.vm,PATH,w,2*n));
}
static void gates(void) {
    CHECK(kwin_ff_identity_import(&a.ids,"kernel32.dll","ReadFile",0)==kwin_invoke_address(0x361));
    CHECK(kwin_ff_identity_import(&a.ids,"kernel32.dll","SetFilePointerEx",0)==kwin_invoke_address(0x363));
    CHECK(kwin_ff_identity_import(&a.ids,"kernel32.dll","GetFileAttributesW",0)==kwin_invoke_address(0x366));
    CHECK(kwin_ff_identity_import(&a.ids,"kernel32.dll","GetFileAttributesExW",0)==kwin_invoke_address(0x3c7));
    CHECK(kwin_ff_identity_import(&a.ids,KFI_SEARCH_CONTRACT,"SearchPathW",0)==kwin_invoke_address(0x3c8));
    CHECK(!kwin_ff_identity_import(&a.ids,"kernel32.dll","SearchPathW",0));
    CHECK(!kwin_ff_identity_import(&a.ids,KFI_SEARCH_CONTRACT,"ReadFile",0));
    CHECK(!kwin_ff_identity_import(&a.ids,"kernel32.dll","WriteFile",0));
    CHECK(kwin_ff_identity_import(&a.ids,"kernel32.dll","CreateFileW",0)==kwin_invoke_address(0x360));
    CHECK(kwin_ff_identity_import(&a.ids,KFI_FILE_CONTRACT,"CreateFileW",0)==kwin_invoke_address(0x360));
    CHECK(kwin_ff_identity_import(&a.ids,"kernel32.dll","GetFileInformationByHandleEx",0)==kwin_invoke_address(0x37a));
    CHECK(kwin_ff_identity_import(&a.ids,"kernel32.dll","GetFileInformationByHandle",0)==kwin_invoke_address(0x37b));
    CHECK(!kwin_ff_identity_import(&a.ids,"ntdll.dll","CreateFileW",0));
    CHECK(!kwin_ff_identity_import(&a.ids,"kernel32.dll","CreateFileW",1));
    CHECK(!kwin_ff_identity_import(&a.ids,"kernel32.dll","CreateFileA",0));
    CHECK(!kwin_ff_identity_import(&a.ids,KFI_FILE_CONTRACT,"GetFileInformationByHandleEx",0));
    CHECK(!kwin_ff_identity_import(&a.ids,"api-ms-win-core-file-l1-1-1.dll","CreateFileW",0));
    CHECK(!kwin_ff_identity_op(0x100000360ULL));
    struct regs r={.rax=KFI_CreateFileW,.rip=kwin_invoke_address(KFI_CreateFileW)+7,.rsp=TOP-104,.cs=0x23};
    CHECK(!kwin_ff_identity_call(&b.ids,&a.p,&r));
    r.cs=8;
    CHECK(!kwin_ff_identity_call(&a.ids,&a.p,&r));
    r.cs=0x23; ++r.rip;
    CHECK(!kwin_ff_identity_call(&a.ids,&a.p,&r));
    --r.rip; r.rsp=TOP-40;
    CHECK(!kwin_ff_identity_call(&a.ids,&a.p,&r)); /* home slots fit; args 5..7 don't */
    r.rsp=TOP-96;
    CHECK(!kwin_ff_identity_call(&a.ids,&a.p,&r));
    r.rsp=TOP-104; r.rax=KFFH_CloseHandle; r.rip=kwin_invoke_address(KFFH_CloseHandle)+7;
    CHECK(!kwin_ff_identity_call(&a.ids,&a.p,&r));
    CHECK(!a.h.active && !b.h.active);
}
static void check_identity(struct context *s,u64 handle,unsigned slot) {
    const struct kfi_asset *f=kfi_assets+slot;
    char prefix[17]; memcpy(prefix,f->sha256,16); prefix[16]=0;
    const u64 key=strtoull(prefix,NULL,16);
    const u64 expected[3]={0x5f6e702d,key,0};
    u64 extended[3];
    u32 basic[13];
    u8 guard[60],trail;
    memset(guard,0xcc,sizeof guard);
    CHECK(kwin_vm_write(s->p.vm,OUT-1,guard,sizeof guard));
    CHECK(kwin_process_write_error(&s->p,0x1234));
    CHECK(EXT(s,handle,18,OUT,24)==1 && error(s)==0x1234);
    CHECK(kwin_vm_read(s->p.vm,extended,OUT,sizeof extended));
    CHECK(!memcmp(extended,expected,sizeof expected));
    CHECK(kwin_vm_read(s->p.vm,&trail,OUT+24,1) && trail==0xcc);
    CHECK(BASIC(s,handle,OUT)==1 && error(s)==0x1234);
    CHECK(kwin_vm_read(s->p.vm,basic,OUT,sizeof basic));
    CHECK(basic[0]==1 && basic[7]==expected[0] && !basic[8] && basic[9]==f->bytes && basic[10]==1);
    for (int j=1;j<=6;j++) CHECK(basic[j]==0);
    CHECK(((u64)basic[11]<<32 | basic[12])==key);
    CHECK(kwin_vm_read(s->p.vm,&trail,OUT-1,1) && trail==0xcc);
    CHECK(kwin_vm_read(s->p.vm,&trail,OUT+52,1) && trail==0xcc);
    /* Mirror the FileUniqueId fallback's volume + low DWORD then high DWORD. */
    u64 fallback[3]={basic[7],0,0};
    memcpy(fallback+1,basic+12,4);
    memcpy((u8 *)(fallback+1)+4,basic+11,4);
    CHECK(!memcmp(extended,fallback,sizeof extended));
}
static void identities(void) {
    for (u16 i=0;i<KFI_MAX;i++) {
        char name[64];
        snprintf(name,sizeof name,"C:\\Mozilla\\%s",kfi_assets[i].name);
        wide(&a,name);
        CHECK(kwin_process_write_error(&a.p,0x9876));
        u64 first=OPEN(&a,PATH);
        CHECK(first && first!=INVALID && error(&a)==0x9876);
        for (char *p=name;*p;p++) if (*p>='a' && *p<='z') *p-=32;
        wide(&a,name);
        u64 again=OPEN(&a,PATH);
        CHECK(again && again!=INVALID && first!=again);
        CHECK(a.h.active==2);
        check_identity(&a,first,i);
        check_identity(&a,again,i);
        CHECK(!DUP(&a,first,0x80,0) && error(&a)==5);
        CHECK(DUP(&a,first,0,2));
        u64 dup;
        CHECK(kwin_vm_read(a.p.vm,&dup,PTR,8) && dup && dup!=first);
        CHECK(CLOSE(&a,first));
        CHECK(!EXT(&a,first,18,OUT,24) && error(&a)==6);
        check_identity(&a,dup,i);
        CHECK(!BASIC(&b,dup,OUT) && error(&b)==6);
        wide(&b,name);
        u64 other=OPEN(&b,PATH);
        if (i<2) {
            CHECK(other && other!=INVALID && other!=dup);
            check_identity(&b,other,i);
            CHECK(CLOSE(&b,other));
        } else CHECK(other==INVALID && error(&b)==2);
        CHECK(!NT_CLOSE(&a,again));
        CHECK(CLOSE(&a,dup));
        CHECK(!a.h.active && !b.h.active);
    }
}
static void errors(void) {
    static const char *invalid[]={
        "", "firefox.exe", "C:\\Mozilla\\..\\firefox.exe", "C:\\Mozilla\\.\\mozglue.dll",
        "C:/Mozilla/firefox.exe", "C:\\Mozilla\\firefox.exe:stream", "C:\\Mozilla\\firefox.exe.",
        "C:\\Mozilla\\firefox.exe ", "\\\\?\\C:\\Mozilla\\firefox.exe", "\\\\.\\C:",
        "\\\\server\\share\\firefox.exe", "C:\\Mozilla\\", "C:\\Mozilla\\firefox.exe\\x",
        "D:\\Mozilla\\firefox.exe","C:\\Windows\\System32\\msvcp140.dll"
    };
    for (unsigned i=0;i<ARRAY_LEN(invalid);i++) {
        wide(&a,invalid[i]);
        CHECK(OPEN(&a,PATH)==INVALID && !a.h.active);
    }
    wide(&a,"C:\\Mozilla\\xul.dll");
    CHECK(OPEN(&a,PATH)==INVALID && error(&a)==2);
    char longpath[261]; memset(longpath,'x',260); longpath[260]=0;
    wide(&a,longpath);
    CHECK(OPEN(&a,PATH)==INVALID && error(&a)==206);
    CHECK(OPEN(&a,UINT64_MAX)==INVALID && error(&a)==998);
    CHECK(OPEN(&a,TOP-1)==INVALID && error(&a)==998);
    wide(&a,"C:\\Mozilla\\firefox.exe");
    CHECK(call(&a,0x360,PATH,1,7,0,3,0x2000000,0)==INVALID && error(&a)==5);
    CHECK(call(&a,0x360,PATH,0,8,0,3,0x2000000,0)==INVALID && error(&a)==87);
    CHECK(call(&a,0x360,PATH,0,3,0,3,0x2000000,0)==INVALID && error(&a)==50);
    CHECK(call(&a,0x360,PATH,0,7,PTR,3,0x2000000,0)==INVALID && error(&a)==50);
    CHECK(call(&a,0x360,PATH,0,7,0,2,0x2000000,0)==INVALID && error(&a)==5);
    CHECK(call(&a,0x360,PATH,0,7,0,3,0x4000000,0)==INVALID && error(&a)==50);
    CHECK(call(&a,0x360,PATH,0,7,0,3,0x2000000,1)==INVALID && error(&a)==50);
    CHECK(!a.h.active);
    const u64 event=call(&a,KFFH_CreateEventW,0,0,0,0,0,0,0);
    CHECK(event && !EXT(&a,event,18,OUT,24) && error(&a)==6);
    CHECK(!BASIC(&a,event,OUT) && error(&a)==6);
    CHECK(CLOSE(&a,event));
    const u64 h=OPEN(&a,PATH);
    CHECK(h && h!=INVALID);
    CHECK(!call(&a,KFFH_SetEvent,h,0,0,0,0,0,0));
    u8 guard[52],actual[52];
    memset(guard,0xc3,sizeof guard);
    CHECK(kwin_vm_write(a.p.vm,OUT,guard,sizeof guard));
    CHECK(!EXT(&a,h,18,OUT,23) && error(&a)==122);
    CHECK(!EXT(&a,h,0,OUT,24) && error(&a)==50);
    CHECK(kwin_vm_read(a.p.vm,actual,OUT,sizeof actual) && !memcmp(guard,actual,sizeof guard));
    CHECK(!EXT(&a,h,18,APP,24) && error(&a)==998);
    CHECK(!BASIC(&a,h,APP+PG) && error(&a)==998);
    CHECK(kwin_vm_write(a.p.vm,TOP-23,guard,23));
    CHECK(!EXT(&a,h,18,TOP-23,24) && error(&a)==998);
    CHECK(!BASIC(&a,h,TOP-23) && error(&a)==998);
    CHECK(kwin_vm_read(a.p.vm,actual,TOP-23,23) && !memcmp(guard,actual,23));
    CHECK(EXT(&a,h,18,TOP-24,0xffffffff)); /* only the 24 bytes actually returned */
    CHECK(call(&a,KFFH_SetHandleInformation,h,2,2,0,0,0,0));
    CHECK(!CLOSE(&a,h) && error(&a)==6);
    CHECK(NT_CLOSE(&a,h)==0xc0000235);
    check_identity(&a,h,0);
    CHECK(call(&a,KFFH_SetHandleInformation,h,2,0,0,0,0,0));
    CHECK(CLOSE(&a,h) && !a.h.active);
}
/* Independent byte layout for native Win64 structures. Padding is not data.
 * Exercise across real user pages and with no NUL after a counted buffer. */
#define OA (LOW+4*PG-24)
#define STR (LOW+5*PG-8)
#define NTPATH (LOW+6*PG-16)
#define FH (LOW+7*PG-8)
#define IOSB (LOW+8*PG-8)
#define NT_REQ(out,access,oa,status,share,flags) \
    call(&a,KFI_NtOpenFile,out,access,oa,status,share,flags,0)
#define NATIVE() NT_REQ(FH,0x100080,OA,IOSB,7,0x4020)
static const u64 marker=UINT64_C(0xdddddddddddddddd);
static u64 read64(u64 address) {
    u64 tmp;
    CHECK(kwin_vm_read(a.p.vm,&tmp,address,8));
    return tmp;
}
static void write64(u64 address,u64 value) {
    CHECK(kwin_vm_write(a.p.vm,address,&value,8));
}
static u64 descriptor(unsigned n,unsigned cap) {
    return UINT64_C(0xaabbccdd00000000) | ((u64)cap<<16) | n;
}
static unsigned native_path(const char *text) {
    u16 buffer[270];
    unsigned n=(unsigned)strlen(text);
    CHECK(n+1<ARRAY_LEN(buffer));
    for (unsigned i=0;i<n;i++) buffer[i]=(u8)text[i];
    buffer[n]=0x1234; /* poison: UNICODE_STRING does not promise a terminator */
    const u64 oa[6]={UINT64_C(0xcccccccc00000030),0,STR,UINT64_C(0xcccccccc00000040),0,0};
    const u64 desc[2]={descriptor(2*n,2*n),NTPATH};
    CHECK(kwin_vm_write(a.p.vm,OA,oa,sizeof oa));
    CHECK(kwin_vm_write(a.p.vm,STR,desc,sizeof desc));
    CHECK(kwin_vm_write(a.p.vm,NTPATH,buffer,2*(n+1)));
    write64(FH,marker); write64(IOSB,marker); write64(IOSB+8,marker);
    return 2*n;
}
static void native_identity(void) {
    CHECK(kwin_ff_identity_import(&a.ids,"ntdll.dll","NtOpenFile",0)==kwin_invoke_address(0x37e));
    CHECK(!kwin_ff_identity_import(&a.ids,"kernel32.dll","NtOpenFile",0));
    CHECK(!kwin_ff_identity_import(&a.ids,"ntdll.dll","NtOpenFile",12));
    CHECK(!kwin_ff_identity_import(&a.ids,"ntdll.dll","ZwOpenFile",0));
    CHECK(!kwin_ff_identity_import(&a.ids,"ntdll.dll","NtQueryInformationFile",0));
    for (unsigned i=0;i<KFI_MAX;i++) {
        char name[64];
        snprintf(name,sizeof name,"\\??\\C:\\MOZILLA\\%s",kfi_assets[i].name);
        const unsigned n=native_path(name);
        if (i==1) {
            /* Final WCHAR is the last readable byte pair in this mapping. */
            u16 tmp[64];
            CHECK(kwin_vm_read(a.p.vm,tmp,NTPATH,n));
            CHECK(kwin_vm_write(a.p.vm,TOP-n,tmp,n));
            write64(STR+8,TOP-n);
        } else if (i==2) {
            const u16 terminator=0;
            CHECK(kwin_vm_write(a.p.vm,NTPATH+n,&terminator,2));
            write64(STR,descriptor(n,n+2));
        }
        wide(&a,name+4);
        const u64 dos=OPEN(&a,PATH);
        CHECK(dos && dos!=INVALID);
        CHECK(kwin_process_write_error(&a.p,0x12345678));
        CHECK(NATIVE()==0 && error(&a)==0x12345678);
        const u64 nt=read64(FH);
        CHECK(nt && nt!=INVALID && nt!=dos && read64(IOSB)==0 && read64(IOSB+8)==1);
        CHECK(a.h.active==2);
        u64 ntdata[3],dosdata[3];
        CHECK(EXT(&a,nt,18,OUT,sizeof ntdata));
        CHECK(kwin_vm_read(a.p.vm,ntdata,OUT,sizeof ntdata));
        CHECK(EXT(&a,dos,18,OUT,sizeof dosdata));
        CHECK(kwin_vm_read(a.p.vm,dosdata,OUT,sizeof dosdata));
        CHECK(!memcmp(ntdata,dosdata,sizeof ntdata));
        check_identity(&a,nt,i);
        CHECK(!EXT(&b,nt,18,OUT,24) && error(&b)==6);
        CHECK(!DUP(&a,nt,0x100081,0) && error(&a)==5);
        CHECK(!DUP(&a,nt,0x2,0) && error(&a)==5);
        CHECK(!DUP(&a,dos,0x100080,0) && error(&a)==5);
        CHECK(call(&a,KFFH_NtDuplicateObject,UINT64_MAX,nt,UINT64_MAX,PTR,0x10000,0,0)==0xc0000022);
        CHECK(a.h.active==2);
        CHECK(DUP(&a,nt,0x80,0));
        const u64 narrow=read64(PTR);
        CHECK(!DUP(&a,narrow,0x100080,0) && error(&a)==5);
        CHECK(CLOSE(&a,dos));
        CHECK(!NT_CLOSE(&a,nt));
        check_identity(&a,narrow,i);
        CHECK(CLOSE(&a,narrow) && !a.h.active);
    }
}
static void native_errors(void) {
    const char *path="\\??\\C:\\Mozilla\\firefox.exe";
    static const char *bad[]={
        "C:\\Mozilla\\firefox.exe", "\\\\?\\C:\\Mozilla\\firefox.exe",
        "\\??\\C:\\Mozilla\\..\\firefox.exe","\\??\\C:\\Mozilla\\firefox.exe:other",
        "\\??\\UNC\\host\\share\\firefox.exe", "\\Device\\HarddiskVolume1\\Mozilla\\firefox.exe",
        "\\??\\GLOBALROOT\\Device\\HarddiskVolume1\\Mozilla\\firefox.exe",
        "\\??\\D:\\Mozilla\\firefox.exe","\\??\\C:\\Mozilla\\firefox.exe ",
        "\\??\\C:\\Mozilla\\firefox.exe.", "\\??\\C:\\Mozilla\\firefox.exe\\x"
    };
    CHECK(kwin_process_write_error(&a.p,0x6ab5));
    for (unsigned i=0;i<ARRAY_LEN(bad);i++) {
        native_path(bad[i]);
        CHECK(NATIVE()!=0 && !a.h.active && read64(FH)==marker && error(&a)==0x6ab5);
    }
    native_path("\\??\\C:\\Mozilla\\xul.dll");
    CHECK(NATIVE()==0xc0000034 && read64(FH)==marker && !a.h.active);
    CHECK(read64(IOSB)==0xc0000034 && read64(IOSB+8)==5);
    const unsigned n=native_path(path);
    CHECK(NT_REQ(TOP-7,0x100080,OA,IOSB,7,0x4020)==0xc0000005);
    CHECK(NT_REQ(FH,0x100080,OA,TOP-15,7,0x4020)==0xc0000005);
    CHECK(NT_REQ(APP,0x100080,OA,IOSB,7,0x4020)==0xc0000005);
    CHECK(NT_REQ(FH,0x100080,TOP-47,IOSB,7,0x4020)==0xc0000005);
    CHECK(NT_REQ(FH,0x100080,OA,FH+7,7,0x4020)==0xc000000d);
    CHECK(NT_REQ(FH,0x100080,OA,STR,7,0x4020)==0xc000000d);
    CHECK(NT_REQ(NTPATH+4,0x100080,OA,IOSB,7,0x4020)==0xc000000d);
    CHECK(NT_REQ(OA+8,0x100080,OA,IOSB,7,0x4020)==0xc000000d);
    CHECK(NT_REQ(FH,0x100082,OA,IOSB,7,0x4020)==0xc0000022);
    CHECK(NT_REQ(FH,0x120089,OA,IOSB,7,0x4020)==0xc0000022);
    CHECK(NT_REQ(FH,0x100080,OA,IOSB,7,0x5020)==0xc000000d);
    CHECK(NT_REQ(FH,0x100080,OA,IOSB,0,0x4020)==0xc000000d);
    CHECK(NT_REQ(FH,0x80,OA,IOSB,7,0x4020)==0xc000000d);
    CHECK(read64(FH)==marker && read64(IOSB)==marker && !a.h.active);
    const struct { u64 va, value, status; } malformed[]={
        {OA,47,0xc000000d},{OA+8,1,0xc00000bb},{OA+16,TOP-15,0xc0000005},
        {OA+24,0x240,0xc00000bb},{OA+32,OA,0xc00000bb},{OA+40,STR,0xc00000bb},
        {STR,descriptor(n-1,n),0xc0000033},{STR,descriptor(n,n-2),0xc0000033},
        {STR,descriptor(n,n+1),0xc0000033},{STR,descriptor(0,n),0xc0000033},
        {STR,descriptor(528,528),0xc0000106},{STR+8,TOP-n+1,0xc0000005},
        {STR+8,UINT64_MAX-8,0xc0000005},{NTPATH+24,0,0xc0000033}
    };
    for (unsigned i=0;i<ARRAY_LEN(malformed);i++) {
        native_path(path);
        write64(malformed[i].va,malformed[i].value);
        CHECK(NATIVE()==malformed[i].status);
        CHECK(!a.h.active && read64(FH)==marker && read64(IOSB)==marker && read64(IOSB+8)==marker);
    }
    CHECK(error(&a)==0x6ab5);
}
#define STDGET(c,n) call((c),KFI_GetStdHandle,(n),0,0,0,0,0,0)
#define STDSET(c,n,h) call((c),KFI_SetStdHandle,(n),(h),0,0,0,0,0)
#define TYPE(c,h) call((c),KFI_GetFileType,(h),0,0,0,0,0,0)
static void standard_handles(void) {
    CHECK(kwin_ff_identity_import(&a.ids,"kernel32.dll","GetStdHandle",0)==kwin_invoke_address(0x355));
    CHECK(kwin_ff_identity_import(&a.ids,"kernel32.dll","SetStdHandle",0)==kwin_invoke_address(0x3bc));
    CHECK(kwin_ff_identity_import(&a.ids,"kernel32.dll","GetFileType",0)==kwin_invoke_address(0x365));
    CHECK(!kwin_ff_identity_import(&a.ids,KFI_FILE_CONTRACT,"GetFileType",0));
    CHECK(!kwin_ff_identity_import(&a.ids,"ntdll.dll","GetStdHandle",0));
    const u64 params=a.p.layout.params, guest_link=a.p.layout.peb+0x20;
    CHECK(read64(guest_link)==params);
    const u64 before=read64(params+0x18),after=read64(params+0x38);
    for (unsigned j=0;j<3;j++) {
        const u32 n=(u32)-10-j;
        const u64 pos=params+0x20+8*j;
        CHECK(kwin_process_write_error(&a.p,0x4466));
        CHECK(!read64(pos) && !STDGET(&a,n) && error(&a)==0x4466);
        CHECK(!TYPE(&a,0) && error(&a)==6);
        const u64 opaque=UINT64_C(0xfedcba9899999999)+j;
        CHECK(STDSET(&a,n,opaque)==1 && read64(pos)==opaque && !a.h.active);
        CHECK(STDGET(&a,UINT64_C(0xffffffff00000000)|n)==opaque);
        CHECK(!STDGET(&b,n));
        CHECK(!TYPE(&a,opaque) && error(&a)==6);
        write64(pos,opaque+1);
        CHECK(STDGET(&a,n)==opaque+1);
        CHECK(STDSET(&a,n,0)==1 && !read64(pos));
    }
    CHECK(STDGET(&a,0)==INVALID && error(&a)==6);
    CHECK(STDGET(&a,-9)==INVALID && error(&a)==6);
    CHECK(!STDSET(&a,-13,marker) && error(&a)==6);
    CHECK(read64(params+0x18)==before && read64(params+0x38)==after);
    wide(&a,"C:\\Mozilla\\firefox.exe");
    const u64 h=OPEN(&a,PATH);
    CHECK(h && h!=INVALID && TYPE(&a,h)==1);
    /* Changing the guest PEB cannot redirect a kernel-mediated slot write. */
    const u64 bogus=LOW+9*PG;
    write64(bogus+0x28,marker);
    write64(guest_link,bogus);
    CHECK(STDSET(&a,-11,h) && STDGET(&a,-11)==h && read64(params+0x28)==h);
    CHECK(read64(bogus+0x28)==marker && TYPE(&a,STDGET(&a,-11))==1);
    write64(guest_link,params);
    /* A standard slot is not a duplicate or an inherited capability. */
    CHECK(a.h.active==1 && STDSET(&b,-11,h) && STDGET(&b,-11)==h);
    CHECK(!TYPE(&b,h) && error(&b)==6);
    CHECK(!call(&a,KFFH_SetHandleInformation,h,1,1,0,0,0,0));
    CHECK(CLOSE(&a,h) && STDGET(&a,-11)==h && !a.h.active);
    CHECK(!TYPE(&a,h) && error(&a)==6);
    CHECK(STDSET(&a,-11,0) && STDSET(&b,-11,0));
    const u64 event=call(&a,KFFH_CreateEventW,0,0,0,0,0,0,0);
    CHECK(event && STDSET(&a,-12,event) && STDGET(&a,-12)==event);
    CHECK(!TYPE(&a,event) && error(&a)==6);
    CHECK(STDSET(&a,-12,0) && CLOSE(&a,event) && !a.h.active);
    /* Standard slots are per process; an invalid selector updates the
     * active TEB's LastError, never the main thread's saved error. */
    CHECK(kwin_process_write_error(&a.p,0x51));
    const struct kwin_thread_view other={.teb=LOW+10*PG,.tid=2009,
                                         .stack_limit=LOW,.stack_top=TOP};
    a.p.active=&other;
    CHECK(STDSET(&a,-10,marker));
    CHECK(!STDSET(&a,123,7) && error(&a)==6);
    a.p.active=NULL;
    CHECK(error(&a)==0x51 && STDGET(&a,-10)==marker && STDSET(&a,-10,0));
    CHECK(read64(params+0x18)==before && read64(params+0x38)==after);
}
static void shared_alias(void) {
    /* Bind the same physical bytes at unrelated virtual addresses, with
     * a nonzero section offset and overlap only on the following page. */
    kwin_vm *vm=a.p.vm;
    CHECK(kwin_vm_section_init(vm,0,20,true));
    CHECK(kwin_vm_section_bind(vm,0,0,0,20,RW));
    CHECK(kwin_vm_section_bind(vm,1,0,65536,4,RW));
    const u64 x=KWIN_VM_SEC_BASE+65536+PG-4;
    const u64 y=KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES+PG-4;
    const unsigned n=native_path("\\??\\C:\\Mozilla\\firefox.exe");
    write64(x,marker); write64(x+8,marker); write64(x+16,marker);
    CHECK(read64(y)==marker && read64(y+8)==marker);
    CHECK(NT_REQ(x,0x100080,OA,y+5,7,0x4020)==0xc000000d);
    CHECK(!a.h.active && read64(y)==marker && read64(x+8)==marker && read64(y+16)==marker);
    /* Adjacent, nonoverlapping outputs in different aliases are valid. */
    CHECK(NT_REQ(x,0x100080,OA,y+8,7,0x4020)==0);
    const u64 h=read64(y);
    CHECK(h && h!=marker && !read64(x+8) && read64(x+16)==1);
    check_identity(&a,h,0);
    CHECK(CLOSE(&a,h));
    u8 copy[256],after[256];
    CHECK(kwin_vm_read(vm,copy,OA,48) && kwin_vm_write(vm,x,copy,48));
    CHECK(NT_REQ(y+16,0x100080,x,IOSB,7,0x4020)==0xc000000d);
    CHECK(kwin_vm_read(vm,after,x,48) && !memcmp(copy,after,48));
    CHECK(kwin_vm_read(vm,copy,STR,16) && kwin_vm_write(vm,x,copy,16));
    write64(OA+16,x);
    CHECK(NT_REQ(FH,0x100080,OA,y+2,7,0x4020)==0xc000000d);
    CHECK(kwin_vm_read(vm,after,x,16) && !memcmp(copy,after,16));
    CHECK(kwin_vm_read(vm,copy,NTPATH,n) && kwin_vm_write(vm,x,copy,n));
    write64(OA+16,STR); write64(STR+8,x);
    CHECK(NT_REQ(y+n-2,0x100080,OA,IOSB,7,0x4020)==0xc000000d);
    CHECK(kwin_vm_read(vm,after,x,n) && !memcmp(copy,after,n) && !a.h.active);
    wide(&a,"C:\\Mozilla\\firefox.exe");
    const u64 r=OPEN_R(&a,PATH);
    CHECK(r && r!=INVALID);
    write64(x,marker); write64(x+8,marker);
    CHECK(!READ(&a,r,x,12,y+9) && error(&a)==87);
    CHECK(!SEARCH(0,PATH,0,64,x,y+11) && error(&a)==87);
    CHECK(read64(x)==marker && read64(x+8)==marker);
    CHECK(SEEK(r,0,PTR,1) && read64(PTR)==0);
    CHECK(READ(&a,r,x,12,y+12));
    CHECK(kwin_vm_read(vm,after,y,12) && !memcmp(after,blobs[0],12));
    CHECK(CLOSE(&a,r));
    CHECK(kwin_vm_section_unbind(vm,1) && kwin_vm_section_unbind(vm,0));
}
static u32 read32(u64 address) {
    u32 tmp;
    CHECK(kwin_vm_read(a.p.vm,&tmp,address,4));
    return tmp;
}
static void putwide(u64 address,const char *src) {
    u16 w[260];
    size_t n=strlen(src);
    CHECK(n<ARRAY_LEN(w));
    for (size_t j=0;j<=n;j++) w[j]=(u8)src[j];
    CHECK(kwin_vm_write(a.p.vm,address,w,2*(n+1)));
}
static void install_read(void) {
    u8 copy[8171];
    const u64 data=LOW+PG*5-17;
    for (unsigned i=0;i<KFI_MAX;i++) {
        const struct kfi_asset *asset=kfi_assets+i;
        char path[128];
        snprintf(path,sizeof path,"C:\\Mozilla\\%s",asset->name);
        wide(&a,path); wide(&b,path);
        CHECK(ATTR(&a,PATH)==1);
        CHECK(ATTR_EX(&a,PATH,0,OUT));
        CHECK(read32(OUT)==1 && read32(OUT+32)==asset->bytes);
        for (unsigned j=1;j<=7;j++) CHECK(!read32(OUT+4*j));
        CHECK(!ATTR_EX(&a,PATH,1,OUT) && error(&a)==87);
        CHECK(!ATTR_EX(&a,PATH,0,APP) && error(&a)==998);
        if (i>=2) {
            CHECK(ATTR(&b,PATH)==UINT32_MAX && error(&b)==2);
            CHECK(OPEN_R(&b,PATH)==INVALID && error(&b)==2);
        }
        const u64 metadata=OPEN(&a,PATH),h=OPEN_R(&a,PATH),other=OPEN_R(&a,PATH);
        CHECK(h && h!=INVALID && other && other!=INVALID && h!=other);
        CHECK(!READ(&a,metadata,OUT,1,PTR) && error(&a)==5 && !read32(PTR));
        CHECK(!SEEK(metadata,0,0,0) && error(&a)==5);
        CHECK(!READ(&b,h,OUT,1,PTR) && error(&b)==6);
        CHECK(!DUP(&a,h,2,0) && error(&a)==5);
        CHECK(DUP(&a,h,0x80,0));
        const u64 narrowed=read64(PTR);
        CHECK(!READ(&a,narrowed,OUT,1,PTR) && error(&a)==5);
        CHECK(CLOSE(&a,narrowed));
        CHECK(DUP(&a,h,0,2));
        const u64 dup=read64(PTR);
        CHECK(READ(&a,h,0,0,PTR) && !read32(PTR));
        CHECK(READ(&a,h,OUT,17,PTR) && read32(PTR)==17);
        CHECK(kwin_vm_read(a.p.vm,copy,OUT,17) && !memcmp(copy,blobs[i],17));
        CHECK(SEEK(dup,0,PTR,1) && read64(PTR)==17);
        CHECK(SEEK(other,0,PTR,1) && read64(PTR)==0);
        CHECK(CLOSE(&a,h) && !READ(&a,h,OUT,1,PTR) && error(&a)==6);
        CHECK(!READ(&a,dup,TOP-1,2,PTR) && error(&a)==998 && !read32(PTR));
        CHECK(!READ(&a,dup,OUT,2,0) && error(&a)==87);
        CHECK(!READ(&a,dup,OUT,2,APP) && error(&a)==998);
        CHECK(!READ(&a,dup,OUT,2,OUT+1) && error(&a)==87);
        CHECK(!call(&a,KFI_ReadFile,dup,OUT,2,PTR,OUT+64,0,0) && error(&a)==50);
        CHECK(!SEEK(dup,7,TOP-3,0) && error(&a)==998);
        CHECK(!SEEK(dup,0,0,3) && error(&a)==87);
        CHECK(!SEEK(dup,(u64)-18,0,1) && error(&a)==131);
        CHECK(SEEK(dup,0,PTR,1) && read64(PTR)==17);
        CHECK(SEEK(dup,(u64)-17,0,1));
        /* Walk the full read-only release in unaligned, cross-page chunks.
         * The final read is intentionally short; a subsequent read hits EOF. */
        for (unsigned at=0;at<asset->bytes;) {
            u32 n=MIN((u32)sizeof copy,asset->bytes-at);
            CHECK(READ(&a,dup,data,sizeof copy,PTR) && read32(PTR)==n);
            CHECK(kwin_vm_read(a.p.vm,copy,data,n) && !memcmp(copy,blobs[i]+at,n));
            at+=n;
        }
        CHECK(READ(&a,dup,OUT,64,PTR) && !read32(PTR));
        CHECK(SEEK(dup,(u64)-19,PTR,2) && read64(PTR)==asset->bytes-19);
        CHECK(READ(&a,dup,OUT,UINT32_MAX,PTR) && read32(PTR)==19);
        CHECK(kwin_vm_read(a.p.vm,copy,OUT,19) && !memcmp(copy,blobs[i]+asset->bytes-19,19));
        CHECK(SEEK(dup,UINT64_MAX,0,0));
        CHECK(!SEEK(dup,1,0,1) && error(&a)==534);
        CHECK(SEEK(dup,0,PTR,1) && read64(PTR)==UINT64_MAX);
        CHECK(READ(&a,dup,OUT,1,PTR) && !read32(PTR));
        CHECK(CLOSE(&a,dup) && CLOSE(&a,other) && CLOSE(&a,metadata));
        CHECK(!a.h.active);
    }
}
static void install_search(void) {
    const u64 ext=PATH+64,dir=PATH+128;
    wide(&a,"FiReFoX"); putwide(ext,".Exe"); putwide(dir,"C:\\MoZiLLa\\");
    const char *path="C:\\Mozilla\\firefox.exe";
    const size_t n=strlen(path);
    write64(OUT,marker); write64(PTR,marker);
    CHECK(SEARCH(0,PATH,ext,0,0,0)==n+1);
    CHECK(SEARCH(dir,PATH,ext,n,OUT,PTR)==n+1);
    CHECK(read64(OUT)==marker && read64(PTR)==marker);
    CHECK(!SEARCH(dir,PATH,ext,n+1,OUT,APP) && error(&a)==998 && read64(OUT)==marker);
    CHECK(SEARCH(dir,PATH,ext,n+1,OUT,PTR)==n);
    CHECK(read64(PTR)==OUT+2*strlen("C:\\Mozilla\\"));
    u16 out[64];
    CHECK(kwin_vm_read(a.p.vm,out,OUT,2*(n+1)));
    for (unsigned j=0;j<=n;j++) CHECK(out[j]==(u8)path[j]);
    CHECK(SEARCH(0,OUT,ext,n+1,OUT,0)==n);
    CHECK(ATTR(&a,OUT)==1);
    putwide(dir,"C:\\Other"); CHECK(!SEARCH(dir,PATH,ext,100,OUT,0) && error(&a)==3);
    wide(&a,"..\\firefox.exe"); CHECK(!SEARCH(0,PATH,0,100,OUT,0) && error(&a)==123);
    wide(&a,"missing.dll"); CHECK(!SEARCH(0,PATH,0,100,OUT,0) && error(&a)==2);
    wide(&a,"C:\\Mozilla\\..\\firefox.exe");
    CHECK(ATTR(&a,PATH)==UINT32_MAX && error(&a)==123);
    CHECK(OPEN_R(&a,PATH)==INVALID && error(&a)==123);
    wide(&a,path);
    CHECK(call(&a,KFI_CreateFileW,PATH,0xc0000000,7,0,3,0,0)==INVALID && error(&a)==5);
    CHECK(call(&a,KFI_CreateFileW,PATH,0x80000000,1,0,2,0,0)==INVALID && error(&a)==5);
    CHECK(call(&a,KFI_CreateFileW,PATH,0x80000000,1,0,3,0x40000000,0)==INVALID && error(&a)==50);
    CHECK(call(&a,KFI_CreateFileW,PATH,0x80000000,0,0,3,0,0)==INVALID && error(&a)==50);
    CHECK(!a.h.active);
}
static void capacity(void) {
    wide(&a,"C:\\Mozilla\\mozglue.dll");
    u64 handles[KWIN_FFH_CAP];
    for (unsigned i=0;i<KWIN_FFH_CAP;i++) {
        handles[i]=OPEN(&a,PATH);
        CHECK(handles[i] && handles[i]!=INVALID);
    }
    CHECK(OPEN(&a,PATH)==INVALID && error(&a)==4 && a.h.active==KWIN_FFH_CAP);
    native_path("\\??\\C:\\Mozilla\\mozglue.dll");
    CHECK(NATIVE()==0xc000011f && read64(FH)==marker && a.h.active==KWIN_FFH_CAP);
    CHECK(CLOSE(&a,handles[3]));
    const u64 replacement=OPEN(&a,PATH);
    CHECK(replacement && replacement!=INVALID && replacement!=handles[3]);
    CHECK(!EXT(&a,handles[3],18,OUT,24) && error(&a)==6);
    check_identity(&a,replacement,1);
    /* Deliberately leave a full set of open objects for process teardown. */
}
int main(int argc,char **argv) {
    CHECK(argc==2);
    originals(argv[1]);
    kwin_vm_test_cr3=virt_to_phys(root);
    setup(&a,1001,5);
    setup(&b,2001,2);
    gates(); identities(); errors(); native_identity(); native_errors(); standard_handles();
    install_read(); install_search(); shared_alias(); capacity();
    teardown(&b); teardown(&a);
    CHECK(!live);
    for (unsigned i=0;i<KFI_MAX;i++) free(blobs[i]);
    printf("KWIN-FF identity: %u checks, 5/2 images in separate VMs, all five raw byte streams, shared cursors, exact IDs, zero live allocations.\n",checks);
    return 0;
}
