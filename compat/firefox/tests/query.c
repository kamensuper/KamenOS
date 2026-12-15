/* Read pinned inputs as data only, exercise real private VM and NT handlers. */
#include "compat/firefox/kwin_ff_query.h"
#include "compat/firefox/kwin_ff_manifest.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"query.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define OUT (LOW+PG-8)
#define RET (LOW+PG*3-4)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
#define SELF UINT64_MAX
#define PROCESS KFQ_NtQueryInformationProcess
#define OBJECT KFQ_NtQueryObject
#define BAD_CLASS UINT32_C(0xc0000003)
#define SHORT     UINT32_C(0xc0000004)
#define FAULT     UINT32_C(0xc0000005)
#define BAD_FD    UINT32_C(0xc0000008)
#define BAD_ARG   UINT32_C(0xc000000d)
#define TOO_SMALL UINT32_C(0xc0000023)
#define UNSUPPORTED UINT32_C(0xc00000bb)
static unsigned tests,live;
static _Alignas(4096) u64 root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); C(p); ++live; return p; }
void kfree(void *p) { C(p && live); free(p); --live; }
void klog(const char *fmt,...) { (void)fmt; C(false); }
void panic(const char *fmt,...) { (void)fmt; abort(); }

struct scenario {
    struct kwin_process p;
    struct kwin_ff_handles handles;
    struct kwin_ff_identity ids;
    struct kwin_ff_query query;
};
static struct scenario a,b;
static const struct pair { const char *dll, *name; u32 op; unsigned image; } pairs[]={
#include <query_rows.inc>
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
    C(vm && !kwin_ff_query_enable(&s->query,&s->ids));
    C(kwin_invoke_map(vm) && kwin_ff_handles_enable(&s->handles,vm));
    for (unsigned j=0;j<count;j++) {
        const struct kfi_asset *asset=&kfi_assets[j];
        C(kwin_ff_identity_add(&s->ids,j,asset->name,blobs[j],asset->bytes,asset->sha256));
    }
    C(!kwin_ff_query_enable(&s->query,&s->ids));
    C(kwin_ff_identity_enable(&s->ids,&s->handles));
    C(kwin_ff_query_enable(&s->query,&s->ids));
    C(!kwin_ff_query_enable(&s->query,&s->ids));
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
    C(!kwin_ff_query_enable(&(struct kwin_ff_query){0},&s->ids));
}
static void release(struct scenario *s) {
    kwin_vm *vm=s->p.vm;
    kwin_ff_handles_release(&s->handles);
    C(!kwin_ff_query_import(&s->query,"ntdll.dll","NtQueryObject",0));
    C(!kwin_ff_query_import(&s->query,"ntdll.dll","NtQueryInformationProcess",0));
    kwin_process_release(&s->p);
    kwin_vm_destroy(vm);
}
static void check_names(void) {
    unsigned totals[5]={0},hits[5]={0};
    const unsigned counts[]={324,235,185,35,27},matched[]={2,0,0,0,0};
    for (unsigned j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair e=pairs[j];
        ++totals[e.image];
        u64 va=kwin_ff_query_import(&a.query,e.dll,e.name,0);
        C(va==kwin_invoke_address(e.op));
        C(!kwin_ff_query_import(&a.query,e.dll,e.name,1));
        if (va) {
            C(kwin_ff_query_op(e.op));
            C(kwin_vm_check(a.p.vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(a.p.vm,va,1,KWIN_VM_W));
            ++hits[e.image];
        }
    }
    for (unsigned j=0;j<5;j++) C(totals[j]==counts[j] && hits[j]==matched[j]);
    C(!kwin_ff_query_import(&a.query,"kernel32.dll","NtQueryObject",0));
    C(!kwin_ff_query_import(&a.query,"ntdll.dll","ZwQueryObject",0));
    C(!kwin_ff_query_import(&a.query,"ntdll.dll","NtQueryObject",12));
    C(!kwin_ff_query_import(&a.query,"ntdll.dll",NULL,0));
    C(!kwin_ff_query_import(&a.query,NULL,"NtQueryInformationProcess",0));
}
static struct regs frame(struct scenario *s,u32 op,u64 x,u64 y,u64 z,u64 w,u64 last,u64 sixth) {
    const u64 args[2]={last,sixth};
    C(kwin_vm_write(s->p.vm,TOP-104+40,args,sizeof args));
    return (struct regs){.rax=op,.rcx=x,.rdx=y,.r8=z,.r9=w,.rsp=TOP-104,
                         .cs=0x23,.ss=0x1b,.rflags=0x202,.vec=128,.rip=kwin_invoke_address(op)+7};
}
static u64 issue(struct scenario *s,u32 op,u64 h,u32 cls,u64 out,u32 cap,u64 ret) {
    struct regs r=frame(s,op,h,cls,out,cap,ret,0);
    C(kwin_ff_query_call(&s->query,&s->p,&r));
    return r.rax;
}
static u32 length(struct scenario *s) {
    u32 v;
    C(kwin_vm_read(s->p.vm,&v,RET,4));
    return v;
}
static u64 read64(struct scenario *s,u64 at) {
    u64 v;
    C(kwin_vm_read(s->p.vm,&v,at,8));
    return v;
}
static void put(struct scenario *s,u64 at,u64 v) {
    C(kwin_vm_write(s->p.vm,at,&v,8));
}
static void verify_name(u32 op,u64 h,u32 cls,const char *name) {
    u32 header=op==OBJECT && cls==2 ? 104 : 16;
    u32 count=(u32)strlen(name);
    u32 need=header+2*(count+1);
    u64 fail=(op==OBJECT && cls==1) ? TOO_SMALL : SHORT;
    C(issue(&a,op,h,cls,0,0,RET)==fail && length(&a)==need);
    put(&a,OUT,UINT64_MAX);
    C(issue(&a,op,h,cls,OUT,need-1,RET)==fail && length(&a)==need);
    C(read64(&a,OUT)==UINT64_MAX);
    C(!issue(&a,op,h,cls,OUT,need,RET) && length(&a)==need);
    C(read64(&a,OUT)==(u64)(2*count+((2*count+2)<<16)));
    C(read64(&a,OUT+8)==OUT+header);
    for (unsigned j=16;j<header;j+=8) C(!read64(&a,OUT+j));
    for (unsigned j=0;j<=count;j++) {
        u16 ch;
        C(kwin_vm_read(a.p.vm,&ch,OUT+header+2*j,2) && ch==(u16)name[j]);
    }
}
static void process_test(void) {
    struct regs r=frame(&a,PROCESS,SELF,0,OUT,48,RET,0),bad=r;
    bad.cs=8;
    C(!kwin_ff_query_call(&a.query,&a.p,&bad));
    bad=r; bad.rip++;
    C(!kwin_ff_query_call(&a.query,&a.p,&bad));
    bad=r; bad.rsp+=8;
    C(!kwin_ff_query_call(&a.query,&a.p,&bad));
    bad=r; bad.rax|=UINT64_C(1)<<32;
    C(!kwin_ff_query_call(&a.query,&a.p,&bad));
    bad=r; bad.rsp=TOP-40; /* missing fifth argument */
    C(!kwin_ff_query_call(&a.query,&a.p,&bad));
    C(!kwin_ff_query_call(&a.query,&b.p,&r));
    C(kwin_process_write_error(&a.p,0x1badc0de));
    put(&a,OUT,UINT64_MAX);
    const u64 rejected[]={0,100,200,UINT32_MAX,UINT64_MAX-1};
    for (unsigned j=0;j<ARRAY_LEN(rejected);j++)
        C(issue(&a,PROCESS,rejected[j],0,OUT,48,RET)==BAD_FD);
    for (u32 j=1;j<128;j++) if (j!=27)
        C(issue(&a,PROCESS,SELF,j,OUT,48,RET)==BAD_CLASS);
    C(read64(&a,OUT)==UINT64_MAX && !length(&a));
    C(issue(&a,PROCESS,SELF,0,0,0,RET)==SHORT && length(&a)==48);
    C(issue(&a,PROCESS,SELF,0,OUT,47,RET)==SHORT && read64(&a,OUT)==UINT64_MAX);
    C(issue(&a,PROCESS,SELF,0,OUT,48,OUT+4)==BAD_ARG && read64(&a,OUT)==UINT64_MAX);
    C(issue(&a,PROCESS,SELF,0,OUT,48,APP)==FAULT && read64(&a,OUT)==UINT64_MAX);
    C(issue(&a,PROCESS,SELF,0,TOP-32,48,0)==FAULT);
    C(issue(&a,PROCESS,SELF,0,APP,48,0)==FAULT);
    C(issue(&a,PROCESS,SELF,0,APP+PG,48,0)==FAULT);
    C(issue(&a,PROCESS,SELF,0,KWIN_VM_SEC_BASE,48,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES)==BAD_ARG);
    C(issue(&a,PROCESS,SELF,0,KWIN_VM_SEC_BASE,48,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES+47)==BAD_ARG);
    C(!read64(&a,KWIN_VM_SEC_BASE));
    C(!issue(&a,PROCESS,SELF,0,KWIN_VM_SEC_BASE,48,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES+48));
    C(read64(&a,KWIN_VM_SEC_BASE+48)==48);
    C(!issue(&a,PROCESS,SELF,0,KWIN_VM_SEC_BASE,48,RET));
    C(read64(&a,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES)==259);
    /* Guest startup metadata is not the authoritative source. */
    put(&a,a.p.layout.peb+0x20,0);
    put(&a,a.p.layout.teb+0x40,UINT64_MAX);
    put(&a,a.p.layout.params+0x68,UINT64_MAX);
    put(&a,a.p.layout.image_path,0);
    C(!issue(&a,PROCESS,SELF,0,OUT,48,0));
    C(read64(&a,OUT)==259 && read64(&a,OUT+8)==a.p.layout.peb);
    C(read64(&a,OUT+16)==1 && read64(&a,OUT+24)==8);
    C(read64(&a,OUT+32)==100 && !read64(&a,OUT+40));
    verify_name(PROCESS,SELF,27,"\\??\\C:\\Mozilla\\firefox.exe");
    C(issue(&b,PROCESS,SELF,0,OUT,48,RET)==UNSUPPORTED);
    C(issue(&b,PROCESS,SELF,27,OUT,120,RET)==UNSUPPORTED);
    u32 e=0;
    C(kwin_process_read_error(&a.p,&e) && e==0x1badc0de);
}
static void close_handle(u64 handle) {
    struct regs r=frame(&a,KFFH_NtClose,handle,0,0,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && !r.rax);
    C(issue(&a,OBJECT,handle,1,OUT,128,RET)==BAD_FD);
    C(issue(&a,OBJECT,handle,2,OUT,128,RET)==BAD_FD);
}
static void object_test(void) {
    struct regs r=frame(&a,KFFH_CreateEventW,0,0,1,0,0,0);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r) && r.rax);
    u64 event=r.rax;
    C(issue(&a,PROCESS,event,0,OUT,48,RET)==BAD_FD);
    C(issue(&b,OBJECT,event,1,OUT,120,RET)==BAD_FD);
    C(issue(&a,OBJECT,SELF,1,OUT,120,RET)==BAD_FD);
    C(issue(&a,OBJECT,event,0,OUT,120,RET)==BAD_CLASS);
    C(issue(&a,OBJECT,event,3,OUT,120,RET)==BAD_CLASS);
    C(issue(&a,OBJECT,event,1,0,0,RET)==TOO_SMALL && length(&a)==16);
    C(!issue(&a,OBJECT,event,1,OUT,16,RET));
    C(!read64(&a,OUT) && !read64(&a,OUT+8));
    verify_name(OBJECT,event,2,"Event");
    bool ready=false;
    C(kwin_ff_event_try(&a.handles,event,&ready) && ready);
    C(kwin_ff_event_try(&a.handles,event,&ready) && !ready);
    close_handle(event);
    u64 section;
    C(kwin_ffh_section_open(&a.handles,0,6,&section));
    verify_name(OBJECT,section,2,"Section");
    C(!issue(&a,OBJECT,section,1,OUT,16,0));
    C(!read64(&a,OUT) && !read64(&a,OUT+8));
    close_handle(section);
    for (u16 i=0;i<KFI_MAX;i++) {
        char expected[128];
        C(snprintf(expected,sizeof expected,"\\??\\C:\\Mozilla\\%s",kfi_assets[i].name)>0);
        u64 file;
        C(kwin_ffh_file_open(&a.handles,i,0,&file));
        verify_name(OBJECT,file,2,"File");
        verify_name(OBJECT,file,1,expected);
        /* The kernel's counted name must round-trip to the SAME registered
         * installation slot through NtOpenFile's real native object path. */
        const u64 attrs[6]={48,0,OUT,0x40,0,0};
        C(kwin_vm_write(a.p.vm,OUT+512,attrs,sizeof attrs));
        r=frame(&a,KFI_NtOpenFile,OUT+600,0x100080,OUT+512,OUT+616,7,0x4020);
        C(kwin_ff_identity_call(&a.ids,&a.p,&r) && !r.rax);
        u64 reopened=read64(&a,OUT+600);
        u16 j;
        C(reopened!=file && kwin_ffh_file_lookup(&a.handles,reopened,&j) && i==j);
        close_handle(file);
        verify_name(OBJECT,reopened,1,expected);
        close_handle(reopened);
    }
    u64 unregistered;
    C(kwin_ffh_file_open(&b.handles,3,0,&unregistered));
    C(issue(&b,OBJECT,unregistered,2,OUT,120,RET)==BAD_FD);
    C(issue(&b,OBJECT,unregistered,1,OUT,120,RET)==BAD_FD);
    C(!a.handles.active);
}
int main(int argc,char **argv) {
    C(argc==2);
    kwin_vm_test_cr3=virt_to_phys(root);
    originals(argv[1]);
    setup(&a,100,5,"C:\\Mozilla\\firefox.exe");
    setup(&b,200,2,"C:\\Mozilla\\other.exe");
    check_names();
    process_test();
    object_test();
    release(&a);
    release(&b);
    C(!live);
    for (unsigned j=0;j<KFI_MAX;j++) free(blobs[j]);
    printf("NtQueryInformationProcess + NtQueryObject: PASS %u (2/324 direct EXE, 0/482 DLL rows).\n",tests);
    puts("Self only, immutable identity, type/name isolation and all five NtOpenFile round-trips; no PE execution.");
}

