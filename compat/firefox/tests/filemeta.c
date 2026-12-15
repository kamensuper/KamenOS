/* Read pinned inputs as data only, exercise real private VM and NT handlers. */
#include "compat/firefox/kwin_ff_filemeta.h"
#include "compat/firefox/kwin_ff_manifest.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define C(x) do { ++tests; if (!(x)) { fprintf(stderr,"filemeta.c:%d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG UINT64_C(4096)
#define APP UINT64_C(0x140000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define OUT (LOW+PG-8)
#define RET (LOW+PG*3-4)
#define RX (KWIN_VM_R|KWIN_VM_X)
#define RW (KWIN_VM_R|KWIN_VM_W)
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
    struct kwin_ff_filemeta filemeta;
};
static struct scenario a,b;
static const struct pair { const char *dll, *name; u32 op; unsigned image; } pairs[]={
#include <filemeta_rows.inc>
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
    C(vm && !kwin_ff_filemeta_enable(&s->filemeta,&s->ids));
    C(kwin_invoke_map(vm) && kwin_ff_handles_enable(&s->handles,vm));
    for (unsigned j=0;j<count;j++) {
        const struct kfi_asset *asset=&kfi_assets[j];
        C(kwin_ff_identity_add(&s->ids,j,asset->name,blobs[j],asset->bytes,asset->sha256));
    }
    C(!kwin_ff_filemeta_enable(&s->filemeta,&s->ids));
    C(kwin_ff_identity_enable(&s->ids,&s->handles));
    C(kwin_ff_filemeta_enable(&s->filemeta,&s->ids));
    C(!kwin_ff_filemeta_enable(&s->filemeta,&s->ids));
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
    C(!kwin_ff_filemeta_enable(&(struct kwin_ff_filemeta){0},&s->ids));
}
static void release(struct scenario *s) {
    kwin_vm *vm=s->p.vm;
    kwin_ff_handles_release(&s->handles);
    C(!kwin_ff_filemeta_import(&s->filemeta,"kernel32.dll","SetFileTime",0));
    C(!kwin_ff_filemeta_import(&s->filemeta,"kernel32.dll","SetFileInformationByHandle",0));
    kwin_process_release(&s->p);
    kwin_vm_destroy(vm);
}
static void check_names(void) {
    unsigned totals[5]={0},hits[5]={0};
    const unsigned counts[]={324,235,185,35,27},matched[]={0,0,2,0,0};
    for (unsigned j=0;j<ARRAY_LEN(pairs);j++) {
        const struct pair e=pairs[j];
        ++totals[e.image];
        u64 va=kwin_ff_filemeta_import(&a.filemeta,e.dll,e.name,0);
        C(va==kwin_invoke_address(e.op));
        C(!kwin_ff_filemeta_import(&a.filemeta,e.dll,e.name,1));
        if (va) {
            C(kwin_ff_filemeta_op(e.op));
            C(kwin_vm_check(a.p.vm,va,KWIN_THUNK_LEN,RX) && !kwin_vm_check(a.p.vm,va,1,KWIN_VM_W));
            ++hits[e.image];
        }
    }
    for (unsigned j=0;j<5;j++) C(totals[j]==counts[j] && hits[j]==matched[j]);
    C(!kwin_ff_filemeta_import(&a.filemeta,"ntdll.dll","SetFileTime",0));
    C(!kwin_ff_filemeta_import(&a.filemeta,"kernel32.dll","SetFileTimeA",0));
    C(!kwin_ff_filemeta_import(&a.filemeta,"kernel32.dll","setfiletime",0));
    C(!kwin_ff_filemeta_import(&a.filemeta,"kernel32.dll",NULL,0));
    C(!kwin_ff_filemeta_op(UINT64_C(0x1000002f5)));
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
    else C(kwin_ff_filemeta_call(&s->filemeta,&s->p,&r));
    return r.rax;
}
#define CALL(s,op,...) issue(s,op,(const u64[6]){__VA_ARGS__})
#define TIME KFM_SetFileTime
#define META KFM_SetFileInformationByHandle
#define EXPECT(e,op,...) C(CALL(&a,op,__VA_ARGS__)==0 && err(&a)==(e))
static void guards(void) {
    struct regs r=frame(&a,TIME,0,0,0,0,0,0);
    C(!kwin_ff_filemeta_call(&a.filemeta,&b.p,&r));
    C(!kwin_ff_filemeta_call(&b.filemeta,&a.p,&r));
    C(!kwin_ff_filemeta_call(NULL,&a.p,&r));
    C(!kwin_ff_filemeta_call(&a.filemeta,NULL,&r));
    C(!kwin_ff_filemeta_call(&a.filemeta,&a.p,NULL));
    struct regs q=r; q.cs=8; C(!kwin_ff_filemeta_call(&a.filemeta,&a.p,&q));
    q=r; q.rsp++; C(!kwin_ff_filemeta_call(&a.filemeta,&a.p,&q));
    q=r; q.rsp=TOP-8; C(!kwin_ff_filemeta_call(&a.filemeta,&a.p,&q));
    q=r; q.rip++; C(!kwin_ff_filemeta_call(&a.filemeta,&a.p,&q));
    q=r; q.rax+=UINT64_C(1)<<32; C(!kwin_ff_filemeta_call(&a.filemeta,&a.p,&q));
    EXPECT(6,META,0,0,0,0);
    EXPECT(6,TIME,UINT64_MAX,0,0,0);
    u64 other=CALL(&a,KFFH_CreateEventW,0,0,0,0);
    C(other);
    EXPECT(6,META,other,0,BUFFER,40);
    EXPECT(6,TIME,other,0,0,0);
    C(CALL(&a,KFFH_CloseHandle,other));
    C(kwin_ffh_file_open_read(&b.handles,4,&other));
    C(!CALL(&b,TIME,other,0,0,0) && err(&b)==6);
    C(CALL(&b,KFFH_CloseHandle,other));
}
static void exercise(u64 h) {
    const u64 ft[3]={UINT64_C(133726567890123400),UINT64_MAX,0};
    C(kwin_vm_write(a.p.vm,OUT+3,ft,sizeof ft));
    EXPECT(5,TIME,h,OUT+3,OUT+11,OUT+19);
    EXPECT(5,TIME,h,0,0,0);
    EXPECT(5,TIME,h,OUT+3,OUT+3,OUT+3);
    EXPECT(998,TIME,h,TOP-7,0,0);
    EXPECT(998,TIME,h,0,UINT64_MAX,0);
    EXPECT(998,TIME,h,0,0,TOP);
    C(read64(&a,OUT+3)==ft[0] && read64(&a,OUT+11)==ft[1]);
    u32 record[10]={0};
    C(kwin_vm_write(a.p.vm,OUT,record,sizeof record));
    EXPECT(5,META,h,0,OUT,40);
    EXPECT(5,META,h,4,OUT,1);
    EXPECT(5,META,h,5,OUT,8);
    EXPECT(5,META,h,6,OUT,8);
    EXPECT(50,META,h,12,OUT,4);
    EXPECT(87,META,h,0,OUT,39);
    EXPECT(87,META,h,4,OUT,0);
    EXPECT(87,META,h,6,OUT,7);
    EXPECT(87,META,h,8,OUT,40);
    EXPECT(87,META,h,UINT32_MAX,OUT,40);
    EXPECT(50,META,h,21,OUT,40);
    EXPECT(998,META,h,0,TOP-39,40);
    EXPECT(998,META,h,0,0,40);
    EXPECT(998,META,h,5,UINT64_MAX,8);
    record[0]=4; record[1]=0x80000000; record[8]=129;
    C(kwin_vm_write(a.p.vm,OUT,record,sizeof record));
    EXPECT(87,META,h,0,OUT,40);
    EXPECT(87,META,h,4,OUT,1);
    EXPECT(87,META,h,5,OUT,8);
    EXPECT(87,META,h,6,OUT,8);
    EXPECT(87,META,h,12,OUT,4);
    record[0]=1; record[4]=4; record[5]=0x00420041;
    C(kwin_vm_write(a.p.vm,OUT,record,sizeof record));
    EXPECT(5,META,h,3,OUT,24);
    EXPECT(87,META,h,3,OUT,23);
    record[4]=3;
    C(kwin_vm_write(a.p.vm,OUT,record,sizeof record));
    EXPECT(87,META,h,3,OUT,24);
    record[4]=4; record[5]=0x00000041;
    C(kwin_vm_write(a.p.vm,OUT,record,sizeof record));
    EXPECT(87,META,h,3,OUT,24);
}
static void files(void) {
    for (unsigned j=0;j<KFI_MAX;j++) {
        char file[96]; int n=snprintf(file,sizeof file,"C:\\Mozilla\\%s",kfi_assets[j].name);
        C(n>0 && (size_t)n<sizeof file);
        wide(&a,file);
        u64 h=CALL(&a,KFI_CreateFileW,PATH,UINT32_C(0x80000000),1,0,3,0x80);
        C(h!=FAIL && a.handles.active==1);
        C(CALL(&a,KFI_GetFileInformationByHandle,h,BUFFER));
        C((u32)read64(&a,BUFFER+36)==kfi_assets[j].bytes);
        u8 before[52],after[52];
        C(kwin_vm_read(a.p.vm,before,BUFFER,sizeof before));
        exercise(h);
        C(CALL(&a,KFI_GetFileInformationByHandle,h,BUFFER));
        C(kwin_vm_read(a.p.vm,after,BUFFER,sizeof after) && !memcmp(before,after,sizeof after));
        C(CALL(&a,KFI_ReadFile,h,BUFFER,8,RET,0));
        C(kwin_vm_read(a.p.vm,after,BUFFER,8) && !memcmp(after,blobs[j],8));
        C(CALL(&a,KFFH_CloseHandle,h) && !a.handles.active);
        EXPECT(6,TIME,h,0,0,0);
        h=CALL(&a,KFI_CreateFileW,PATH,0,7,0,3,0x02000000);
        C(h!=FAIL && a.handles.active==1);
        EXPECT(5,TIME,h,0,0,0);
        EXPECT(5,META,h,0,BUFFER,40);
        C(CALL(&a,KFFH_CloseHandle,h) && !a.handles.active);
        EXPECT(6,META,h,0,BUFFER,40);
    }
}
/* Contract-only test with a supervisor observer. This is not a storage
 * implementation. The actual scratch volume is tested by its owner. */
struct observer { struct kwin_ffh_object file; u64 when[3],length; u32 calls,mask,error; bool remove; };
#define TEMP UINT64_C(0x410000000)
static u32 observe_view(void *arg,u64 h,u32 requested,struct kwin_ffh_object **file,const u8 **bytes,u32 *size) {
    struct observer *o=arg;
    C(!requested);
    if (h!=TEMP) return 6;
    *file=&o->file; *bytes=NULL; *size=0;
    return 0;
}
static u32 observe_times(void *arg,u64 h,const u64 *creation,const u64 *access,const u64 *write) {
    C(h==TEMP);
    struct observer *o=arg;
    if (o->error) return o->error;
    o->calls++;
    o->mask=0;
    const u64 *fields[]={creation,access,write};
    for (u32 i=0;i<3;i++) if (fields[i]) { o->mask|=1u<<i; o->when[i]=*fields[i]; }
    return 0;
}
static u32 observe_trunc(void *arg,u64 h,u64 n) {
    C(h==TEMP);
    struct observer *o=arg;
    if (o->error) return o->error;
    o->calls++; o->length=n; return 0;
}
static u32 observe_dispose(void *arg,u64 h,bool remove) {
    C(h==TEMP);
    struct observer *o=arg;
    if (o->error) return o->error;
    o->calls++; o->remove=remove; return 0;
}
static void scratch_hooks(void) {
    struct observer state={0};
    struct kwin_ff_scratch_api api={.ctx=&state,.view=observe_view,.times=observe_times,
        .truncate=observe_trunc,.dispose=observe_dispose};
    a.ids.scratch=&api;
    u64 data[5]={4567,UINT64_MAX,888,0,0};
    C(kwin_vm_write(a.p.vm,OUT,data,sizeof data));
    C(kwin_process_write_error(&a.p,0x7755));
    C(CALL(&a,TIME,TEMP,OUT,0,OUT+16)==1 && err(&a)==0x7755);
    C(state.calls==1 && state.mask==5 && state.when[0]==4567 && state.when[2]==888);
    C(CALL(&a,META,TEMP,0,OUT,40)==1 && state.mask==7 && state.when[1]==UINT64_MAX);
    C(CALL(&a,META,TEMP,6,OUT,8)==1 && state.length==4567);
    data[0]=1; data[3]=16;
    C(kwin_vm_write(a.p.vm,OUT,data,sizeof data));
    C(CALL(&a,META,TEMP,4,OUT,1)==1 && state.remove);
    EXPECT(50,META,TEMP,0,OUT,40);
    EXPECT(50,META,TEMP,5,OUT,8);
    EXPECT(998,TIME,TEMP,OUT,OUT,TOP-1);
    EXPECT(6,TIME,TEMP+1,OUT,0,0);
    state.error=5;
    EXPECT(5,TIME,TEMP,OUT,0,0);
    EXPECT(5,META,TEMP,6,OUT,8);
    EXPECT(5,META,TEMP,4,OUT,1);
    C(state.calls==4);
    a.ids.scratch=NULL;
    EXPECT(6,TIME,TEMP,0,0,0);
}
int main(int argc,char **argv) {
    C(argc==2);
    kwin_vm_test_cr3=virt_to_phys(root);
    originals(argv[1]);
    setup(&a,100,5,"C:\\Mozilla\\firefox.exe");
    setup(&b,200,2,"C:\\Mozilla\\other.exe");
    check_names(); guards(); files(); scratch_hooks();
    release(&a); release(&b);
    C(!live);
    for (unsigned j=0;j<KFI_MAX;j++) free(blobs[j]);
    printf("Win64 filemeta: %u checks, 2/806 exact imports, 5 pinned files unmodified: PASS\n",tests);
}
