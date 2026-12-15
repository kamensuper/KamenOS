/* Host-only integration: real FalsFS volumes, VFS mount selection, guest
 * page protections and genuine file operations. No host files are opened. */
#include "kwin_files.h"
#include "desk.h"
#include <stdio.h>
#include <stdlib.h>

#define CHECK(expr) do { ++checks; if (!(expr)) { fprintf(stderr,"File check at %s:%d: %s\n",__FILE__,__LINE__,#expr); exit(1); } } while (0)
#define PG KWIN_VM_PAGE_SIZE
#define BASE 0x100000ULL
#define DATA (BASE+3*PG-15)
#define COUNT (BASE+6*PG-2)
#define RO (BASE+7*PG)
#define PATH (BASE+PG-7)
#define GUIDE "/usr/share/kwin/guide.txt"
#define NOTES "/usr/share/kwin/notes.txt"
#define GUEST_GUIDE "C:\\KamenOS\\Docs\\guide.txt"
#define GUEST_NOTES "C:\\KamenOS\\Docs\\notes.txt"
#define GENERIC_READ 0x80000000u
#define OPEN(readshare) F(CreateFileW,PATH,GENERIC_READ,(readshare),0,3,128,0)
#define F(name,...) invoke(KWF_##name,(u64[13]){__VA_ARGS__})
static unsigned checks,allocs,inject;
static int device_writes,device_reads;
static struct kwin_files files;
static kwin_vm *vm;
static u32 last_error;
static blkdev_t disk;
static ffs_t *root;
static u8 backing[FFS_BS*512];
static u8 content[KWF_BYTES+1];
static _Alignas(4096) u64 kernel_root[512];
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
void *kmalloc_try(size_t n) {
    if (inject && !--inject) return NULL;
    void *p=malloc(n); if (!p) abort(); ++allocs; return p;
}
void *kmalloc(size_t n) { void *p=kmalloc_try(n); if (!p) abort(); return p; }
void kfree(void *p) { if (p) { --allocs; free(p); } }
void klog(const char *fmt,...) { (void)fmt; abort(); }
void panic(const char *fmt,...) { (void)fmt; abort(); }
u64 clock_epoch(void) { return 1; }
static int rd(blkdev_t *d,u64 b,u32 n,void *buf) {
    if (b>d->nblocks || d->nblocks-b<n) abort();
    ++device_reads; memcpy(buf,d->mem+b*FFS_BS,(size_t)n*FFS_BS); return 0;
}
static int wr(blkdev_t *d,u64 b,u32 n,const void *buf) {
    if (b>d->nblocks || d->nblocks-b<n) abort();
    ++device_writes; memcpy(d->mem+b*FFS_BS,buf,(size_t)n*FFS_BS); return 0;
}
static void initialize(void) {
    disk=(blkdev_t){.mem=backing,.nblocks=512,.read=rd,.write=wr};
    CHECK(!ffs_format(&disk,"kwin-fixture"));
    root=ffs_mount(&disk); CHECK(root);
    vfs_mount("/",root);
    CHECK(!vfs_mkdir("/usr") && !vfs_mkdir("/usr/share") && !vfs_mkdir("/usr/share/kwin"));
    CHECK(!vfs_write_all("/usr/share/kwin/secret.txt","NO",2));
    kwin_vm_test_cr3=virt_to_phys(kernel_root);
    kwin_vm_test_efer=0x501;
    vm=kwin_vm_create(); CHECK(vm);
    for (unsigned i=0;i<7;i++) CHECK(kwin_vm_map(vm,BASE+i*PG,PG,KWIN_VM_R|KWIN_VM_W,NULL,0));
    CHECK(kwin_vm_map(vm,RO,PG,KWIN_VM_R,NULL,0));
    CHECK(!kwin_files_snapshot(&files,vm,&disk));
    CHECK(kwin_vm_seal(vm));
}
static u64 invoke(u32 op,const u64 a[13]) {
    u64 v=~0ULL;
    last_error=0xdead;
    CHECK(kwin_files_dispatch(&files,vm,op,a,&v,&last_error));
    return v;
}
static void path(const char *s) {
    u16 w[192];
    size_t i;
    for (i=0;s[i];i++) { if (i>=ARRAY_LEN(w)-1) abort(); w[i]=(u8)s[i]; }
    w[i]=0; CHECK(kwin_vm_write(vm,PATH,w,(i+1)*2));
}
static u32 returned(void) {
    u32 n; CHECK(kwin_vm_read(vm,&n,COUNT,sizeof n)); return n;
}
static u64 returned64(void) {
    u64 n; CHECK(kwin_vm_read(vm,&n,COUNT,sizeof n)); return n;
}
static void snapshot_tests(void) {
    unsigned baseline=allocs;
    for (unsigned i=0;i<sizeof content;i++) content[i]=(u8)(i*19+37);
    CHECK(!kwin_files_snapshot(&files,vm,&disk));
    CHECK(!vfs_write_all(GUIDE,content,KWF_BYTES));
    CHECK(!kwin_files_snapshot(&files,vm,&disk)); /* second file missing */
    CHECK(!files.owner && !files.docs[0].bytes && allocs==baseline);
    CHECK(!vfs_write_all(NOTES,content,KWF_BYTES+1));
    CHECK(!kwin_files_snapshot(&files,vm,&disk) && allocs==baseline);
    CHECK(!vfs_unlink(NOTES) && !vfs_mkdir(NOTES));
    CHECK(!kwin_files_snapshot(&files,vm,&disk) && allocs==baseline);
    CHECK(!vfs_unlink(NOTES) && !vfs_write_all(NOTES,"",0));
    CHECK(!kwin_files_snapshot(&files,vm,NULL));
    blkdev_t other=disk;
    CHECK(!kwin_files_snapshot(&files,vm,&other));
    disk.failed=true; CHECK(!kwin_files_snapshot(&files,vm,&disk)); disk.failed=false;
    disk.mem=NULL; CHECK(!kwin_files_snapshot(&files,vm,&disk)); disk.mem=backing;
    vfs_mount("/usr/share",root);
    CHECK(!kwin_files_snapshot(&files,vm,&disk)); /* path-shadowing mount */
    --nmounts;
    inject=1; CHECK(!kwin_files_snapshot(&files,vm,&disk) && allocs==baseline);
    inject=2; CHECK(!kwin_files_snapshot(&files,vm,&disk) && allocs==baseline);
    CHECK(kwin_files_snapshot(&files,vm,&disk) && allocs==baseline+KWF_DOCS);
    CHECK(!kwin_files_snapshot(&files,vm,&disk));
    CHECK(files.docs[0].length==KWF_BYTES && files.docs[1].length==0);
    /* Change the real RAM volume after binding. Existing readers, even
     * those opened later in this process, must see only the snapshot. */
    CHECK(!vfs_write_all(GUIDE,"CHANGED",7));
    CHECK(!vfs_unlink(NOTES));
    kwin_vm *other_vm=kwin_vm_create(); CHECK(other_vm);
    u64 args[13]={0},value;
    CHECK(!kwin_files_dispatch(&files,other_vm,KWF_CloseHandle,args,&value,&last_error));
    CHECK(!kwin_files_dispatch(&files,vm,0x368,args,&value,&last_error));
    CHECK(!kwin_files_dispatch(&files,vm,0x300,args,&value,&last_error));
    kwin_vm_destroy(other_vm);
}
static void path_tests(void) {
    static const char *invalid[]={
        "",".","..","guide.txt","C:guide.txt","D:\\KamenOS\\Docs\\guide.txt",
        "C:/KamenOS/Docs/guide.txt","C:\\KamenOS\\Docs\\guide.txt:stream",
        "C:\\KamenOS\\Docs\\..\\guide.txt","C:\\KamenOS\\Docs\\.\\guide.txt",
        "C:\\KamenOS\\Docs\\guide.txt ","C:\\KamenOS\\Docs\\guide.txt.",
        "C:\\KamenOS\\Docs\\guide.txt\\","C:\\KamenOS\\Docs\\secret.txt",
        "C:\\KamenOS\\Docs\\NUL","C:\\KamenOS\\Docs\\CON","C:\\KamenOS\\Docs\\*.txt",
        "\\\\?\\C:\\KamenOS\\Docs\\guide.txt","\\\\.\\PhysicalDrive0",
        "\\\\server\\share\\guide.txt","/usr/share/kwin/secret.txt",
        "C:\\KamenOS\\Docs\\G\x01uide.txt",
        "012345678901234567890123456789012345678901234567890123456789012345678901234567890"
    };
    for (int i=0;i<ARRAY_LEN(invalid);i++) {
        path(invalid[i]);
        CHECK(OPEN(1)==UINT64_MAX && last_error);
        CHECK(F(GetFileAttributesW,PATH)==UINT32_MAX && last_error);
    }
    path(GUEST_GUIDE);
    u16 fake=0xff35; CHECK(kwin_vm_write(vm,PATH+32,&fake,2));
    CHECK(OPEN(1)==UINT64_MAX && last_error==5);
    CHECK(F(CreateFileW,UINT64_MAX,GENERIC_READ,1,0,3,0,0)==UINT64_MAX && last_error==998);
    CHECK(F(GetFileAttributesW,RO+PG-1)==UINT32_MAX && last_error==998);
    path("c:\\KaMenOs\\doCs\\GuIdE.TxT");
    CHECK(F(GetFileAttributesW,PATH)==1 && !last_error);
    CHECK(F(CreateFileW,PATH,0x40000000,1,0,3,128,0)==UINT64_MAX && last_error==5);
    CHECK(F(CreateFileW,PATH,GENERIC_READ,1,0,2,128,0)==UINT64_MAX && last_error==5);
    CHECK(F(CreateFileW,PATH,GENERIC_READ,1,0,5,128,0)==UINT64_MAX && last_error==5);
    CHECK(F(CreateFileW,PATH,GENERIC_READ,1,0,3,0x40000000,0)==UINT64_MAX && last_error==87);
    CHECK(F(CreateFileW,PATH,GENERIC_READ,1,PATH,3,128,0)==UINT64_MAX && last_error==87);
    CHECK(F(CreateFileW,PATH,GENERIC_READ,1,0,3,128,1)==UINT64_MAX && last_error==87);
    CHECK(OPEN(8)==UINT64_MAX && last_error==87);
}
static void handle_tests(void) {
    path(GUEST_GUIDE);
    u64 a=OPEN(0);
    CHECK(kwin_files_handle_kind(a) && !kwin_files_handle_kind(a+1));
    CHECK(!kwin_files_handle_kind(0x59000000) && !kwin_files_handle_kind(0x40));
    CHECK(OPEN(1)==UINT64_MAX && last_error==32);
    path(GUEST_NOTES);
    u64 empty=OPEN(0);
    CHECK(kwin_files_handle_kind(empty) && empty!=a);
    CHECK(F(GetFileSize,empty,COUNT)==0 && !last_error && returned()==0);
    CHECK(F(ReadFile,empty,DATA,100,COUNT,0)==1 && !returned());
    CHECK(F(CloseHandle,empty) && F(CloseHandle,a));
    CHECK(!F(CloseHandle,a) && last_error==6);
    CHECK(!F(CloseHandle,0x59000000) && last_error==6);
    CHECK(!F(CloseHandle,0x40) && last_error==6);
    CHECK(!F(GetFileType,a) && last_error==6);
    CHECK(F(GetFileSize,a,COUNT)==UINT32_MAX && last_error==6);
    CHECK(!F(ReadFile,a,DATA,100,COUNT,0) && last_error==6 && !returned());
    path(GUEST_GUIDE);
    u64 slots[KWF_SLOTS];
    for (int i=0;i<KWF_SLOTS;i++) {
        slots[i]=OPEN(1);
        CHECK(kwin_files_handle_kind(slots[i]) && slots[i]!=a);
        for (int j=0;j<i;j++) CHECK(slots[j]!=slots[i]);
    }
    CHECK(OPEN(1)==UINT64_MAX && last_error==4);
    CHECK(F(CloseHandle,slots[2]));
    CHECK(OPEN(0)==UINT64_MAX && last_error==32);
    u64 next=OPEN(1);
    CHECK(kwin_files_handle_kind(next) && next!=slots[2] && !F(CloseHandle,slots[2]));
    slots[2]=next;
    for (int i=0;i<KWF_SLOTS;i++) CHECK(F(CloseHandle,slots[i]));
}
static void transfer_tests(void) {
    path(GUEST_GUIDE);
    u64 h=OPEN(1), other=OPEN(1);
    CHECK(kwin_files_handle_kind(h) && kwin_files_handle_kind(other));
    CHECK(F(GetFileType,h)==1 && F(GetFileSize,h,COUNT)==KWF_BYTES && returned()==0);
    CHECK(F(GetFileSizeEx,h,COUNT) && returned64()==KWF_BYTES);
    CHECK(!F(GetFileSizeEx,h,RO-4) && last_error==998);
    CHECK(F(GetFileSize,h,RO-2)==UINT32_MAX && last_error==998);
    CHECK(!F(ReadFile,h,DATA,2,0,0) && last_error==87);
    CHECK(!F(ReadFile,h,DATA,2,RO-2,0) && last_error==998);
    CHECK(!F(ReadFile,h,RO-1,2,COUNT,0) && last_error==998 && !returned());
    CHECK(!F(ReadFile,h,DATA,4,COUNT,1) && last_error==87 && !returned());
    CHECK(!F(ReadFile,h,DATA,4,DATA+1,0) && last_error==87);
    CHECK(!F(ReadFile,h,UINT64_MAX,2,COUNT,0) && last_error==998 && !returned());
    CHECK(F(ReadFile,h,DATA,0,COUNT,0) && !returned());
    CHECK(F(SetFilePointerEx,h,0,COUNT,1) && returned64()==0);
    CHECK(F(ReadFile,h,DATA,33,COUNT,0) && returned()==33);
    u8 got[KWF_BYTES];
    CHECK(kwin_vm_read(vm,got,DATA,33) && !memcmp(got,content,33));
    CHECK(F(SetFilePointerEx,other,0,COUNT,1) && returned64()==0);
    CHECK(F(SetFilePointerEx,h,0,COUNT,1) && returned64()==33);
    CHECK(!F(SetFilePointerEx,h,-34,COUNT,1) && last_error==131);
    CHECK(!F(SetFilePointerEx,h,INT64_MIN,COUNT,2) && last_error==131);
    CHECK(!F(SetFilePointerEx,h,0,COUNT,42) && last_error==87);
    CHECK(!F(SetFilePointerEx,h,55,RO,0) && last_error==998);
    CHECK(F(SetFilePointerEx,h,-3,COUNT,1) && returned64()==30);
    CHECK(F(SetFilePointerEx,h,-10,COUNT,2) && returned64()==KWF_BYTES-10);
    CHECK(F(ReadFile,h,DATA,3000,COUNT,0) && returned()==10);
    CHECK(kwin_vm_read(vm,got,DATA,10) && !memcmp(got,content+KWF_BYTES-10,10));
    CHECK(F(ReadFile,h,DATA,1,COUNT,0) && !returned());
    CHECK(!F(SetFilePointerEx,h,-1,COUNT,0) && last_error==131);
    CHECK(!F(SetFilePointerEx,h,INT64_MIN,COUNT,0) && last_error==131);
    CHECK(F(SetFilePointerEx,h,0,COUNT,1) && returned64()==KWF_BYTES);
    CHECK(F(SetFilePointerEx,h,INT64_MAX,COUNT,0) && returned64()==INT64_MAX);
    CHECK(!F(SetFilePointerEx,h,1,COUNT,1) && last_error==87);
    CHECK(!F(SetFilePointerEx,h,INT64_MAX,COUNT,2) && last_error==87);
    CHECK(!F(SetFilePointerEx,h,INT64_MIN,COUNT,1) && last_error==131);
    CHECK(F(SetFilePointerEx,h,0,COUNT,1) && returned64()==INT64_MAX);
    CHECK(F(SetFilePointerEx,h,INT64_MAX-KWF_BYTES,COUNT,2) && returned64()==INT64_MAX);
    CHECK(F(ReadFile,h,DATA,1,COUNT,0) && !returned());
    CHECK(F(SetFilePointerEx,h,0,0,0));
    CHECK(F(ReadFile,h,BASE+PG,UINT32_MAX,COUNT,0) && returned()==KWF_BYTES);
    CHECK(kwin_vm_read(vm,got,BASE+PG,sizeof got) && !memcmp(got,content,sizeof got));
    CHECK(F(CloseHandle,h));
    /* Leave second handle open. The next process may not reuse it. */
    kwin_files_release(&files);
    CHECK(!files.owner && !files.slots[0].handle && !files.slots[1].handle);
    CHECK(!vfs_write_all(NOTES,"RESTORED",8));
    CHECK(kwin_files_snapshot(&files,vm,&disk));
    path(GUEST_GUIDE);
    u64 fresh=OPEN(1);
    CHECK(kwin_files_handle_kind(fresh) && fresh!=other);
    CHECK(!F(CloseHandle,other) && last_error==6);
    CHECK(F(ReadFile,fresh,DATA,64,COUNT,0) && returned()==7);
    CHECK(kwin_vm_read(vm,got,DATA,7) && !memcmp(got,"CHANGED",7));
    CHECK(F(CloseHandle,fresh));
    kwin_files_release(&files);
    kwin_files_release(&files);
}
int main(void) {
    initialize();
    unsigned base=allocs;
    snapshot_tests();
    int r=device_reads,w=device_writes;
    path_tests(); handle_tests(); transfer_tests();
    CHECK(allocs==base && device_reads==r && device_writes==w);
    kwin_vm_destroy(vm);
    kfree(root->bitmap); kfree(root);
    CHECK(!allocs);
    printf("KamenOS Win64 read-only files: %u checks, real FalsFS+VFS, isolation, sharing, I/O, cleanup: PASS\n",checks);
    return 0;
}
