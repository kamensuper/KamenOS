/* Host-only Win64 API checks against both authenticated release inputs.
 * No modified file is saved, no PE instruction or callback is entered. */
#include "kwin_version.h"
#include <stdio.h>
#include <stdlib.h>

#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr,"version test line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
#define PG KWIN_VM_PAGE_SIZE
#define BASE 0x100000ULL
#define PATH (BASE+PG-7)
#define KEY (BASE+2*PG-1)
#define DEST (BASE+3*PG-54)
#define PTR (BASE+4*PG-3)
#define COUNT (BASE+5*PG-1)
#define LIMIT (BASE+6*PG)
#define STACK (BASE+0x100-8)
static _Alignas(4096) u64 kernel_root[512];
static unsigned checks,allocs;
u64 kwin_vm_test_cr3,kwin_vm_test_cr4,kwin_vm_test_efer;
bool kwin_vm_test_nx=true;
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p=malloc(n); if (!p) abort(); ++allocs; return p; }
void kfree(void *p) { if (p) { --allocs; free(p); } }
void klog(const char *fmt,...) { (void)fmt; abort(); }
void panic(const char *fmt,...) { (void)fmt; abort(); }
static struct kwin_versions versions;
static kwin_vm *vm;
static u32 err;
static u8 *files[2];
static struct kwin_pe_plan plan[2];
/* Offsets obtained by independent inspection of the original PE resource
 * directories, ONLY for tests. The provider derives all offsets and values. */
static const struct { u32 size,offset,bytes,company,company_chars,build; } oracle[]={
    {1081984,0x104198,996,0x104318,20,0x104518},
    { 736384,0x0b0368,784,0x0b0480,19,0x0b0614}
};
static void wide(u64 dst,const char *src) {
    u16 w[128]; size_t n=0;
    do { CHECK(n<128); w[n]=(u8)src[n]; } while(src[n++]);
    CHECK(kwin_vm_write(vm,dst,w,n*2));
}
static u64 read64(u64 addr) { u64 x; CHECK(kwin_vm_read(vm,&x,addr,8)); return x; }
static u32 read32(u64 addr) { u32 x; CHECK(kwin_vm_read(vm,&x,addr,4)); return x; }
static struct regs gate(u32 op,u64 a,u64 b,u64 c,u64 d) {
    return (struct regs){.cs=0x23,.rax=op,.rcx=a,.rdx=b,.r8=c,.r9=d,
                         .rip=kwin_invoke_address(op)+7,.rsp=STACK};
}
static u64 call(u32 op,u64 a,u64 b,u64 c,u64 d) {
    struct regs r=gate(op,a,b,c,d);
    err=123;
    CHECK(kwin_version_call(&versions,vm,&r,&err));
    return r.rax;
}
#define SIZE(path,handle) call(KVER_GetFileVersionInfoSizeW,path,handle,0,0)
#define GET(path,bytes,dst) call(KVER_GetFileVersionInfoW,path,0x11223344,bytes,dst)
#define QUERY(blob,key,pointer,length) call(KVER_VerQueryValueW,blob,key,pointer,length)
static void source(int slot,const char *name) {
    FILE *f=fopen(name,"rb");
    CHECK(f);
    u32 size=oracle[slot].size;
    u8 *p=files[slot]=malloc(size+1);
    CHECK(p && fread(p,1,size+1,f)==size && feof(f) && !fclose(f));
    CHECK(!kwin_pe_parse(p,size,&plan[slot]));
    struct kwin_pe_plan *m=&plan[slot];
    CHECK(!kwin_version_add(&versions,1-slot,m,p,size));
    CHECK(!kwin_version_add(&versions,slot,m,p,oracle[slot].offset+10));
    CHECK(!kwin_version_add(&versions,slot,m,p,63));
    CHECK(!kwin_version_add(&versions,slot,m,NULL,size));
    CHECK(!kwin_version_add(&versions,slot,NULL,p,size));
    CHECK(!kwin_version_add(&versions,2,m,p,size));
    u32 raw=oracle[slot].offset;
    u8 *copy=malloc(size);
    CHECK(copy);
    memcpy(copy,p,size);
    /* Conflicting resource ID, invalid value type, broken signature,
     * malformed UTF-16 terminator and inconsistent translation. */
    u32 offsets[]={raw,raw+4,raw+6,raw+40,raw+90+2,raw+oracle[slot].bytes-1};
    for (int i=0;i<ARRAY_LEN(offsets);i++) {
        copy[offsets[i]]^=0x80;
        CHECK(!kwin_version_add(&versions,slot,m,copy,size));
        CHECK(!versions.file[slot].data);
        copy[offsets[i]]^=0x80;
    }
    free(copy);
    CHECK(kwin_version_add(&versions,slot,m,p,size));
    CHECK(!kwin_version_add(&versions,slot,m,p,size));
    CHECK(versions.file[slot].data==p+raw && versions.file[slot].bytes==oracle[slot].bytes);
    CHECK(versions.file[slot].fields==11 && versions.file[slot].root==40);
}
static void setup(void) {
    kwin_vm_test_cr3=virt_to_phys(kernel_root);
    kwin_vm_test_efer=0x501;
    vm=kwin_vm_create(); CHECK(vm);
    CHECK(!kwin_version_enable(&versions,vm));
    CHECK(!kwin_version_import(&versions,KWIN_VER_QUERY_CONTRACT,"VerQueryValueW",0));
    CHECK(kwin_invoke_map(vm));
    for (unsigned i=0;i<6;i++) CHECK(kwin_vm_map(vm,BASE+i*PG,PG,KWIN_VM_R|KWIN_VM_W,NULL,0));
    CHECK(kwin_vm_map(vm,LIMIT,PG,KWIN_VM_R,NULL,0));
    CHECK(kwin_version_enable(&versions,vm) && !kwin_version_enable(&versions,vm));
    CHECK(kwin_version_import(&versions,KWIN_VER_FILE_CONTRACT,"GetFileVersionInfoSizeW",0)==kwin_invoke_address(KVER_GetFileVersionInfoSizeW));
    CHECK(kwin_version_import(&versions,"API-MS-WIN-CORE-VERSION-L1-1-1.DLL","GetFileVersionInfoW",0)==kwin_invoke_address(KVER_GetFileVersionInfoW));
    CHECK(kwin_version_import(&versions,KWIN_VER_QUERY_CONTRACT,"VerQueryValueW",0)==kwin_invoke_address(KVER_VerQueryValueW));
    CHECK(!kwin_version_import(&versions,KWIN_VER_FILE_CONTRACT,"VerQueryValueW",0));
    CHECK(!kwin_version_import(&versions,KWIN_VER_QUERY_CONTRACT,"GetFileVersionInfoW",0));
    CHECK(!kwin_version_import(&versions,KWIN_VER_QUERY_CONTRACT,"VerQueryValueW",1));
    CHECK(!kwin_version_import(&versions,KWIN_VER_QUERY_CONTRACT,"VerQueryValueA",0));
    CHECK(!kwin_version_import(&versions,"version.dll","VerQueryValueW",0));
    struct regs r=gate(KVER_GetFileVersionInfoSizeW,PATH,0,0,0);
    CHECK(!kwin_version_call(&versions,vm,&r,&err));
    CHECK(kwin_vm_sections_reserve(vm));
    CHECK(kwin_vm_seal(vm));
    kwin_vm *foreign=kwin_vm_create();
    CHECK(foreign && !kwin_version_call(&versions,foreign,&r,&err));
    kwin_vm_destroy(foreign);
    CHECK(!kwin_version_call(&versions,vm,&r,NULL));
    r.cs=0x8; CHECK(!kwin_version_call(&versions,vm,&r,&err)); r.cs=0x23;
    r.rip++; CHECK(!kwin_version_call(&versions,vm,&r,&err));
    r.rip--; r.rsp++; CHECK(!kwin_version_call(&versions,vm,&r,&err));
    r.rsp=LIMIT+8; CHECK(!kwin_version_call(&versions,vm,&r,&err));
    r=gate(0x372,0,0,0,0); CHECK(!kwin_version_call(&versions,vm,&r,&err));
}
static void reject_paths(void) {
    const char *invalid[]={"","firefox.exe","C:\\Mozilla\\xul.dll",
        "C:\\Mozilla\\..\\firefox.exe","D:\\Mozilla\\firefox.exe",
        "C:\\Mozilla\\firefox.exe:extra","C:/Mozilla/firefox.exe",
        "C:\\Mozilla\\dependentlibs.list","\\\\server\\path","C:\\Mozilla\\mozglue.dll "};
    for (int i=0;i<ARRAY_LEN(invalid);i++) {
        wide(PATH,invalid[i]);
        CHECK(!SIZE(PATH,COUNT) && err==(i?2u:87u) && read32(COUNT)==0);
        CHECK(!GET(PATH,260,DEST) && err==(i?2u:87u));
    }
    CHECK(!SIZE(0,0) && err==87);
    CHECK(!SIZE(UINT64_MAX,0) && err==998);
    CHECK(!GET(UINT64_MAX,8,DEST) && err==998);
}
static void verify(int slot) {
    const u8 *data=files[slot]+oracle[slot].offset;
    u32 n=oracle[slot].bytes;
    wide(PATH,slot?"C:\\Mozilla\\mozglue.dll":"c:\\MOZILLA\\FIREFOX.EXE");
    CHECK(kwin_vm_write(vm,COUNT,"ABCD",4));
    CHECK(SIZE(PATH,COUNT)==n && !err && !read32(COUNT));
    CHECK(SIZE(PATH,0)==n && !err);
    CHECK(!SIZE(PATH,LIMIT) && err==998);
    CHECK(!GET(PATH,n,0) && err==87);
    CHECK(!GET(PATH,0,DEST) && err==122);
    CHECK(kwin_vm_write(vm,LIMIT-4,"ABCD",4));
    CHECK(!GET(PATH,n,LIMIT-4) && err==998 && read32(LIMIT-4)==0x44434241);
    u8 buffer[4097];
    memset(buffer,0xff,sizeof buffer);
    CHECK(kwin_vm_write(vm,DEST,buffer,sizeof buffer));
    CHECK(GET(PATH,10,DEST)==1 && !err);
    CHECK(kwin_vm_read(vm,buffer,DEST,11) && !memcmp(buffer,data,10) && buffer[10]==255);
    wide(KEY,"\\");
    CHECK(!QUERY(DEST,KEY,PTR,COUNT) && err==1812);
    CHECK(GET(PATH,UINT64_MAX,DEST)==1 && !err);
    CHECK(kwin_vm_read(vm,buffer,DEST,n+1) && !memcmp(buffer,data,n) && buffer[n]==255);
    CHECK(QUERY(DEST,KEY,PTR,COUNT)==1 && !err);
    CHECK(read64(PTR)==DEST+40 && read32(COUNT)==52);
    CHECK(read32(read64(PTR))==0xfeef04bd);
    wide(KEY,"\\VarFileInfo\\Translation");
    CHECK(QUERY(DEST,KEY,PTR,COUNT) && !err);
    CHECK(read64(PTR)==DEST+n-4 && read32(COUNT)==4);
    u32 trans=read32(read64(PTR));
    CHECK(trans==0x04b00000);
    wide(KEY,"\\StringFileInfo\\000004B0\\CompanyName");
    CHECK(QUERY(DEST,KEY,PTR,COUNT) && !err);
    CHECK(read32(COUNT)==oracle[slot].company_chars);
    CHECK(read64(PTR)==DEST+oracle[slot].company-oracle[slot].offset);
    wide(KEY,"\\stringfileinfo\\000004b0\\BUILDID");
    CHECK(QUERY(DEST,KEY,PTR,COUNT) && !err);
    CHECK(read32(COUNT)==15 && read64(PTR)==DEST+oracle[slot].build-oracle[slot].offset);
    wide(KEY,"\\StringFileInfo\\000004b0\\FileVersion");
    CHECK(QUERY(DEST,KEY,PTR,COUNT) && read32(COUNT)==6);
    wide(KEY,"\\StringFileInfo\\000004b0\\Comments");
    CHECK(QUERY(DEST,KEY,PTR,COUNT) && read32(COUNT)==1);
    wide(KEY,"\\StringFileInfo\\000004b0\\NotPresent");
    CHECK(!QUERY(DEST,KEY,PTR,COUNT) && err==1814);
    wide(KEY,"\\StringFileInfo\\040904b0\\CompanyName");
    CHECK(!QUERY(DEST,KEY,PTR,COUNT) && err==1814);
    wide(KEY,"\\");
    CHECK(!QUERY(DEST,KEY,PTR,PTR+2) && err==87);
    CHECK(!QUERY(DEST,KEY,DEST,COUNT) && err==87);
    CHECK(!QUERY(DEST,KEY,PTR,DEST+1) && err==87);
    CHECK(kwin_vm_write(vm,PTR,"ABCDEFGH",8));
    CHECK(!QUERY(DEST,KEY,PTR,LIMIT-1) && err==998 && read64(PTR)==0x4847464544434241ull);
    CHECK(!QUERY(DEST,KEY,LIMIT,COUNT) && err==998);
    CHECK(!QUERY(DEST,UINT64_MAX,PTR,COUNT) && err==998);
    CHECK(!QUERY(UINT64_MAX,KEY,PTR,COUNT) && err==998);
    CHECK(kwin_vm_write(vm,DEST+n-1,"x",1));
    CHECK(!QUERY(DEST,KEY,PTR,COUNT) && err==1812);
    /* A caller-owned copy is valid; the returned pointer must be relative
     * to that copy, not the original guest or host address. */
    CHECK(kwin_vm_write(vm,LIMIT-n,data,n));
    CHECK(QUERY(LIMIT-n,KEY,PTR,COUNT) && read64(PTR)==LIMIT-n+40);
}
static void shared_alias(void) {
    const u32 rw=KWIN_VM_R|KWIN_VM_W;
    CHECK(kwin_vm_section_init(vm,0,20,true));
    CHECK(kwin_vm_section_bind(vm,0,0,0,20,rw));
    CHECK(kwin_vm_section_bind(vm,1,0,65536,4,rw));
    const u64 x=KWIN_VM_SEC_BASE+65536+PG-4;
    const u64 y=KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES+PG-4;
    wide(KEY,"\\");
    for (unsigned i=0;i<2;i++) {
        const u32 n=oracle[i].bytes;
        const u8 *data=files[i]+oracle[i].offset;
        u8 buf[1024];
        CHECK(kwin_vm_write(vm,x,data,n));
        CHECK(kwin_vm_read(vm,buf,y,n) && !memcmp(buf,data,n));
        CHECK(!QUERY(x,KEY,y+40,COUNT) && err==87);
        CHECK(!QUERY(x,KEY,PTR,y+n-2) && err==87);
        CHECK(kwin_vm_read(vm,buf,x,n) && !memcmp(buf,data,n));
        CHECK(kwin_vm_write(vm,DEST,data,n));
        CHECK(!QUERY(DEST,KEY,x,y+5) && err==87);
        CHECK(kwin_vm_read(vm,buf,y,n) && !memcmp(buf,data,n));
        CHECK(QUERY(x,KEY,x+1200,y+1208) && !err);
        CHECK(read64(y+1200)==x+40 && read32(x+1208)==52);
    }
    CHECK(kwin_vm_section_unbind(vm,1) && kwin_vm_section_unbind(vm,0));
}
int main(int argc,char **argv) {
    CHECK(argc==3);
    source(0,argv[1]); source(1,argv[2]);
    setup(); reject_paths(); verify(0); verify(1); shared_alias();
    kwin_vm_destroy(vm);
    free(files[0]); free(files[1]);
    CHECK(!allocs);
    printf("Win64 RT_VERSION: %u checks, two genuine blobs, metadata queries, exact output, guest guards, cleanup PASS. No PE entered.\n",checks);
    return 0;
}

