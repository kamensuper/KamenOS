/* Host-only fixture with KamenOS' real private profile, COM ownership map,
 * Win64 argument frame and five independently authenticated inputs. */
#include "kwin_ff_folders.h"
#include "kwin_ff_scratch_private.h"
#include "kwin_ff_manifest.h"
#include "test_crt_shared.h"
static struct kwin_ff_scratch volume;
static struct kwin_ff_folders folders;
static struct kwin_ff_identity ids;
static struct kwin_ff_handles handles;
static u8 *assets[KFI_MAX];
static const struct expected {
    u32 csidl,part1;
    u16 part2,part3;
    u8 rest[8];
    const char *path;
} known[]={
    {0x1a,0x3eb685db,0x65f9,0x4cf6,{0xa0,0x3a,0xe3,0xef,0x65,0x72,0x9f,0x3d},
     "C:\\KamenOS\\AppData\\Roaming"},
    {0x1c,0xf1b32785,0x6fba,0x4fcf,{0x9d,0x55,0x7b,0x8e,0x7f,0x15,0x70,0x91},
     "C:\\KamenOS\\AppData\\Local"},
    {0x28,0x5e6c858f,0x0e22,0x4760,{0x9a,0xfe,0xea,0x33,0x17,0xb6,0x71,0x73},
     "C:\\KamenOS"}
};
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
    CHECK(!kwin_ff_folders_enable(&folders,vm,&ids));
    CHECK(kfs_storage_enable(&volume,&ids));
    CHECK(kwin_ff_folders_enable(&folders,vm,&ids) && !kwin_ff_folders_enable(&folders,vm,&ids));
    CHECK(kwin_vm_check(vm,KFF_FOLDERS_BASE,KFF_FOLDERS_BYTES,RW));
    CHECK(!kwin_vm_check(vm,KFF_FOLDERS_BASE,1,KWIN_VM_X));
    seal();
}
static u64 call(u32 op,u64 a,u64 b,u64 c,u64 d,u64 e) {
    struct regs r=frame(op,a,b,c,d);
    r.rsp=TOP-56;
    put(r.rsp+40,&e,8);
    CHECK(kwin_ff_folders_call(&folders,&proc,&r));
    return r.rax;
}
static u64 retrieve(u64 ptr,u64 flags,u64 token,u64 output) {
    return call(KFFD_SHGetKnownFolderPath,ptr,flags,token,output,0);
}
static u64 legacy(u64 id,u64 token,u64 style,u64 result) {
    return call(KFFD_SHGetFolderPathW,0,id,token,style,result);
}
static bool release(u64 addr) {
    struct regs r=frame(KFFD_CoTaskMemFree,addr,0,0,0);
    return kwin_ff_folders_call(&folders,&proc,&r);
}
static void realpath_case(const struct expected *f) {
    put(A,&f->part1,16);
    CHECK(!retrieve(A,0,0,DATA));
    u64 p=ptr_at(DATA);
    CHECK(p && p%16==0);
    want_wide(p,f->path);
    CHECK(!legacy(f->csidl,0,0,OTHER));
    want_wide(OTHER,f->path);
    CHECK(!legacy(f->csidl|0xd000,0,1,OTHER));
    want_wide(OTHER,f->path);
    /* Verify an actual create/read/remove round trip at the returned root. */
    u16 path[128]={0};
    u32 n=(u32)strlen(f->path);
    CHECK(kwin_vm_read(vm,path,p,(n+1)*2));
    const char *leaf="\\fixture.dat";
    for (u32 i=0;leaf[i];++i) path[n+i]=(u8)leaf[i];
    u64 h=0;
    CHECK(!volume.api.open(&volume,path,KFS_READ|KFS_WRITE,7,1,&h) && h);
    CHECK(!volume.api.write(&volume,h,(const u8 *)"abc",3,false));
    u32 len=0; const u8 *bytes=NULL; struct kwin_ffh_object *obj=NULL;
    CHECK(!volume.api.view(&volume,h,KFS_READ,&obj,&bytes,&len) && len==3 && !memcmp(bytes,"abc",3));
    CHECK(!volume.api.close(&volume,h) && !volume.api.remove(&volume,path,false));
    CHECK(!release(p+1) && !release(p-1) && !release(DATA));
    CHECK(release(p) && !release(p) && !ptr_at(p));
}
int main(int argc,char **argv) {
    CHECK(argc==2);
    setup(argv[1]);
    CHECK(kwin_ff_folders_import(&folders,"SHELL32.DLL","SHGetKnownFolderPath",0)==kwin_invoke_address(0x1ee));
    CHECK(kwin_ff_folders_import(&folders,"shell32.dll","SHGetFolderPathW",0)==kwin_invoke_address(0x1ef));
    CHECK(kwin_ff_folders_import(&folders,"ole32.dll","CoTaskMemFree",0)==kwin_invoke_address(0x1f4));
    CHECK(!kwin_ff_folders_import(&folders,"shell32.dll","CoTaskMemFree",0));
    CHECK(!kwin_ff_folders_import(&folders,"ole32.dll","CoTaskMemFree",327));
    CHECK(!kwin_ff_folders_import(&folders,"ole32.dll","cotaskmemfree",0));
    CHECK(release(0));
    for (u32 j=0;j<ARRAY_LEN(known);++j) realpath_case(known+j);
    CHECK(retrieve(A,0x200,0,DATA)==0x80070057u && !ptr_at(DATA));
    CHECK(retrieve(A,0x80000000,0,DATA)==0x80004001u && !ptr_at(DATA));
    CHECK(retrieve(A,0,UINT64_MAX,DATA)==0x80070005u && !ptr_at(DATA));
    CHECK(retrieve(A,0,0,APP)==0x80004003u);
    CHECK(retrieve(A,0,0,KFF_FOLDERS_BASE)==0x80004003u);
    CHECK(retrieve(HOLE,0,0,DATA)==0x80004003u && !ptr_at(DATA));
    CHECK(legacy(0x28,0,2,DATA)==0x80070057u);
    CHECK(legacy(0x28,1,0,DATA)==0x80070005u);
    wide(OTHER,"nonempty");
    CHECK(legacy(0xff,0,0,OTHER)==0x80070057u);
    want_wide(OTHER,"");
    CHECK(legacy(0x28,0,0,APP)==0x80004003u);
    CHECK(!retrieve(A,0xd600,0,DATA));
    CHECK(release(ptr_at(DATA)));
    u64 v[KFF_FOLDERS_COUNT]={0};
    for (u32 j=0;j<ARRAY_LEN(v);++j) {
        CHECK(!retrieve(A,0,0,DATA));
        v[j]=ptr_at(DATA);
        CHECK(v[j]==KFF_FOLDERS_BASE+KFF_FOLDERS_BLOCK*j);
        want_wide(v[j],"C:\\KamenOS");
    }
    CHECK(retrieve(A,0,0,DATA)==0x8007000eu && !ptr_at(DATA));
    for (u32 j=0;j<ARRAY_LEN(v);++j) CHECK(release(v[j]));
    struct regs r=frame(KFFD_SHGetKnownFolderPath,A,0,0,DATA);
    r.rip+=8;
    CHECK(!kwin_ff_folders_call(&folders,&proc,&r));
    r.rip-=8;r.vec=3;
    CHECK(!kwin_ff_folders_call(&folders,&proc,&r));
    r.vec=0x80;
    CHECK(!kwin_ff_folders_call(&folders,NULL,&r));
    kfs_storage_release(&volume);
    CHECK(!kwin_ff_folders_call(&folders,&proc,&r));
    kwin_ff_folders_release(&folders);
    kwin_ff_handles_release(&handles);
    for (u32 j=0;j<KFI_MAX;++j) free(assets[j]);
    finish();
    printf("EXE known folders: %u checks, 3 profile roots, real Win64 allocator and volume, 0 PE entries.\n",assertions);
    return 0;
}
