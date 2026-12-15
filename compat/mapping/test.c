/* Reuse the stock host harness for a private FalsFS RAM volume and the VM
 * shims. No production source is replaced and no desktop/host file opens. */
#define main kwin_original_files_test_main
#include "../files/test.c"
#undef main
#include "kwin_mapping.h"
#include "kwin_memory.h"
#define MEM_ID(name,id) M_##name=id,
enum memory_id { KWIN_MEMORY_APIS(MEM_ID) };
#undef MEM_ID

#define M(name,...) mapped(KWM_##name,(u64[13]){__VA_ARGS__})
#define SHUT(h) mapped(KWF_CloseHandle,(u64[13]){h})
#define QUERY(...) mapped(M_VirtualQuery,(u64[13]){__VA_ARGS__})
static struct kwin_mapping views;
static u64 mapped(u32 op,const u64 a[13]) {
    u64 v=~0ULL;
    last_error=0xdead;
    CHECK(kwin_mapping_dispatch(&views,vm,op,a,&v,&last_error));
    return v;
}
static kwin_vm *make_vm(void) {
    kwin_vm *v=kwin_vm_create();
    CHECK(v && kwin_vm_map(v,BASE,7*PG,KWIN_VM_R|KWIN_VM_W,NULL,0));
    CHECK(kwin_vm_map(v,RO,PG,KWIN_VM_R,NULL,0));
    CHECK(!kwin_mapping_reserve(NULL,v,&files));
    CHECK(kwin_mapping_reserve(&views,v,&files));
    CHECK(!kwin_mapping_reserve(&views,v,&files));
    CHECK(!kwin_vm_map(v,KWM_BASE,PG,KWIN_VM_R,NULL,0));
    CHECK(!kwin_vm_check(v,KWM_BASE,1,KWIN_VM_R));
    CHECK(kwin_vm_seal(v));
    return v;
}
static void absent(u64 va) {
    u8 b;
    CHECK(!kwin_vm_read(vm,&b,va,1));
    CHECK(!kwin_vm_write(vm,va,"x",1));
    CHECK(!kwin_vm_check(vm,va,1,KWIN_VM_X));
}
static void exact(u64 va,u32 n) {
    static u8 data[KWF_BYTES];
    CHECK(kwin_vm_read(vm,data,va,n));
    CHECK(!memcmp(data,content,n));
    CHECK(!kwin_vm_check(vm,va,n,KWIN_VM_X));
    CHECK(!kwin_vm_write(vm,va,"x",1));
    u64 rounded=(n+PG-1)&~(PG-1);
    if (rounded>n) {
        CHECK(kwin_vm_read(vm,data,va+n,rounded-n));
        for (u64 i=0;i<rounded-n;i++) if (data[i]) abort();
    }
    absent(va+rounded);
    u64 q[6];
    CHECK(QUERY(va,COUNT,48)==48 && kwin_vm_read(vm,q,COUNT,48));
    CHECK(q[0]==va && q[1]==va && q[2]==2 && q[3]==rounded);
    CHECK(q[4]==(0x1000ull|(2ull<<32)) && q[5]==0x40000);
}
/* Another process maps a different revision of the same allowlisted file
 * at the very same virtual address. Neither a handle nor a write nor a
 * teardown in one process may reach across the VM boundary. */
static void simultaneous(u64 file,u64 handle,u64 a) {
    unsigned before=allocs;
    struct kwin_mapping m={0};
    struct kwin_files f={0};
    kwin_vm *v=kwin_vm_create();
    CHECK(v && kwin_vm_map(v,BASE,7*PG,KWIN_VM_R|KWIN_VM_W,NULL,0));
    CHECK(kwin_mapping_reserve(&m,v,&f) && kwin_vm_seal(v));
    CHECK(!vfs_write_all(NOTES,"secondary",9));
    CHECK(kwin_files_snapshot(&f,v,&disk));
    u16 name[64]={0};
    for (unsigned i=0;GUEST_GUIDE[i];i++) name[i]=(u16)GUEST_GUIDE[i];
    CHECK(kwin_vm_write(v,PATH,name,sizeof name));
    u64 sec=0,other=0,x=0;
    u32 e=0;
    CHECK(kwin_files_dispatch(&f,v,KWF_CreateFileW,
          (u64[13]){PATH,GENERIC_READ,1,0,3,128,0},&other,&e));
    CHECK(!e && other && other!=file);
    CHECK(kwin_mapping_dispatch(&m,v,KWM_CreateFileMappingA,
          (u64[13]){file,0,2},&x,&e) && !x && e==6);
    CHECK(kwin_mapping_dispatch(&m,v,KWM_CreateFileMappingA,
          (u64[13]){other,0,2},&sec,&e) && sec && sec!=handle && !e);
    CHECK(kwin_mapping_dispatch(&m,v,KWM_MapViewOfFile,
          (u64[13]){handle,4},&x,&e) && !x && e==6);
    CHECK(!M(MapViewOfFile,sec,4) && last_error==6);
    CHECK(!SHUT(sec) && last_error==6);
    CHECK(kwin_mapping_dispatch(&m,v,KWM_MapViewOfFile,
          (u64[13]){sec,4},&x,&e) && x==a && !e);
    char bytes[8];
    CHECK(kwin_vm_read(v,bytes,x,8) && !memcmp(bytes,"CHANGED",8));
    CHECK(kwin_vm_read(vm,bytes,a,8) && !memcmp(bytes,content,8));
    CHECK(!kwin_vm_write(v,x,"x",1) && !kwin_vm_write(vm,a,"x",1));
    CHECK(!kwin_mapping_dispatch(&views,v,KWM_UnmapViewOfFile,(u64[13]){a},&x,&e));
    CHECK(kwin_mapping_release(&m));
    CHECK(!kwin_vm_read(v,bytes,a,1) && kwin_vm_read(vm,bytes,a,8) && !memcmp(bytes,content,8));
    kwin_files_release(&f);
    kwin_vm_destroy(v);
    CHECK(allocs==before);
}
static void exercise(void) {
    initialize();
    kwin_vm_destroy(vm);
    vm=make_vm();
    u64 result,args[13]={0};
    CHECK(!kwin_mapping_dispatch(&views,vm,KWM_CreateFileMappingA,args,&result,&last_error));
    unsigned baseline=allocs;
    snapshot_tests();
    kwin_vm *other=kwin_vm_create();
    CHECK(!kwin_mapping_dispatch(&views,other,KWM_CreateFileMappingW,args,&result,&last_error));
    CHECK(!kwin_mapping_dispatch(&views,vm,KWF_CreateFileW,args,&result,&last_error));
    CHECK(!kwin_mapping_dispatch(&views,vm,M_VirtualQuery,args,&result,&last_error));
    kwin_vm_destroy(other);
    CHECK(!kwin_mapping_address(KWM_BASE-1) && kwin_mapping_address(KWM_BASE));
    CHECK(kwin_mapping_address(KWM_LIMIT-1) && !kwin_mapping_address(KWM_LIMIT));
    path(GUEST_NOTES);
    u64 empty=OPEN(1);
    CHECK(!M(CreateFileMappingA,empty,0,2,0,0,0) && last_error==1006);
    CHECK(F(CloseHandle,empty));
    path(GUEST_GUIDE);
    u64 file=OPEN(1);
    CHECK(!M(CreateFileMappingW,file,1,2,0,0,0) && last_error==87);
    CHECK(!M(CreateFileMappingW,file,0,2,0,0,PATH) && last_error==87);
    CHECK(!M(CreateFileMappingW,file,0,4,0,0,0) && last_error==5);
    CHECK(!M(CreateFileMappingW,file,0,0x20,0,0,0) && last_error==5);
    CHECK(!M(CreateFileMappingW,UINT64_MAX,0,2,0,0,0) && last_error==6);
    CHECK(!M(CreateFileMappingW,file,0,2,1,0,0) && last_error==87);
    CHECK(!M(CreateFileMappingW,file,0,2,0,KWF_BYTES+1,0) && last_error==87);
    CHECK(!SHUT(file) && last_error==6);
    u64 h=M(CreateFileMappingW,file,0,2,0,0,0);
    CHECK(kwin_mapping_handle_kind(h) && !kwin_files_handle_kind(h));
    CHECK(!kwin_mapping_handle_kind(h+2) && !kwin_mapping_handle_kind(0x59000000));
    CHECK(!F(CloseHandle,h) && last_error==6);
    u64 partial=M(CreateFileMappingA,file,0,2,0,PG+13,0);
    CHECK(partial && partial!=h);
    u64 a=M(MapViewOfFile,h,4,0,0,0);
    CHECK(a==KWM_BASE);
    simultaneous(file,h,a);
    CHECK(F(CloseHandle,file));
    CHECK(!M(CreateFileMappingW,file,0,2,0,0,0) && last_error==6);
    CHECK(!M(MapViewOfFile,h,2,0,0,0) && last_error==5);
    CHECK(!M(MapViewOfFile,h,0x24,0,0,0) && last_error==5);
    CHECK(!M(MapViewOfFile,h,4,0,1,0) && last_error==1132);
    CHECK(!M(MapViewOfFile,h,4,0,65536,0) && last_error==87);
    CHECK(!M(MapViewOfFile,h,4,1,0,0) && last_error==87);
    CHECK(!M(MapViewOfFile,h,4,0,0,UINT64_MAX) && last_error==87);
    CHECK(!M(MapViewOfFile,partial,4,0,0,PG+14) && last_error==87);
    u64 b=M(MapViewOfFile,h,4,0,0,PG+1);
    u64 c=M(MapViewOfFile,partial,4,0,0,0);
    CHECK(a && b && c && a!=b && a!=c && b!=c);
    CHECK(SHUT(h) && SHUT(partial) && !SHUT(h) && last_error==6);
    CHECK(!M(MapViewOfFile,h,4,0,0,0) && last_error==6);
    exact(a,KWF_BYTES); exact(b,PG+1); exact(c,PG+13);
    u64 inner[6];
    CHECK(QUERY(a+PG+17,COUNT,48)==48 && kwin_vm_read(vm,inner,COUNT,48));
    CHECK(inner[0]==a+PG && inner[1]==a && inner[3]==KWF_BYTES-PG);
    CHECK(QUERY(a+KWF_BYTES+1,COUNT,48)==48 && kwin_vm_read(vm,inner,COUNT,48));
    CHECK(inner[0]==a+KWF_BYTES && !inner[1] && inner[3]==b-a-KWF_BYTES);
    CHECK(!QUERY(a,COUNT,47) && last_error==87);
    CHECK(!QUERY(a,RO,48) && last_error==998);
    CHECK(!QUERY(a,a,48) && last_error==998);
    CHECK(!M(UnmapViewOfFile,a+PG) && last_error==487);
    CHECK(!M(UnmapViewOfFile,b+1) && last_error==487);
    CHECK(!M(UnmapViewOfFile,BASE) && last_error==487);
    CHECK(M(UnmapViewOfFile,b) && !M(UnmapViewOfFile,b));
    absent(b); absent(b+PG);
    exact(a,KWF_BYTES); exact(c,PG+13);
    CHECK(M(UnmapViewOfFile,a) && M(UnmapViewOfFile,c));
    for (unsigned i=0;i<KWM_SLOTS;i++) absent(KWM_BASE+i*KWM_STRIDE);
    u64 q[6];
    CHECK(QUERY(a,COUNT,48)==48 && kwin_vm_read(vm,q,COUNT,48));
    CHECK(q[0]==a && !q[1] && !q[2] && q[3]==KWM_LIMIT-a && (u32)q[4]==0x10000 && !q[5]);

    file=OPEN(1);
    u64 handles[KWM_SLOTS],va[KWM_SLOTS];
    for (unsigned i=0;i<KWM_SLOTS;i++) {
        handles[i]=M(CreateFileMappingA,file,0,2,0,0,0);
        CHECK(handles[i] && handles[i]!=h && handles[i]!=partial);
        va[i]=M(MapViewOfFile,handles[i],4,0,0,19);
        CHECK(va[i] && !(va[i]&(KWM_STRIDE-1)));
        for (unsigned j=0;j<i;j++) CHECK(va[j]!=va[i] && handles[i]!=handles[j]);
        exact(va[i],19); /* prior longer view's tail cannot leak */
    }
    CHECK(!M(CreateFileMappingW,file,0,2,0,0,0) && last_error==8);
    CHECK(!M(MapViewOfFile,handles[0],4,0,0,1) && last_error==8);
    CHECK(M(UnmapViewOfFile,va[2]));
    u64 reuse=M(MapViewOfFile,handles[0],4,0,0,7);
    CHECK(reuse==va[2]); exact(reuse,7);
    CHECK(kwin_mapping_release(&views) && kwin_mapping_release(&views));
    for (unsigned i=0;i<KWM_SLOTS;i++) absent(va[i]);
    CHECK(!kwin_mapping_dispatch(&views,vm,KWF_CloseHandle,args,&result,&last_error));
    kwin_files_release(&files);
    CHECK(allocs==baseline);
    kwin_vm_destroy(vm);
    kfree(root->bitmap); kfree(root);
    CHECK(!allocs);
}
int main(void) {
    exercise();
    printf("KamenOS read-only views: %u checks, real FalsFS/VM, exact bytes, R/NX, handles, unmap, cleanup: PASS\n",checks);
    return 0;
}
