/* Included only by the optional writable-volume variant of the authenticated
 * install regression. Exercise real handlers, not file or service mocks. */
#define BASEDIR "C:\\KamenOS"
#define TEMP BASEDIR "\\Temp"
#define TESTDIR TEMP "\\Fox profile"
#define ITEM TESTDIR "\\places.db"
#define NEW TESTDIR "\\places.new"
#define CREATE(which,mask,share,create,flags) CALL(which,KFI_CreateFileW,PATH,mask,share,0,create,flags)
#define LOOK(which) CALL(which,KFI_GetFileAttributesW,PATH)
#define RACCESS UINT32_C(0x80000000)
#define WACCESS UINT32_C(0x40000000)
#define BOTH (RACCESS|WACCESS)
#define FCLOSE(h) CALL(&a,KFFH_CloseHandle,h)
#define FWRITE(h,n) CALL(&a,KFS_WriteFile,h,BUFFER,n,RET,0)
#define FREAD(h,n) CALL(&a,KFI_ReadFile,h,BUFFER,n,RET,0)
#define SEEK64(h,off,origin) CALL(&a,KFI_SetFilePointerEx,h,(u64)(off),OUT,origin)
static u32 get32(u64 at) { u32 q=0; C(kwin_vm_read(a.p.vm,&q,at,4)); return q; }
static void put64(u64 at,u64 v) { C(kwin_vm_write(a.p.vm,at,&v,8)); }
static void puttext(const char *text,u16 out[260]) {
    const size_t n=strlen(text);
    C(n<260);
    for (size_t i=0;i<=n;i++) out[i]=(u8)text[i];
}
static void check_text(u64 at,const char *text) {
    u16 want[260],got[260];
    puttext(text,want);
    size_t bytes=2*(strlen(text)+1);
    C(kwin_vm_read(a.p.vm,got,at,bytes) && !memcmp(want,got,bytes));
}
static u64 duplicate(u64 h,u32 requested,u32 options) {
    struct regs r=frame(&a,KFFH_DuplicateHandle,UINT64_MAX,h,UINT64_MAX,OUT,requested,0);
    put64(r.rsp+56,options);
    C(kwin_ff_handles_call(&a.handles,&a.p,&r));
    return r.rax?read64(&a,OUT):0;
}
static void scratch_guards(void) {
    const struct { const char *name; u32 op; } names[]={
        {"WriteFile",0x330},{"SetEndOfFile",0x331},{"FlushFileBuffers",0x332},{"MoveFileExW",0x333}
    };
    for (unsigned j=0;j<ARRAY_LEN(names);j++) {
        const char *name=names[j].name;
        const u32 op=names[j].op;
        C(kwin_ff_scratch_import(&a.scratch,"kernel32.dll",name,0)==kwin_invoke_address(op));
        C(!kwin_ff_scratch_import(&a.scratch,"kernel32.dll",name,1));
        C(!kwin_ff_scratch_import(&a.scratch,"ntdll.dll",name,0));
        C(!kwin_ff_scratch_op(UINT64_C(0x100000000)+op));
        struct regs r=frame(&a,op,0,0,0,0,0,0);
        C(!kwin_ff_scratch_call(&b.scratch,&a.p,&r));
        r.rip++; C(!kwin_ff_scratch_call(&a.scratch,&a.p,&r)); r.rip--;
        r.rsp++; C(!kwin_ff_scratch_call(&a.scratch,&a.p,&r)); r.rsp--;
        r.cs=0; C(!kwin_ff_scratch_call(&a.scratch,&a.p,&r));
    }
    const char *reject[]={TEMP "\\..\\firefox.exe",TEMP "\\CON",TEMP "\\nul.bak",
        TEMP "\\COM1",TEMP "\\LPT2",TEMP "\\a.bin:stream",TEMP "\\x*",
        TEMP "\\x?",TEMP "\\a.",TEMP "\\b ",TEMP "\\\\test",TEMP "\\folder/x"};
    for (u32 i=0;i<ARRAY_LEN(reject);i++) {
        wide(&a,reject[i]);
        C(CREATE(&a,BOTH,7,2,0)==FAIL && err(&a)==123);
    }
    const char *elsewhere[]={"C:\\KamenOS.other\\output","\\\\server\\Temp","C:\\Mozilla\\firefox.exe",
                             "..\\KamenOS\\Temp\\x","/tmp/x","D:\\KamenOS\\Temp\\x"};
    for (u32 j=0;j<ARRAY_LEN(elsewhere);j++) {
        wide(&a,elsewhere[j]); C(CREATE(&a,BOTH,7,2,0)==FAIL);
    }
    wide(&a,"C:\\Mozilla\\firefox.exe");
    u64 install=OPEN(&a,0);
    C(install!=FAIL && !FWRITE(install,4) && err(&a)==5 && !get32(RET));
    C(!CALL(&a,KFS_SetEndOfFile,install) && err(&a)==5 && FCLOSE(install));
    C(!a.handles.active && !b.handles.active);
    wide(&a,TEMP); C(LOOK(&a)==16 && DISK(&a,PATH));
    C(read64(&a,OUT)==KFS_BYTES && read64(&a,OUT+8)==KFS_BYTES);
    wide(&a,BASEDIR "\\AppData\\Roaming"); C(LOOK(&a)==16);
    wide(&a,BASEDIR "\\AppData\\Local"); C(LOOK(&a)==16);
    wide(&a,ITEM); C(CREATE(&a,BOTH,7,1,0)==FAIL && err(&a)==3);
    wide(&a,TESTDIR); wide(&b,TESTDIR);
    C(CALL(&a,KFFD_CreateDirectoryW,PATH,0) && LOOK(&a)==16);
    C(!CALL(&a,KFFD_CreateDirectoryW,PATH,0) && err(&a)==183);
    C(LOOK(&b)==UINT32_MAX && err(&b)==2);
    C(CALL(&b,KFFD_CreateDirectoryW,PATH,0));
    wide(&a,TESTDIR "\\trailing\\");
    C(CREATE(&a,BOTH,7,1,0)==FAIL && err(&a)==3);
    C(FIRST(&a)==FAIL && err(&a)==123);
    wide(&a,ITEM); wide(&b,ITEM);
    C(CREATE(&a,BOTH,7,3,0)==FAIL && err(&a)==2);
    C(CREATE(&a,BOTH,8,2,0)==FAIL && err(&a)==87);
    C(CREATE(&a,BOTH,7,2,0x40000000)==FAIL && err(&a)==50);
    C(CREATE(&a,RACCESS,7,5,0)==FAIL && err(&a)==2);
    C(CREATE(&a,RACCESS,7,2,0)==FAIL && err(&a)==5);
}
static void scratch_roundtrip(void) {
    wide(&a,ITEM);
    u64 h=CREATE(&a,BOTH|KFS_DELETE,1,2,0x80);
    C(h!=FAIL && !err(&a) && LOOK(&a)==0x20 && read64(&a,OUT+8)==KFS_BYTES);
    C(CREATE(&a,BOTH,7,2,0)==FAIL && err(&a)==32);
    C(CREATE(&a,RACCESS,1,3,0)==FAIL && err(&a)==32);
    C(CREATE(&a,RACCESS,7,1,0)==FAIL && err(&a)==80);
    C(!CALL(&a,KFFD_DeleteFileW,PATH) && err(&a)==32);
    C(LOOK(&b)==UINT32_MAX && err(&b)==2);
    C(!CALL(&b,KFS_WriteFile,h,BUFFER,3,RET,0) && err(&b)==6);
    C(!CALL(&b,KFI_ReadFile,h,BUFFER,3,RET,0) && err(&b)==6);
    C(CALL(&a,KFI_GetFileType,h)==1);
    const u64 token=UINT64_C(0x46316c6962617453);
    put64(BUFFER,token);
    C(FWRITE(h,8) && get32(RET)==8);
    C(CALL(&a,KFS_FlushFileBuffers,h));
    C(!CALL(&a,KFS_WriteFile,h,BUFFER,7,0,0) && err(&a)==87);
    C(!CALL(&a,KFS_WriteFile,h,TOP-2,7,RET,0) && err(&a)==998 && !get32(RET));
    C(!CALL(&a,KFS_WriteFile,h,BUFFER,8,RET,1) && err(&a)==50 && !get32(RET));
    C(!CALL(&a,KFS_WriteFile,h,BUFFER,8,BUFFER+1,0) && err(&a)==87 && read64(&a,BUFFER)==token);
    C(!CALL(&a,KFS_WriteFile,h,KWIN_VM_SEC_BASE,8,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES,0) && err(&a)==87);
    C(!CALL(&a,KFI_SetFilePointerEx,h,0,APP,0) && err(&a)==998);
    C(SEEK64(h,0,1) && read64(&a,OUT)==8);
    C(!SEEK64(h,-9,2) && err(&a)==131);
    u64 dup=duplicate(h,0,2),rd=duplicate(h,KFS_READ,0);
    C(dup && rd && dup!=h && rd!=dup);
    C(!duplicate(rd,KFS_WRITE,0) && err(&a)==5);
    C(!FWRITE(rd,1) && err(&a)==5 && !get32(RET));
    C(!CALL(&a,KFS_SetEndOfFile,rd) && err(&a)==5);
    C(SEEK64(dup,-8,2) && !read64(&a,OUT));
    C(!CALL(&a,KFI_ReadFile,rd,APP,8,RET,0) && err(&a)==998 && !get32(RET));
    C(!CALL(&a,KFI_ReadFile,rd,BUFFER,8,BUFFER+1,0) && err(&a)==87);
    C(!CALL(&a,KFI_ReadFile,rd,KWIN_VM_SEC_BASE,8,KWIN_VM_SEC_BASE+KWIN_VM_SEC_BYTES,0) && err(&a)==87);
    put64(BUFFER,0);
    C(FREAD(rd,8) && get32(RET)==8 && read64(&a,BUFFER)==token);
    C(FREAD(h,8) && !get32(RET));
    C(FCLOSE(rd) && FCLOSE(dup) && !FCLOSE(dup) && err(&a)==6);
    C(SEEK64(h,16,0) && FWRITE(h,8));
    C(SEEK64(h,8,0) && FREAD(h,16) && get32(RET)==16);
    C(!read64(&a,BUFFER) && read64(&a,BUFFER+8)==token);
    C(SEEK64(h,18,0) && CALL(&a,KFS_SetEndOfFile,h));
    C(CALL(&a,KFI_GetFileInformationByHandle,h,OUT) && get32(OUT+36)==18);
    C(CALL(&a,KFI_GetFileInformationByHandleEx,h,1,OUT,24) && read64(&a,OUT+8)==18);
    u64 other=CREATE(&a,RACCESS,7,3,0);
    C(other!=FAIL && FREAD(other,8) && read64(&a,BUFFER)==token);
    C(SEEK64(h,0,1) && read64(&a,OUT)==18);
    C(FCLOSE(other));
    put64(BUFFER,UINT64_C(0x1122334455667788));
    put64(BUFFER+8,UINT64_MAX);
    C(CALL(&a,KFM_SetFileTime,h,BUFFER,BUFFER+8,0));
    C(CALL(&a,KFI_GetFileAttributesExW,PATH,0,OUT));
    C(read64(&a,OUT+4)==UINT64_C(0x1122334455667788) && !read64(&a,OUT+12));
    C(CALL(&a,KFI_GetFileInformationByHandleEx,h,0,OUT,40));
    C(read64(&a,OUT)==UINT64_C(0x1122334455667788));
    put64(BUFFER,6);
    C(CALL(&a,KFM_SetFileInformationByHandle,h,6,BUFFER,8));
    C(CALL(&a,KFI_GetFileInformationByHandleEx,h,1,OUT,24) && read64(&a,OUT+8)==6);
    C(CALL(&a,KFI_GetFileInformationByHandleEx,h,18,OUT,24) && read64(&a,OUT+8)>5);
    C(!CALL(&a,KFI_GetFileInformationByHandleEx,h,18,OUT,23) && err(&a)==122);
    C(!CALL(&a,KFQ_NtQueryObject,h,1,OUT,800,RET));
    check_text(OUT+16,"\\??\\" ITEM);
    C(!CALL(&a,KFQ_NtQueryObject,h,2,OUT,800,RET));
    check_text(OUT+104,"File");
    C(FCLOSE(h) && !FWRITE(h,8) && err(&a)==6);
}
static void scratch_copy_rename(void) {
    wide(&a,ITEM); wide_at(&a,DEST,NEW);
    C(COPY(PATH,DEST,0)==0);
    put64(OUT,32|(UINT64_C(1)<<32)); put64(OUT+8,0); put64(OUT+16,0); put64(OUT+24,0);
    C(COPY(PATH,DEST,OUT)==HR(80));
    C(COPY(PATH,PATH,0)==HR(5));
    C(!CALL(&a,KFS_MoveFileExW,PATH,DEST,0) && err(&a)==183);
    C(!CALL(&a,KFS_MoveFileExW,PATH,DEST,8) && err(&a)==50);
    C(!CALL(&a,KFFD_CreateHardLinkW,DEST,PATH) && err(&a)==50);
    C(!CALL(&a,KFFD_CreateSymbolicLinkW,DEST,PATH,0) && err(&a)==50);
    wide(&a,TESTDIR "\\*.*");
    u64 c=FIRST(&a);
    C(c!=FAIL && !NEXT(&b,c) && err(&b)==6);
    check_text(OUT+44,"places.db");
    C(!CALL(&a,KFFD_FindNextFileW,c,APP) && err(&a)==998);
    C(NEXT(&a,c)); check_text(OUT+44,"places.new");
    C(!NEXT(&a,c) && err(&a)==18 && CLOSE(&a,c));
    C(!CLOSE(&a,c) && err(&a)==6);
    wide(&a,TESTDIR "\\*.DB");
    C(CALL(&a,KFFD_FindFirstFileExW,PATH,0,OUT,0,0,1)==FAIL && err(&a)==2);
    c=FIRST(&a); C(c!=FAIL); check_text(OUT+44,"places.db"); C(CLOSE(&a,c));
    wide(&a,TESTDIR "\\*");
    c=FIRST(&a); C(c!=FAIL);
    C(CALL(&a,KFFD_DeleteFileW,DEST));
    wide(&a,NEW); u64 h=CREATE(&a,BOTH,7,1,0); C(h!=FAIL && FCLOSE(h));
    C(!NEXT(&a,c) && err(&a)==18 && CLOSE(&a,c));
    wide(&a,ITEM);
    C(CALL(&a,KFS_MoveFileExW,PATH,DEST,1));
    C(LOOK(&a)==UINT32_MAX && err(&a)==2 && CALL(&a,KFI_GetFileAttributesW,DEST)==32);
    wide(&a,NEW);
    h=OPEN(&a,0);
    C(h!=FAIL && !FWRITE(h,4) && err(&a)==5);
    C(!CALL(&a,KFM_SetFileTime,h,0,0,0) && err(&a)==5);
    C(FREAD(h,8) && get32(RET)==6 && (read64(&a,BUFFER)&UINT64_C(0xffffffffffff))==UINT64_C(0x6c6962617453));
    C(FCLOSE(h));
    C(CALL(&a,KFFD_SetFileAttributesW,PATH,1) && LOOK(&a)==1);
    C(!CALL(&a,KFFD_DeleteFileW,PATH) && err(&a)==5);
    C(CREATE(&a,BOTH,7,3,0)==FAIL && err(&a)==5);
    C(CALL(&a,KFFD_SetFileAttributesW,PATH,0x80) && LOOK(&a)==0x80);
    h=CREATE(&a,BOTH|KFS_DELETE,7,4,0);
    C(h!=FAIL && err(&a)==183);
    put64(BUFFER,1);
    C(CALL(&a,KFM_SetFileInformationByHandle,h,4,BUFFER,1));
    C(LOOK(&a)==UINT32_MAX && err(&a)==5);
    put64(BUFFER,0);
    C(CALL(&a,KFM_SetFileInformationByHandle,h,4,BUFFER,1));
    C(LOOK(&a)==0x80);
    u64 dup=duplicate(h,0,2); C(dup && FCLOSE(h));
    C(CALL(&a,KFFD_DeleteFileW,PATH));
    C(CREATE(&a,BOTH,7,4,0)==FAIL && err(&a)==5);
    C(FREAD(dup,10) && get32(RET)==6 && FCLOSE(dup));
    C(LOOK(&a)==UINT32_MAX && err(&a)==2);
    wide(&a,"C:\\Mozilla\\firefox.exe");
    wide_at(&a,DEST,TESTDIR "\\copy.bin");
    C(COPY(PATH,DEST,0)==0 && COPY(DEST,PATH,0)==HR(5));
    C(!CALL(&a,KFS_MoveFileExW,PATH,DEST,0) && err(&a)==17);
    C(!CALL(&a,KFS_MoveFileExW,DEST,PATH,0) && err(&a)==17);
    wide(&a,TESTDIR "\\copy.bin");
    C(LOOK(&a)==33);
    h=OPEN(&a,0);
    C(h!=FAIL && FREAD(h,256) && get32(RET)==256 && FCLOSE(h));
    u8 buf[256];
    C(kwin_vm_read(a.p.vm,buf,BUFFER,sizeof buf) && !memcmp(buf,blobs[0],sizeof buf));
    C(CALL(&a,KFFD_SetFileAttributesW,PATH,0x80));
    C(CALL(&a,KFFD_DeleteFileW,PATH));
    wide(&a,TESTDIR);
    h=CREATE(&a,0,7,3,0x02000000);
    C(h!=FAIL && CALL(&a,KFI_GetFileInformationByHandle,h,OUT) && get32(OUT)==16);
    C(!FREAD(h,2) && err(&a)==5 && FCLOSE(h));
    C(CALL(&a,KFFD_RemoveDirectoryW,PATH));
    C(LOOK(&a)==UINT32_MAX && err(&a)==2);
}
static void scratch_api(void) {
    const struct kwin_ff_scratch_api *api=a.ids.scratch;
    u16 name[260],alternate[260];
    u64 h=0;
    puttext("C:\\Mozilla\\firefox.exe",name);
    C(api->open(api->ctx,name,KFS_WRITE,7,2,&h)==KFS_OUTSIDE && !h);
    puttext(TEMP "\\notes.ini",name); puttext(TEMP "\\saved.ini",alternate);
    C(!api->open(api->ctx,name,KFS_READ|KFS_WRITE,7,2,&h));
    C(!api->write(api->ctx,h,(const u8 *)"abc",3,false));
    struct kwin_ffh_object *o;
    const u8 *bytes;
    u32 count;
    C(!api->view(api->ctx,h,KFS_READ,&o,&bytes,&count) && count==3 && !memcmp(bytes,"abc",3));
    C(o->cursor==3);
    C(!api->view(api->ctx,h,0,&o,&bytes,&count) && count==3 && !bytes);
    C(!api->view(api->ctx,h,KFS_READ,&o,&bytes,&count) && bytes);
    o->cursor=4096;
    C(!api->write(api->ctx,h,bytes,3,false));
    C(!api->view(api->ctx,h,KFS_READ,&o,&bytes,&count) && count==4099 && !memcmp(bytes+4096,"abc",3));
    C(!api->truncate(api->ctx,h,3));
    o->cursor=0;
    C(!api->write(api->ctx,h,(const u8 *)"d",1,true));
    C(o->cursor==4 && !api->close(api->ctx,h) && api->close(api->ctx,h)==6);
    C(!api->rename(api->ctx,name,alternate));
    wide(&a,"c:\\kamEnos\\tEmp\\SAVED.InI");
    h=CREATE(&a,KFS_APPEND,7,3,0); C(h!=FAIL);
    put64(BUFFER,'e'); C(FWRITE(h,1) && !FREAD(h,2) && err(&a)==5 && FCLOSE(h));
    h=CREATE(&a,RACCESS,7,3,0); C(h!=FAIL);
    C(FREAD(h,6) && get32(RET)==5 &&
      (read64(&a,BUFFER)&UINT64_C(0xffffffffff))==UINT64_C(0x6564636261) && FCLOSE(h));
    C(!api->remove(api->ctx,alternate,false));
    wide(&a,TEMP "\\transient");
    h=CREATE(&a,BOTH,7,4,0x04000100); C(h!=FAIL && !err(&a));
    C(FWRITE(h,2) && FCLOSE(h));
    C(LOOK(&a)==UINT32_MAX && err(&a)==2);
}
static void scratch_limits(void) {
    wide(&a,TEMP "\\large");
    u64 h=CREATE(&a,BOTH,7,2,0);
    C(h!=FAIL);
    deny_alloc=true;
    C(!FWRITE(h,10) && err(&a)==8 && !get32(RET));
    deny_alloc=false;
    C(SEEK64(h,0,1) && !read64(&a,OUT));
    C(SEEK64(h,UINT64_MAX,0) && !SEEK64(h,1,1) && err(&a)==534);
    C(!FWRITE(h,1) && err(&a)==112 && !get32(RET));
    C(SEEK64(h,KFS_FILE_LIMIT,0) && CALL(&a,KFS_SetEndOfFile,h));
    C(!FWRITE(h,1) && err(&a)==112);
    C(SEEK64(h,-8,2) && FREAD(h,8) && !read64(&a,BUFFER));
    wide(&a,TEMP "\\second");
    u64 h2=CREATE(&a,BOTH,7,1,0);
    C(h2!=FAIL && SEEK64(h2,KFS_FILE_LIMIT,0) && CALL(&a,KFS_SetEndOfFile,h2));
    wide(&a,TEMP);
    C(DISK(&a,PATH) && read64(&a,OUT)==0 && read64(&a,OUT+8)==KFS_BYTES);
    wide(&a,TEMP "\\third");
    u64 h3=CREATE(&a,BOTH,7,1,0); C(h3!=FAIL);
    C(!FWRITE(h3,1) && err(&a)==112);
    C(!FWRITE(h3,UINT32_MAX) && err(&a)==112);
    C(SEEK64(h,0,0) && CALL(&a,KFS_SetEndOfFile,h) && FWRITE(h3,1));
    C(FCLOSE(h3) && FCLOSE(h2) && FCLOSE(h));
    C(CALL(&a,KFFD_DeleteFileW,PATH));
    wide(&a,TEMP "\\large"); C(CALL(&a,KFFD_DeleteFileW,PATH));
    wide(&a,TEMP "\\second"); C(CALL(&a,KFFD_DeleteFileW,PATH));
    wide(&a,TEMP); C(DISK(&a,PATH) && read64(&a,OUT)==KFS_BYTES);
    for (unsigned j=0;j<KFS_NODES-5;j++) {
        char path[80]; snprintf(path,sizeof path,TEMP "\\folder%u",j);
        wide(&a,path); C(CALL(&a,KFFD_CreateDirectoryW,PATH));
    }
    wide(&a,TEMP "\\beyond"); C(!CALL(&a,KFFD_CreateDirectoryW,PATH) && err(&a)==112);
    wide(&a,TEMP); C(!CALL(&a,KFFD_RemoveDirectoryW,PATH) && err(&a)==145);
    wide(&a,TEMP "\\*");
    u64 cursors[16];
    for (unsigned i=0;i<16;i++) C((cursors[i]=FIRST(&a))!=FAIL);
    C(FIRST(&a)==FAIL && err(&a)==4);
    for (unsigned i=0;i<16;i++) C(CLOSE(&a,cursors[i]));
    wide(&b,ITEM);
    h=CREATE(&b,BOTH,7,1,0);
    C(h!=FAIL && CALL(&b,KFS_WriteFile,h,BUFFER,1024,RET,0) && CALL(&b,KFFH_CloseHandle,h));
    C(LOOK(&b)==0x20);
}
static void scratch_cases(void) {
    scratch_guards();
    scratch_roundtrip();
    scratch_copy_rename();
    scratch_api();
    scratch_limits();
    C(!a.handles.active && !b.handles.active);
    printf("Scratch private profile, Win32+NT handle checks: PASS\n");
}
