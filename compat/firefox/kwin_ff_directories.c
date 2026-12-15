/*
 * Paths belong to the virtual Win64 namespace only. Do not interrogate
 * native KamenOS files, follow symlinks, create directories, or infer write
 * permission here. Path queries confer no filesystem access.
 */
#include "kwin_ff_directories.h"
#include "kwin_invoke.h"

enum { BAD_PATH=161, TOO_LONG=206, NO_ACCESS=998, LIMIT=KWIN_DLL_MAX_PATH };
#define SERVICE(name,id,argc) {#name,id},
static const struct { const char *name; u32 op; } services[]={
    KWIN_FF_DIRECTORY_APIS(SERVICE)
};
#undef SERVICE

static u16 lower(u16 c) { return c>='A' && c<='Z' ? (u16)(c+32) : c; }
static bool letter(u16 c) { return lower(c)>='a' && lower(c)<='z'; }
static bool sep(u16 c) { return c=='\\' || c=='/'; }

bool kwin_ff_directories_open(struct kwin_ff_directories *dirs,
                              struct kwin_dll_registry *reg,const kwin_vm *vm) {
    if (!dirs || dirs->owner || !vm || kwin_vm_cr3(vm) || !reg || reg->failed ||
        reg->linked || !reg->count || reg->modules[0].kind!=KWIN_DLL_MAIN) return false;
    const struct kwin_dll_module *host=kwin_dll_find(reg,"kernel32.dll");
    if (!host || host->kind!=KWIN_DLL_BUILTIN || host->image_size<KWIN_THUNK_LEN) return false;

    /* Only the trusted loader's canonical local-drive System32 module
     * sets the Windows and System directories, never a guest-written PEB
     * field, SystemRoot variable, arbitrary adjacent DLL or host path. */
    const char suffix[]="system32\\kernel32.dll";
    u32 len=0;
    while (len<KWIN_DLL_MAX_PATH && host->path[len]) ++len;
    if (len>=KWIN_DLL_MAX_PATH || len<3+sizeof(suffix)-1) return false;
    u32 suffix_at=len-(u32)(sizeof(suffix)-1u);
    if (host->path[suffix_at-1]!='\\') return false;
    for (u32 j=0;j<sizeof(suffix)-1;j++)
        if (lower((u8)host->path[suffix_at+j])!=(u16)suffix[j]) return false;
    for (u32 j=0;j<ARRAY_LEN(services);j++) {
        const u32 op=services[j].op;
        const u64 va=kwin_invoke_address(op);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)op,(u8)(op>>8),0,0,0xcd,0x80,0xc3};
        u8 bytes[KWIN_THUNK_LEN];
        if (!va || va<host->base || va-host->base>host->image_size-sizeof bytes ||
            !kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof bytes,KWIN_VM_W) ||
            !kwin_vm_read(vm,bytes,va,sizeof bytes) || memcmp(bytes,expected,sizeof bytes))
            return false;
    }
    dirs->system_len=suffix_at+8u;
    dirs->windows_len=suffix_at==3 ? 3 : suffix_at-1;
    for (u32 i=0;i<dirs->system_len;i++) dirs->system[i]=(u8)host->path[i];
    dirs->system[dirs->system_len]=0;
    dirs->registry=reg;
    dirs->owner=vm;
    return true;
}
u64 kwin_ff_directories_import(const struct kwin_ff_directories *dirs,
                               const char *dll,const char *name,u16 ordinal) {
    if (!dirs || !dirs->owner || !dirs->registry || dirs->registry->failed ||
        !dll || strcmp(dll,"kernel32.dll") || !name || ordinal) return 0;
    for (u32 i=0;i<ARRAY_LEN(services);i++)
        if (!strcmp(name,services[i].name)) return kwin_invoke_address(services[i].op);
    return 0;
}

/* Return a local DOS path with exactly one trailing separator, without
 * resolving any filesystem object. This profile rejects UNC, device paths,
 * drive-relative names, invalid DOS components and traversal above the
 * drive root. No prefix truncation or arbitrary fallback on bad input. */
static u32 add_components(u16 *out,u32 *n,const u16 *path,u32 length) {
    u32 at=0;
    while (at<length) {
        while (at<length && sep(path[at])) ++at;
        u32 first=at;
        while (at<length && !sep(path[at])) {
            u16 c=path[at++];
            if (c<32 || c=='<' || c=='>' || c==':' || c=='"' ||
                c=='|' || c=='?' || c=='*') return BAD_PATH;
        }
        u32 size=at-first;
        if (!size || (size==1 && path[first]=='.')) continue;
        if (size==2 && path[first]=='.' && path[first+1]=='.') {
            if (*n<=3) return BAD_PATH;
            --*n;
            while (*n>3 && out[*n-1]!='\\') --*n;
            continue;
        }
        if (path[at-1]==' ' || path[at-1]=='.') return BAD_PATH;
        if (size>=LIMIT-*n) return TOO_LONG;
        memcpy(out+*n,path+first,size*sizeof(*out));
        *n+=size;
        out[(*n)++]='\\';
    }
    return 0;
}
static u32 canonical(u16 *out,u32 *n,const struct kwin_process *p,
                     const u16 *path,u32 length) {
    if (!length || (length>=2 && sep(path[0]) && sep(path[1]))) return BAD_PATH;
    if (length>LIMIT) return TOO_LONG;
    out[1]=':'; out[2]='\\'; *n=3;
    if (length>=2 && path[1]==':') {
        if (!letter(path[0]) || length<3 || !sep(path[2])) return BAD_PATH;
        out[0]=path[0];
        return add_components(out,n,path+3,length-3);
    }
    /* The private startup snapshot holds the current directory. If this
     * process later acquires SetCurrentDirectory, replace this accessor
     * with the same mutable owner state as the setter. */
    const struct kwin_startup_layout *l=&p->layout;
    u64 off=l->directory-l->teb;
    if (off>l->bytes || l->directory_bytes>l->bytes-off || l->directory_bytes<6 ||
        ((off|l->directory_bytes)&1)) return BAD_PATH;
    u32 size=l->directory_bytes/2;
    if (size>LIMIT+1) return TOO_LONG;
    u16 wd[LIMIT+1];
    memcpy(wd,p->snapshot+off,l->directory_bytes);
    if (!letter(wd[0]) || wd[1]!=':' || !sep(wd[2])) return BAD_PATH;
    out[0]=wd[0];
    if (!sep(path[0])) {
        if (wd[size-1]==0) --size;
        u32 err=add_components(out,n,wd+3,size-3);
        if (err) return err;
    }
    return add_components(out,n,path,length);
}

static bool failed(struct kwin_process *p,struct regs *r,u32 error) {
    r->rax=0;
    return kwin_process_write_error(p,error);
}

bool kwin_ff_directories_call(const struct kwin_ff_directories *dirs,
                             struct kwin_process *p,const struct kwin_profile *profile,
                             struct regs *r) {
    if (!dirs || !dirs->owner || !dirs->registry || dirs->registry->failed ||
        !dirs->registry->linked || !p || p->vm!=dirs->owner || !p->snapshot ||
        dirs->registry->modules[0].base!=p->image_base || !kwin_vm_cr3(p->vm) ||
        !profile || !r || (r->cs&3)!=3 ||
        (r->rax!=KFD_GetTempPathW && r->rax!=KFD_GetWindowsDirectoryW &&
         r->rax!=KFD_GetSystemDirectoryW)) return false;
    u64 a[12];
    if (!kwin_invoke_args(p->vm,r,2,a)) return false;
    static const u16 keys[3][12]={
        {'T','M','P',0},{'T','E','M','P',0},
        {'U','S','E','R','P','R','O','F','I','L','E',0}
    };
    static const u32 sizes[]={3,4,11};
    const u16 *path=NULL;
    u32 length=0;
    /* Even non-temp calls require a correctly paired, live profile. */
    if (!kwin_profile_lookup_private(profile,p,keys[0],sizes[0],&path,&length)) return false;
    const bool temp=r->rax==KFD_GetTempPathW;
    u64 dest=temp?a[1]:a[0];
    u32 capacity=(u32)(temp?a[0]:a[1]);
    u16 out[LIMIT+1];
    u32 n=r->rax==KFD_GetSystemDirectoryW ? dirs->system_len : dirs->windows_len;
    if (temp) {
        for (u32 i=1;i<ARRAY_LEN(sizes) && !length;i++)
            if (!kwin_profile_lookup_private(profile,p,keys[i],sizes[i],&path,&length)) return false;
        if (!length) { path=dirs->system; length=dirs->windows_len; }
        u32 error=canonical(out,&n,p,path,length);
        if (error) return failed(p,r,error);
    } else memcpy(out,dirs->system,n*sizeof(*out));
    out[n]=0;
    if (capacity<=n) { r->rax=n+1; return true; }
    if (!kwin_vm_write(p->vm,dest,out,(n+1)*sizeof(*out))) return failed(p,r,NO_ACCESS);
    r->rax=n;
    return true;
}
