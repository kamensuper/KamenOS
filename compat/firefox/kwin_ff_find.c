/* Enumerate only the authenticated, immutable virtual installation.
 * No ambient directory enumeration, native opens, or writable backing.
 * Per-process cursor mutation is serialized by the one-CPU supervisor. */
#include "kwin_ff_find.h"
#include "kwin_ff_manifest.h"
#include "kwin_crtbytes.h"
#include "kwin_crtcwd.h"

enum { NO_FILE=2, NO_PATH=3, LIMIT=4, DENIED=5, BAD_HANDLE=6, END=18,
       UNSUPPORTED=50, INVALID=87, BAD_NAME=123, RANGE=206, ACCESS=998,
       DIRECTORY=0x10, READONLY=1, NORMAL=0x80, BACKUP=0x02000000,
       SEQUENTIAL=0x08000000, OPEN_EXISTING=3, MATCH_CASE=1, FETCH_LARGE=2 };
#define GENERIC_READ UINT32_C(0x80000000)
#define TAG UINT32_C(0x5a000000)
#define DEF(name,id,count) {#name,"kernel32.dll",id,count},
static const struct kcrt_contract ops[]={ KWIN_FF_FIND_APIS(DEF) };
#undef DEF
static const char folder[]="Mozilla";
static u32 next_serial;
struct find_data {
    u32 attrs,times[6],high,low,reserved[2];
    u16 name[260],alternate[14];
};
struct parameters { u32 size,attrs,flags,qos; u64 security,template_file; };
_Static_assert(sizeof(struct find_data)==592,"WIN32_FIND_DATAW");
_Static_assert(sizeof(struct parameters)==32,"CREATEFILE2_EXTENDED_PARAMETERS");
_Static_assert(ARRAY_LEN(kfi_assets)==KFI_MAX && KFI_MAX<30,"check signed-install bitset");

static bool ready(const struct kwin_ff_identity *id) {
    if (!id || !id->owner || !id->broker || id->broker->owner!=id->owner ||
        (id->count!=2 && id->count!=KFI_MAX)) return false;
    for (u32 j=0;j<id->count;j++) if (!id->source[j]) return false;
    return true;
}
bool kwin_ff_find_enable(struct kwin_ff_find *s,const struct kwin_ff_identity *id) {
    if (!s || s->owner || s->identity || !ready(id) || kwin_vm_cr3(id->owner)) return false;
    for (u32 i=0;i<ARRAY_LEN(ops);i++) if (!kcrt_exact(id->owner,ops[i].op)) return false;
    memset(s->cursors,0,sizeof s->cursors);
    s->owner=id->owner;
    s->identity=id;
    return true;
}
bool kwin_ff_find_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_ff_find_import(const struct kwin_ff_find *s,const char *dll,const char *name,u16 ordinal) {
    if (!s || !ready(s->identity) || s->owner!=s->identity->owner ||
        !dll || strcmp(dll,"kernel32.dll") || !name || ordinal) return 0;
    for (u32 i=0;i<ARRAY_LEN(ops);i++)
        if (!strcmp(ops[i].name,name) && kcrt_exact(s->owner,ops[i].op))
            return kwin_invoke_address(ops[i].op);
    return 0;
}

static char fold(char c) { return c>='A' && c<='Z'?(char)(c+32):c; }
static bool same(char a,char b,bool sensitive) { return sensitive?a==b:fold(a)==fold(b); }
static u32 narrow(const kwin_vm *vm,u64 at,char *out) {
    if (!at || at>=KWIN_VM_END) return ACCESS;
    for (u32 i=0;i<260;i++) {
        u16 c=0;
        if (!kwin_vm_read(vm,&c,at+2*i,2)) return ACCESS;
        out[i]=(char)c;
        if (!c) return i?0:BAD_NAME;
        if (c<32 || c>126 || c=='/' || c=='<' || c=='>' || c=='|' || c=='"') return BAD_NAME;
    }
    return RANGE;
}
static bool parent(const char *s,bool sensitive) {
    for (u32 i=0;i<sizeof folder-1;i++)
        if (!s[i] || !same(s[i],folder[i],sensitive)) return false;
    return true;
}
static u32 current(const struct kwin_process *p,bool *root) {
    u16 wd[261]; u32 length=0;
    if (!kwin_crt_cwd(p,wd,&length) || length<3 ||
        (wd[0]!='C' && wd[0]!='c')) return NO_PATH;
    *root=length==3;
    if (*root) return 0;
    if (length!=3+sizeof folder-1) return NO_PATH;
    for (u32 i=0;i<sizeof folder-1;i++) {
        if (wd[3+i]>127 || !same((char)wd[3+i],folder[i],false)) return NO_PATH;
    }
    return 0;
}
/* Basenames only. In this fixed inventory there are no short-name aliases
 * or alternate streams. *.* also matches the extensionless install folder. */
static bool wildcard(const char *pat,const char *name,bool sensitive) {
    if (!strcmp(pat,"*.*")) return true;
    if (!strcmp(pat,"*.")) {
        for (;*name;name++) if (*name=='.') return false;
        return true;
    }
    const char *star=NULL,*retry=NULL;
    while (*name) {
        if (*pat=='*') { star=++pat; retry=name; }
        else if (*pat=='?' || same(*pat,*name,sensitive)) { ++pat; ++name; }
        else if (star) { pat=star; name=++retry; }
        else return false;
    }
    while (*pat=='*') ++pat;
    return !*pat;
}
static u32 mask_for(const struct kwin_ff_find *s,const struct kwin_process *p,
                    u64 path,bool dirs,bool sensitive,u32 *mask) {
    char text[260];
    u32 status=narrow(p->vm,path,text);
    if (status) return status;
    const char *pattern=text;
    bool root=false;
    if (text[1]==':') {
        if (fold(*text)!='c' || text[2]!='\\') return NO_PATH;
        pattern=text+3;
        root=true;
        if (parent(pattern,sensitive) && pattern[sizeof folder-1]=='\\') {
            root=false;
            pattern+=sizeof folder;
        }
    } else {
        status=current(p,&root);
        if (status) return status;
    }
    if (!*pattern || !strcmp(pattern,".") || !strcmp(pattern,"..")) return BAD_NAME;
    for (const char *q=pattern;*q;q++) {
        if (*q=='\\') return NO_PATH;
        if (*q==':') return BAD_NAME;
    }
    *mask=0;
    if (root) {
        if (wildcard(pattern,folder,sensitive)) *mask=1u<<KFI_MAX;
        if (s->identity->scratch && wildcard(pattern,"KamenOS",sensitive)) *mask|=1u<<(KFI_MAX+1);
    } else if (!dirs) {
        for (u32 i=0;i<s->identity->count;i++)
            if (wildcard(pattern,kfi_assets[i].name,sensitive)) *mask|=1u<<i;
    }
    return *mask?0:NO_FILE;
}
static struct kwin_ff_cursor *cursor(struct kwin_ff_find *s,u64 id) {
    for (u32 i=0;i<ARRAY_LEN(s->cursors);i++) if (s->cursors[i].number==id) return s->cursors+i;
    return NULL;
}
static u32 emit(struct kwin_ff_find *s,kwin_vm *vm,u32 *mask,u64 dst) {
    if (!*mask) return END;
    u32 bit=0;
    while (bit<=KFI_MAX+1 && !(*mask&(1u<<bit))) ++bit;
    if (bit>KFI_MAX+1 || (bit<KFI_MAX && bit>=s->identity->count) ||
        (bit==KFI_MAX+1 && !s->identity->scratch)) return BAD_HANDLE;
    struct find_data info={.attrs=READONLY};
    const char *name;
    if (bit==KFI_MAX+1) { info.attrs=DIRECTORY; name="KamenOS"; }
    else if (bit==KFI_MAX) { info.attrs|=DIRECTORY; name=folder; }
    else { name=kfi_assets[bit].name; info.low=kfi_assets[bit].bytes; }
    u32 n=(u32)strlen(name);
    if (n>=ARRAY_LEN(info.name)) return RANGE;
    for (u32 i=0;i<n;i++) info.name[i]=(u8)name[i];
    if (!kwin_vm_write(vm,dst,&info,sizeof info)) return ACCESS;
    *mask&=~(1u<<bit);
    return 0;
}
static u32 first(struct kwin_ff_find *s,struct kwin_process *p,const u64 *a,u64 *handle) {
    if ((u32)a[1]>1 || (u32)a[3]>1 || a[4]) return INVALID;
    if ((u32)a[5]&~(u32)(MATCH_CASE|FETCH_LARGE)) return UNSUPPORTED;
    u32 mask;
    u32 e=mask_for(s,p,a[0],(u32)a[3]!=0,!!(a[5]&MATCH_CASE),&mask);
    if (e) return e;
    struct kwin_ff_cursor *c=cursor(s,0);
    if (!c || next_serial>=0x3fffff) return LIMIT;
    e=emit(s,p->vm,&mask,a[2]);
    if (e) return e;
    /* Do not recycle a retired token, including across simultaneous VMs. */
    c->remaining=mask;
    c->number=TAG+4*(++next_serial);
    *handle=c->number;
    return 0;
}
static u32 disk(const struct kwin_ff_find *s,struct kwin_process *p,const u64 *a) {
    if (a[0]) {
        char path[260];
        u32 e=narrow(p->vm,a[0],path);
        if (e) return e;
        if (fold(path[0])!='c' || path[1]!=':' || path[2]!='\\') return NO_PATH;
        if (path[3]) {
            if (!parent(path+3,false)) return NO_PATH;
            const char *end=path+3+sizeof folder-1;
            if (*end && strcmp(end,"\\")) return NO_PATH;
        }
    } else {
        bool root;
        u32 e=current(p,&root);
        if (e) return e;
    }
    /* The logical medium is exactly the packed read-only payloads.
     * There is no guest-writable capacity or host disk quota to expose. */
    u64 sizes[3]={0,0,0};
    for (u32 i=0;i<s->identity->count;i++) sizes[1]+=kfi_assets[i].bytes;
    for (u32 i=1;i<=3;i++) if (a[i]) {
        if (!kwin_vm_check(p->vm,a[i],8,KWIN_VM_W)) return ACCESS;
        for (u32 k=1;k<i;k++) if (a[k] && kwin_vm_overlap(p->vm,a[k],8,a[i],8)) return INVALID;
    }
    for (u32 i=1;i<=3;i++) if (a[i] && !kwin_vm_write(p->vm,a[i],sizes+i-1,8)) return ACCESS;
    return 0;
}
static u32 open2(const struct kwin_ff_find *s,const u64 *a,u64 *handle) {
    const u32 access=(u32)a[1],share=(u32)a[2],creation=(u32)a[3];
    if (access && access!=GENERIC_READ) return DENIED;
    if ((share&~7u) || !creation || creation>5) return INVALID;
    if (creation!=OPEN_EXISTING) return DENIED;
    struct parameters v={0};
    if (a[4]) {
        if (!kwin_vm_read(s->owner,&v,a[4],sizeof v)) return ACCESS;
        if (v.size!=sizeof v) return INVALID;
        if (v.qos || v.security || v.template_file || (v.attrs&~(u32)NORMAL))
            return UNSUPPORTED;
    }
    if (access==GENERIC_READ) {
        if (!(share&1) || (v.flags&~(u32)SEQUENTIAL)) return UNSUPPORTED;
    } else if (share!=7 || v.flags!=BACKUP) return UNSUPPORTED;
    u16 index;
    u32 e=kwin_ffi_lookup_path(s->identity,a[0],&index,true);
    if (e) return e;
    bool ok=access==GENERIC_READ?
        kwin_ffh_file_open_read(s->identity->broker,index,handle):
        kwin_ffh_file_open(s->identity->broker,index,0,handle);
    return ok?0:LIMIT;
}
/* Only a prepared, immutable installation is mounted. A missing leaf inside
 * a known parent is not an unknown directory, and a creation collision is
 * not a successful no-op. No write permission exists for this volume. */
enum entry { ABSENT, PAYLOAD, INSTALL, DRIVE };
enum { EXISTS=80, NOT_EMPTY=145, ALREADY=183, NOT_DIR=267, CANCELLED=1235 };
struct copy_options { u32 size,flags; u64 cancel,progress,context; };
struct dir_security { u32 size,pad; u64 descriptor; u32 inherit,pad2; };
_Static_assert(sizeof(struct copy_options)==32,"COPYFILE2_EXTENDED_PARAMETERS");
_Static_assert(sizeof(struct dir_security)==24,"SECURITY_ATTRIBUTES");
static u32 describe(const struct kwin_ff_find *s,const struct kwin_process *p,
                    u64 path,bool folder_ok,enum entry *kind) {
    char text[260];
    u32 e=narrow(p->vm,path,text);
    if (e) return e;
    char *start=text;
    bool root=false;
    if (text[1]==':') {
        if (fold(*text)!='c' || text[2]!='\\') return NO_PATH;
        start+=3;
        root=true;
    } else {
        e=current(p,&root);
        if (e) return e;
    }
    if (root && !*start) { *kind=DRIVE; return 0; }
    if (root && parent(start,false) && (!start[sizeof folder-1] || start[sizeof folder-1]=='\\')) {
        start+=sizeof folder-1;
        if (*start) ++start;
        if (!*start) { *kind=INSTALL; return 0; }
        root=false;
    }
    size_t n=strlen(start);
    const bool trailing=n && start[n-1]=='\\';
    if (trailing && folder_ok) start[--n]=0;
    if (!n || start[n-1]==' ' || start[n-1]=='.') return BAD_NAME;
    for (char *q=start;*q;q++) {
        if (*q=='\\') return NO_PATH;
        if (*q==':' || *q=='*' || *q=='?') return BAD_NAME;
        *q=fold(*q);
    }
    *kind=ABSENT;
    if (!root) for (u32 j=0;j<s->identity->count;j++) {
        if (strcmp(start,kfi_assets[j].name)) continue;
        if (trailing) return NOT_DIR;
        *kind=PAYLOAD;
        break;
    }
    return 0;
}
static u32 change_path(const struct kwin_ff_find *s,const struct kwin_process *p,
                       u32 op,const u64 *a) {
    enum entry name;
    u32 e=describe(s,p,a[0],op!=KFFD_DeleteFileW,&name);
    if (e) return e;
    switch (op) {
    case KFFD_CreateDirectoryW:
        if (a[1]) {
            struct dir_security sa;
            if (!kwin_vm_read(p->vm,&sa,a[1],sizeof sa)) return ACCESS;
            if (sa.size!=sizeof sa) return INVALID;
            if (sa.descriptor) return UNSUPPORTED;
        }
        return name==ABSENT?DENIED:ALREADY;
    case KFFD_RemoveDirectoryW:
        if (name==ABSENT) return NO_PATH;
        if (name==PAYLOAD) return NOT_DIR;
        return name==DRIVE?DENIED:NOT_EMPTY;
    case KFFD_SetFileAttributesW:
        /* Basic flags; no alternate streams, sparse, compression,
         * encryption, reparse points or unknown attribute bits. */
        if ((u32)a[1]&~UINT32_C(0x31a7)) return UNSUPPORTED;
        return name==ABSENT?NO_FILE:DENIED;
    case KFFD_DeleteFileW:
        return name==ABSENT?NO_FILE:DENIED;
    default: return INVALID;
    }
}
static u32 link_path(const struct kwin_ff_find *s,const struct kwin_process *p,
                     bool symbolic,const u64 *a) {
    if (symbolic ? ((u32)a[2]&~3u)!=0 : a[2]!=0) return INVALID;
    enum entry dst,src;
    u32 e=describe(s,p,a[0],false,&dst);
    if (e) return e;
    e=describe(s,p,a[1],symbolic && (a[2]&1),&src);
    if (e) return e;
    if (!symbolic && src==ABSENT) return NO_FILE;
    if (!symbolic && src!=PAYLOAD) return DENIED;
    /* A symbolic link may name a missing leaf. The containing directory
     * still cannot receive a new entry. No link is ever followed. */
    return dst==ABSENT?DENIED:EXISTS;
}
static u32 copy_path(const struct kwin_ff_find *s,const struct kwin_process *p,
                     const u64 *a) {
    struct copy_options v={0};
    u32 cancel=0;
    if (a[2]) {
        if (!kwin_vm_read(p->vm,&v,a[2],sizeof v)) return ACCESS;
        if (v.size!=sizeof v) return INVALID;
        /* FAIL_IF_EXISTS, COPY_SYMLINK, NO_BUFFERING, NO_OFFLOAD.
         * Never run a progress callback from an unverified VM address. */
        if (v.progress || (v.flags&~UINT32_C(0x41801))) return UNSUPPORTED;
        if (v.cancel && !kwin_vm_read(p->vm,&cancel,v.cancel,4)) return ACCESS;
    }
    enum entry src,dst;
    u32 e=describe(s,p,a[0],false,&src);
    if (e) return e;
    if (src==ABSENT) return NO_FILE;
    if (src!=PAYLOAD) return DENIED;
    e=describe(s,p,a[1],false,&dst);
    if (e) return e;
    if (cancel) return CANCELLED;
    if ((v.flags&1) && dst!=ABSENT) return dst==PAYLOAD?EXISTS:ALREADY;
    return DENIED;
}
bool kwin_ff_find_call(struct kwin_ff_find *s,struct kwin_process *p,struct regs *r) {
    if (!s || !ready(s->identity) || s->owner!=s->identity->owner ||
        !p || p->vm!=s->owner || !kwin_process_ready(p) || !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *op=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12],value=1,failure=0;
    if (!op || !kcrt_exact(p->vm,op->op) || !kwin_invoke_args(p->vm,r,op->argc,a)) return false;
    if (s->identity->scratch && s->identity->scratch->intercept) {
        const struct kwin_ff_scratch_api *api=s->identity->scratch;
        bool handled=false;
        if (!api->intercept(api->ctx,p,r,a,&handled)) return false;
        if (handled) return true;
    }
    u32 e;
    switch (op->op) {
    case KFFD_FindFirstFileExW: failure=UINT64_MAX; e=first(s,p,a,&value); break;
    case KFFD_FindNextFileW: case KFFD_FindClose: {
        struct kwin_ff_cursor *c=a[0]?cursor(s,a[0]):NULL;
        if (!c) e=BAD_HANDLE;
        else if (op->op==KFFD_FindClose) { *c=(struct kwin_ff_cursor){0}; e=0; }
        else e=emit(s,p->vm,&c->remaining,a[1]);
        break;
    }
    case KFFD_GetDiskFreeSpaceExW: e=disk(s,p,a); break;
    case KFFD_CreateFile2: failure=UINT64_MAX; e=open2(s,a,&value); break;
    case KFFD_CreateDirectoryW: case KFFD_RemoveDirectoryW:
    case KFFD_DeleteFileW: case KFFD_SetFileAttributesW:
        e=change_path(s,p,op->op,a); break;
    case KFFD_CreateHardLinkW: case KFFD_CreateSymbolicLinkW:
        e=link_path(s,p,op->op==KFFD_CreateSymbolicLinkW,a); break;
    case KFFD_CopyFile2:
        /* HRESULT, not BOOL. The Win32 error is carried in the result. */
        e=copy_path(s,p,a);
        r->rax=e?(UINT32_C(0x80070000)|e):0;
        return true;
    default: return false;
    }
    r->rax=e?failure:value;
    return !e || kwin_process_write_error(p,e);
}
