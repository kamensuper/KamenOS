/* Read-only installation bytes and WinHeaderOnlyUtils.h FileUniqueId.
 * Supports DOS and counted NT DOS-device install paths, not a parent process
 * provider. Do not combine with the separate Reader/Finder file service. */
#include "kwin_ff_identity.h"
#include "kwin_ff_manifest.h"

#define ENTRY(name,id,count) {#name,id,count},
static const struct operation { const char *name; u32 id,count; } operations[]={
    KWIN_FF_IDENTITY_APIS(ENTRY)
};
#undef ENTRY
_Static_assert(ARRAY_LEN(kfi_assets)==KFI_MAX,"audit every signed image slot");

enum { NOT_FOUND=2, PATH_NOT_FOUND=3, TOO_MANY=4, DENIED=5, BAD_HANDLE=6,
       UNSUPPORTED=50, INVALID=87, SHORT_BUFFER=122, BAD_NAME=123, LONG_NAME=206,
       NOACCESS=998, FILE_ID_INFO_CLASS=18, OPEN_EXISTING=3, SHARE_ALL=7,
       READONLY=1, BACKUP_SEMANTICS=0x02000000, NEGATIVE_SEEK=131,
       ARITHMETIC_OVERFLOW=534, NORMAL=0x80, SEQUENTIAL=0x08000000 };

static const struct operation *operation(u64 id) {
    for (unsigned j=0;j<ARRAY_LEN(operations);j++)
        if (id==operations[j].id) return operations+j;
    return NULL;
}
bool kwin_ff_identity_op(u64 op) { return operation(op)!=NULL; }

bool kwin_ff_identity_add(struct kwin_ff_identity *s,unsigned index,
                          const char *name,const u8 *source,size_t bytes,
                          const char *verified_sha256) {
    if (!s || s->broker || s->owner || !name || !source || !verified_sha256 ||
        index!=s->count || index>=KFI_MAX) return false;
    const struct kfi_asset *asset=kfi_assets+index;
    /* The launcher's verify_source authenticates the actual bytes. Match its
     * exact filename, length and entire digest to this independently generated
     * manifest. A truncated 64-bit index is NEVER used for authentication. */
    if (!KFI_VOLUME || !asset->index || bytes!=asset->bytes ||
        strcmp(name,asset->name) || strcmp(verified_sha256,asset->sha256) ||
        source[0]!='M' || source[1]!='Z') return false;
    for (unsigned j=0;j<index;j++) {
        if (s->source[j]==source || kfi_assets[j].index==asset->index ||
            !strcmp(kfi_assets[j].name,name)) return false;
    }
    s->source[s->count++]=source;
    return true;
}
static bool complete(const struct kwin_ff_identity *s) {
    if (!s || (s->count!=2 && s->count!=KFI_MAX)) return false;
    for (u16 i=0;i<s->count;i++) if (!s->source[i]) return false;
    return true;
}
bool kwin_ff_identity_enable(struct kwin_ff_identity *s,struct kwin_ff_handles *broker) {
    if (!complete(s) || s->broker || s->owner || !broker || !broker->owner ||
        broker->active || kwin_vm_cr3(broker->owner)) return false;
    const kwin_vm *vm=broker->owner;
    for (unsigned j=0;j<ARRAY_LEN(operations);j++) {
        const u32 id=operations[j].id;
        const u64 va=kwin_invoke_address(id);
        const u8 expected[KWIN_THUNK_LEN]={0xb8,(u8)id,(u8)(id>>8),0,0,0xcd,0x80,0xc3};
        u8 buf[KWIN_THUNK_LEN];
        if (!va || !kwin_vm_check(vm,va,sizeof buf,KWIN_VM_R|KWIN_VM_X) ||
            kwin_vm_check(vm,va,sizeof buf,KWIN_VM_W) || !kwin_vm_read(vm,buf,va,sizeof buf) ||
            memcmp(buf,expected,sizeof buf)) return false;
    }
    s->owner=vm;
    s->broker=broker;
    return true;
}
static bool live(const struct kwin_ff_identity *s) {
    return complete(s) && s->owner && s->broker && s->broker->owner==s->owner;
}
u64 kwin_ff_identity_import(const struct kwin_ff_identity *s,const char *dll,
                            const char *name,u16 ordinal) {
    if (!live(s) || !dll || !name || ordinal) return 0;
    for (unsigned i=0;i<ARRAY_LEN(operations);i++) {
        const struct operation *op=operations+i;
        const char *route=op->id==KFI_NtOpenFile ? "ntdll.dll" :
                          op->id==KFI_SearchPathW ? KFI_SEARCH_CONTRACT : "kernel32.dll";
        if (!strcmp(name,op->name) && (!strcmp(dll,route) ||
            (op->id==KFI_CreateFileW && !strcmp(dll,KFI_FILE_CONTRACT))))
            return kwin_invoke_address(op->id);
    }
    return 0;
}

/* Case-fold only ASCII since every provisioned name is ASCII. No alternate
 * streams, path expansion, UNC/device prefixes, slash conversion, short names,
 * basename fallback, traversal, or on-demand access to the build computer. */
static const char prefix[]="c:\\mozilla\\";
static u32 ascii16(const struct kwin_ff_identity *s,u64 path,char *name,unsigned units) {
    unsigned n=0;
    for (;n<260;n++) {
        u16 ch;
        if (units && n==units) { name[n]=0; break; }
        if (path>=KWIN_VM_END || !kwin_vm_read(s->owner,&ch,path,2)) return NOACCESS;
        path+=2;
        if (!ch) {
            if (units) return BAD_NAME;
            name[n]=0; break;
        }
        if (ch<32 || ch>126) return BAD_NAME;
        name[n]=(char)(ch>='A' && ch<='Z' ? ch+('a'-'A') : ch);
    }
    if (n==260) return LONG_NAME;
    return n ? 0 : BAD_NAME;
}
static u32 file_index(const struct kwin_ff_identity *s,const char *file,u16 *index) {
    if (!*file || *file=='.' || file[strlen(file)-1]=='.') return BAD_NAME;
    for (const char *p=file;*p;p++) {
        if (!((*p>='a' && *p<='z') || (*p>='0' && *p<='9') ||
              *p=='_' || *p=='-' || *p=='.')) return BAD_NAME;
    }
    for (u16 i=0;i<s->count;i++) if (!strcmp(file,kfi_assets[i].name)) {
        *index=i;
        return 0;
    }
    return NOT_FOUND;
}
static u32 lookup(const struct kwin_ff_identity *s,u64 path,u16 *index,unsigned units) {
    char name[260];
    u32 e=ascii16(s,path,name,units);
    if (e) return e;
    if (strlen(name)<sizeof prefix-1 || memcmp(name,prefix,sizeof prefix-1)) return PATH_NOT_FOUND;
    return file_index(s,name+sizeof prefix-1,index);
}
u32 kwin_ffi_lookup_path(const struct kwin_ff_identity *s,u64 path,u16 *index,bool wide) {
    if (!live(s) || !kwin_vm_cr3(s->owner) || !index) return INVALID;
    if (wide) return lookup(s,path,index,0);
    char name[260];
    for (unsigned j=0;j<sizeof name;j++) {
        u8 ch;
        if (path>=KWIN_VM_END || !kwin_vm_read(s->owner,&ch,path++,1)) return NOACCESS;
        if (!ch) {
            name[j]=0;
            if (j<sizeof prefix-1 || memcmp(name,prefix,sizeof prefix-1)) return PATH_NOT_FOUND;
            return file_index(s,name+sizeof prefix-1,index);
        }
        if (ch<32 || ch>126) return BAD_NAME;
        name[j]=(char)(ch>='A' && ch<='Z' ? ch+('a'-'A') : ch);
    }
    return LONG_NAME;
}
static u32 open_install(const struct kwin_ff_identity *s,const u64 *a,u64 *handle) {
    const u32 access=(u32)a[1],flags=(u32)a[5];
    const bool read=access==UINT32_C(0x80000000); /* GENERIC_READ only */
    if (access && !read) return DENIED;
    if ((u32)a[2]&~(u32)SHARE_ALL || !(u32)a[4] || (u32)a[4]>5) return INVALID;
    if ((u32)a[4]!=OPEN_EXISTING) return DENIED;
    if (a[3] || a[6]) return UNSUPPORTED;
    if (read) {
        /* Sharing is safe only when every other read remains permitted; writes
         * and deletes are impossible. Sequential scan is a cache hint. */
        if (!((u32)a[2]&1) || (flags&~(u32)(NORMAL|SEQUENTIAL))) return UNSUPPORTED;
    } else if ((u32)a[2]!=SHARE_ALL || flags!=BACKUP_SEMANTICS) {
        return UNSUPPORTED; /* strict FileUniqueId request without data access */
    }
    u16 index;
    u32 e=lookup(s,a[0],&index,0);
    if (e) return e;
    if (read) return kwin_ffh_file_open_read(s->broker,index,handle) ? 0 : TOO_MANY;
    return kwin_ffh_file_open(s->broker,index,0,handle) ? 0 : TOO_MANY;
}
static u32 attribute(const struct kwin_ff_identity *s,kwin_vm *vm,const u64 *a,bool extended) {
    if (extended && (u32)a[1]!=0) return INVALID;
    u16 i;
    u32 e=lookup(s,a[0],&i,0);
    if (e || !extended) return e;
    /* WIN32_FILE_ATTRIBUTE_DATA, no timestamps. Matches by-handle data. */
    const u32 data[9]={[0]=READONLY,[8]=kfi_assets[i].bytes};
    return kwin_vm_write(vm,a[2],data,sizeof data) ? 0 : NOACCESS;
}
static u32 read_install(const struct kwin_ff_identity *s,kwin_vm *vm,const u64 *a) {
    struct kwin_ffh_object *o=NULL;
    /* A synchronous request always supplies lpNumberOfBytesRead. Reject
     * physically aliased outputs before touching either private view. */
    if (!a[3]) return INVALID;
    if (!kwin_vm_check(vm,a[3],4,KWIN_VM_W)) return NOACCESS;
    u32 e=kwin_ffh_file_access(s->broker,a[0],&o);
    if (!e && o->asset>=s->count) e=BAD_HANDLE;
    if (!e && a[4]) e=UNSUPPORTED;
    u32 done=0;
    if (!e && o->cursor<kfi_assets[o->asset].bytes) {
        const u32 left=kfi_assets[o->asset].bytes-(u32)o->cursor;
        const u32 n=MIN((u32)a[2],left);
        if (n && !kwin_vm_check(vm,a[1],n,KWIN_VM_W)) e=NOACCESS;
        else if (n && kwin_vm_overlap(vm,a[1],n,a[3],4)) return INVALID;
        else if (n && !kwin_vm_write(vm,a[1],s->source[o->asset]+o->cursor,n)) e=NOACCESS;
        else done=n;
    }
    if (!kwin_vm_write(vm,a[3],&done,sizeof done)) return NOACCESS;
    if (!e) o->cursor+=done;
    return e;
}
static u32 seek_install(const struct kwin_ff_identity *s,kwin_vm *vm,const u64 *a) {
    struct kwin_ffh_object *o=NULL;
    u32 e=kwin_ffh_file_access(s->broker,a[0],&o);
    if (e) return e;
    if (o->asset>=s->count) return BAD_HANDLE;
    const u32 origin=(u32)a[3];
    if (origin>2) return INVALID;
    u64 next=a[1]; /* FILE_BEGIN is an unsigned distance. */
    if (origin) {
        const u64 base=origin==1 ? o->cursor : kfi_assets[o->asset].bytes;
        if (a[1]>>63) {
            const u64 distance=UINT64_C(0)-a[1];
            if (distance>base) return NEGATIVE_SEEK;
            next=base-distance;
        } else {
            if (a[1]>UINT64_MAX-base) return ARITHMETIC_OVERFLOW;
            next=base+a[1];
        }
    }
    if (a[2] && !kwin_vm_write(vm,a[2],&next,8)) return NOACCESS;
    o->cursor=next;
    return 0;
}
/* The install root is this private profile's only search directory. The
 * return value counts UTF-16 units, including NUL only on short buffers. */
static u32 search_install(const struct kwin_ff_identity *s,kwin_vm *vm,const u64 *a,u64 *value) {
    char name[260],extra[260];
    u32 e;
    if (a[0]) {
        if ((e=ascii16(s,a[0],extra,0))) return e;
        if (strcmp(extra,"c:\\mozilla") && strcmp(extra,prefix)) return PATH_NOT_FOUND;
    }
    if ((e=ascii16(s,a[1],name,0))) return e;
    char *file=name;
    if (strlen(name)>=sizeof prefix-1 && !memcmp(name,prefix,sizeof prefix-1))
        file+=sizeof prefix-1;
    if (!*file) return BAD_NAME;
    if (!strchr(file,'.') && a[2]) {
        if ((e=ascii16(s,a[2],extra,0))) return e;
        if (*extra!='.' || !extra[1]) return BAD_NAME;
        const size_t n=strlen(name),m=strlen(extra);
        if (n+m>=sizeof name) return LONG_NAME;
        memcpy(name+n,extra,m+1);
    }
    u16 i;
    if ((e=file_index(s,file,&i))) return e;
    static const char root[]="C:\\Mozilla\\";
    u16 out[260];
    unsigned n=sizeof root-1;
    if (n+strlen(kfi_assets[i].name)>=ARRAY_LEN(out)) return LONG_NAME;
    for (unsigned j=0;j<n;j++) out[j]=(u8)root[j];
    for (const char *p=kfi_assets[i].name;*p;p++) out[n++]=(u8)*p;
    out[n]=0;
    if ((u32)a[3]<=n) { *value=n+1; return 0; }
    const unsigned size=2*(n+1);
    if (!kwin_vm_check(vm,a[4],size,KWIN_VM_W) ||
        (a[5] && !kwin_vm_check(vm,a[5],8,KWIN_VM_W))) return NOACCESS;
    if (a[5] && kwin_vm_overlap(vm,a[4],size,a[5],8)) return INVALID;
    const u64 part=a[4]+2*(sizeof root-1);
    if (!kwin_vm_write(vm,a[4],out,size) ||
        (a[5] && !kwin_vm_write(vm,a[5],&part,8))) return NOACCESS;
    *value=n;
    return 0;
}
/* NtOpenFile for Mozilla FileUniqueId's already-existing installation object.
 * Native names are counted, not NUL terminated. Support only the logical
 * NT DOS-device alias of the same volume, never global NT devices. */
#define NT_BAD_ADDRESS       UINT32_C(0xc0000005)
#define NT_BAD_ARGUMENT      UINT32_C(0xc000000d)
#define NT_ACCESS_DENIED     UINT32_C(0xc0000022)
#define NT_NAME_INVALID      UINT32_C(0xc0000033)
#define NT_NAME_NOT_FOUND    UINT32_C(0xc0000034)
#define NT_PATH_NOT_FOUND    UINT32_C(0xc000003a)
#define NT_NOT_SUPPORTED     UINT32_C(0xc00000bb)
#define NT_LONG_NAME         UINT32_C(0xc0000106)
#define NT_HANDLE_LIMIT      UINT32_C(0xc000011f)
enum { SYNC_READ_ATTR=0x100080, SYNC_BACKUP=0x4020, CASE_INSENSITIVE=0x40,
       OPENED=1, DOES_NOT_EXIST=5 };
struct object_attrs64 {
    u32 length, pad1;
    u64 root, name;
    u32 attrs, pad2;
    u64 security, qos;
};
struct unicode64 { u16 length, capacity; u32 pad; u64 text; };
_Static_assert(sizeof(struct object_attrs64)==48 && sizeof(struct unicode64)==16,
               "Win64 native object ABI");
/* Call only on already preflighted ranges. Different guest addresses may
 * name the same private section bytes, including only a tail on page two. */
static bool alias_output(const kwin_vm *vm,const u64 *a,u64 start,u64 length) {
    return kwin_vm_overlap(vm,a[0],8,start,length) || kwin_vm_overlap(vm,a[3],16,start,length);
}
static u32 native_index(const struct kwin_ff_identity *s,const u64 *a,u16 *index) {
    struct object_attrs64 oa;
    struct unicode64 name;
    const u32 access=(u32)a[1];
    if (access&~(u32)SYNC_READ_ATTR) return NT_ACCESS_DENIED;
    if (access!=SYNC_READ_ATTR || (u32)a[4]!=SHARE_ALL || (u32)a[5]!=SYNC_BACKUP)
        return NT_BAD_ARGUMENT;
    if (!kwin_vm_read(s->owner,&oa,a[2],sizeof oa)) return NT_BAD_ADDRESS;
    if (oa.length!=sizeof oa || alias_output(s->owner,a,a[2],sizeof oa)) return NT_BAD_ARGUMENT;
    if (oa.root || oa.attrs!=CASE_INSENSITIVE || oa.security || oa.qos)
        return NT_NOT_SUPPORTED;
    if (!kwin_vm_read(s->owner,&name,oa.name,sizeof name)) return NT_BAD_ADDRESS;
    if (alias_output(s->owner,a,oa.name,sizeof name)) return NT_BAD_ARGUMENT;
    if ((name.length&1) || (name.capacity&1) || name.length>name.capacity ||
        name.length<=8) return NT_NAME_INVALID;
    if (name.length>2*(4+259)) return NT_LONG_NAME;
    if (!kwin_vm_check(s->owner,name.text,name.length,KWIN_VM_R)) return NT_BAD_ADDRESS;
    if (alias_output(s->owner,a,name.text,name.length)) return NT_BAD_ARGUMENT;
    u16 ntprefix[4];
    if (!kwin_vm_read(s->owner,ntprefix,name.text,sizeof ntprefix)) return NT_BAD_ADDRESS;
    if (ntprefix[0]!='\\' || ntprefix[1]!='?' || ntprefix[2]!='?' || ntprefix[3]!='\\')
        return NT_PATH_NOT_FOUND;
    const u32 code=lookup(s,name.text+sizeof ntprefix,index,name.length/2-4);
    switch (code) {
        case 0: return 0;
        case NOT_FOUND: return NT_NAME_NOT_FOUND;
        case PATH_NOT_FOUND: return NT_PATH_NOT_FOUND;
        case NOACCESS: return NT_BAD_ADDRESS;
        case LONG_NAME: return NT_LONG_NAME;
        default: return NT_NAME_INVALID;
    }
}
static bool open_native(const struct kwin_ff_identity *s,kwin_vm *vm,
                        const u64 *a,struct regs *r) {
    /* Validate both outputs before allocating a live broker handle. Invalid
     * request frames have no I/O side effects and do not touch LastError.
     * Gate execution is serialized: mappings cannot change after validation. */
    if (!kwin_vm_check(vm,a[0],8,KWIN_VM_W) || !kwin_vm_check(vm,a[3],16,KWIN_VM_W)) {
        r->rax=NT_BAD_ADDRESS;
        return true;
    }
    if (kwin_vm_overlap(vm,a[0],8,a[3],16)) { r->rax=NT_BAD_ARGUMENT; return true; }
    u16 index=0;
    u64 handle=0;
    u32 status=native_index(s,a,&index);
    if (!status && !kwin_ffh_file_open(s->broker,index,SYNC_READ_ATTR,&handle))
        status=NT_HANDLE_LIMIT;
    r->rax=status;
    if (status && status!=NT_NAME_NOT_FOUND) return true;
    /* IO_STATUS_BLOCK: NTSTATUS union, then ULONG_PTR Information. */
    const u64 result[2]={status,status?DOES_NOT_EXIST:OPENED};
    if (!kwin_vm_write(vm,a[3],result,sizeof result)) return false;
    return status || kwin_vm_write(vm,a[0],&handle,sizeof handle);
}
static u32 info(const struct kwin_ff_identity *s,kwin_vm *vm,const u64 *a,bool extended) {
    u16 i;
    if (!kwin_ffh_file_lookup(s->broker,a[0],&i) || i>=s->count) return BAD_HANDLE;
    const struct kfi_asset *asset=kfi_assets+i;
    if (extended) {
        /* Win64 FILE_ID_INFO is a u64 serial followed by 16 opaque bytes.
         * The low eight bytes are the little-endian legacy file index. */
        const u64 data[3]={KFI_VOLUME,asset->index,0};
        if ((u32)a[1]!=FILE_ID_INFO_CLASS) return UNSUPPORTED;
        if ((u32)a[3]<sizeof data) return SHORT_BUFFER;
        return kwin_vm_write(vm,a[2],data,sizeof data) ? 0 : NOACCESS;
    }
    /* Win64 BY_HANDLE_FILE_INFORMATION: 13 DWORDs. This read-only volume
     * has no timestamps or hardlinks; Microsoft documents zero for each
     * unsupported time field. A case variant is a lookup, not another link. */
    const u32 data[13]={[0]=READONLY,[7]=KFI_VOLUME,[9]=asset->bytes,[10]=1,
                        [11]=(u32)(asset->index>>32),[12]=(u32)asset->index};
    return kwin_vm_write(vm,a[1],data,sizeof data) ? 0 : NOACCESS;
}
/* GUI processes start with zero standard handles. Read and write the actual
 * Win64 process parameters; never follow the guest-mutable PEB link. Microsoft
 * specifies no handle validation or duplication for these two accessors:
 * values read from the slots are untrusted, even if they look like handles.
 * Only a later broker lookup can authorize an operation on a live object. */
static bool standard_slot(struct kwin_process *p,struct regs *r,const u64 *a,bool set) {
    const u32 index=(u32)-10-(u32)a[0]; /* DWORD -10 stdin, -11 stdout, -12 stderr */
    if (index>2) {
        r->rax=set?0:UINT64_MAX;
        return kwin_process_write_error(p,BAD_HANDLE);
    }
    const struct kwin_startup_layout *l=&p->layout;
    if (l->params<l->teb || l->bytes<0x38 || l->params-l->teb>l->bytes-0x38)
        return false;
    const u64 slot=l->params+0x20+8*index;
    if (!set) return kwin_vm_read(p->vm,&r->rax,slot,8);
    if (!kwin_vm_write(p->vm,slot,&a[1],8)) return false;
    r->rax=1;
    return true;
}
bool kwin_ff_identity_call(const struct kwin_ff_identity *s,struct kwin_process *p,struct regs *r) {
    if (!live(s) || !p || p->vm!=s->owner || !kwin_process_ready(p) ||
        !r || (r->cs&3)!=3) return false;
    const struct operation *op=operation(r->rax);
    u64 a[12],value=1;
    if (!op || !kwin_invoke_args(p->vm,r,op->count,a)) return false;
    if (s->scratch && s->scratch->intercept) {
        const struct kwin_ff_scratch_api *api=s->scratch;
        bool handled=false;
        if (!api->intercept(api->ctx,p,r,a,&handled)) return false;
        if (handled) return true;
    }
    if (op->id==KFI_GetStdHandle || op->id==KFI_SetStdHandle)
        return standard_slot(p,r,a,op->id==KFI_SetStdHandle);
    if (op->id==KFI_GetFileType) {
        u16 index;
        /* This broker currently has disk files but no pipes or console. */
        if (kwin_ffh_file_lookup(s->broker,a[0],&index) && index<s->count) {
            r->rax=1; /* FILE_TYPE_DISK */
            return true;
        }
        r->rax=0; /* FILE_TYPE_UNKNOWN */
        return kwin_process_write_error(p,BAD_HANDLE);
    }
    if (op->id==KFI_NtOpenFile) return open_native(s,p->vm,a,r);
    u32 error;
    u64 failure=0;
    switch(op->id) {
        case KFI_CreateFileW: failure=UINT64_MAX; error=open_install(s,a,&value); break;
        case KFI_ReadFile: error=read_install(s,p->vm,a); break;
        case KFI_SetFilePointerEx: error=seek_install(s,p->vm,a); break;
        case KFI_GetFileAttributesW:
            failure=UINT32_MAX; value=READONLY; error=attribute(s,p->vm,a,false); break;
        case KFI_GetFileAttributesExW: error=attribute(s,p->vm,a,true); break;
        case KFI_SearchPathW: error=search_install(s,p->vm,a,&value); break;
        case KFI_GetFileInformationByHandle:
        case KFI_GetFileInformationByHandleEx:
            error=info(s,p->vm,a,op->id==KFI_GetFileInformationByHandleEx); break;
        default: return false;
    }
    r->rax=error ? failure : value;
    return !error || kwin_process_write_error(p,error);
}
