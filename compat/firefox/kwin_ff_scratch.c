/* Synchronous Win64 ABI for the per-process RAM mount. Existing authenticated
 * install services retain their exact authority outside the mounted subtree. */
#include "kwin_ff_scratch_private.h"
#include "kwin_ff_manifest.h"
#include "kwin_crtbytes.h"
#define DEF(name,id,count) {#name,"kernel32.dll",id,count},
static const struct kcrt_contract ops[]={ KFS_OPERATIONS(DEF) };
#undef DEF
#define GENERIC_READ UINT32_C(0x80000000)
#define GENERIC_WRITE UINT32_C(0x40000000)
#define FILE_RIGHTS UINT32_C(0x0013019f)
#define DELETE_ON_CLOSE UINT32_C(0x04000000)
#define CURSOR_BASE UINT32_C(0x59000000)
#define HR_ERROR(e) (UINT32_C(0x80070000)|(e))
static u32 next_cursor;
struct file_opts { u32 size,attrs,flags,qos; u64 security,template_file; };
struct copy_opts { u32 size,flags; u64 cancel,progress,context; };
struct file_security { u32 size,reserved; u64 descriptor; u32 inherit,pad; };
struct find_data { u32 attr,times[6],high,low,reserved[2]; u16 name[260],short_name[14]; };
_Static_assert(sizeof(struct file_opts)==32 && sizeof(struct copy_opts)==32,"Win64 options");
_Static_assert(sizeof(struct file_security)==24,"SECURITY_ATTRIBUTES");
_Static_assert(sizeof(struct find_data)==592,"WIN32_FIND_DATAW");

static u32 guest_name(const kwin_vm *vm,u64 ptr,u16 out[F_NAMELEN]) {
    if (!ptr || ptr>=KWIN_VM_END) return F_ACCESS;
    for (u32 j=0;j<F_NAMELEN;j++) {
        if (!kwin_vm_read(vm,out+j,ptr+2*j,2)) return F_ACCESS;
        if (!out[j]) return j?0:F_NAME;
    }
    return F_LONG;
}
static u32 secure(const kwin_vm *vm,u64 at) {
    if (!at) return 0;
    struct file_security sa;
    if (!kwin_vm_read(vm,&sa,at,sizeof sa)) return F_ACCESS;
    if (sa.size!=sizeof sa) return F_BAD;
    return sa.descriptor || sa.inherit?F_UNSUPPORTED:0;
}
static u32 win_open(struct kwin_ff_scratch *s,const u16 *name,const u64 *a,
                    bool create2,u64 *value,u32 *last) {
    u32 access=(u32)a[1],share=(u32)a[2];
    u32 disposition=(u32)a[4],flags=(u32)a[5];
    u64 security=a[3],template_file=a[6];
    if (create2) {
        struct file_opts v={0};
        if (a[4]) {
            if (!kwin_vm_read(s->owner,&v,a[4],sizeof v)) return F_ACCESS;
            if (v.size!=sizeof v) return F_BAD;
            if (v.qos || (v.attrs&~(u32)F_ATTRS) || (v.flags&F_ATTRS)) return F_UNSUPPORTED;
        }
        flags=v.attrs|v.flags;
        disposition=(u32)a[3];
        security=v.security;
        template_file=v.template_file;
    }
    if (template_file || (access&~(GENERIC_READ|GENERIC_WRITE|FILE_RIGHTS)) ||
        (flags&~((u32)F_ATTRS|F_SEQ|F_BACKUP|DELETE_ON_CLOSE))) return F_UNSUPPORTED;
    u32 e=secure(s->owner,security);
    if (e) return e;
    u32 rights=access&FILE_RIGHTS;
    if (access&GENERIC_READ) rights|=UINT32_C(0x120089);
    if (access&GENERIC_WRITE) rights|=UINT32_C(0x120116);
    bool existed=false;
    e=kfs_open_file(s,name,rights,share,disposition,flags&F_ATTRS,
                    !!(flags&F_BACKUP),!!(flags&DELETE_ON_CLOSE),value,&existed);
    if (!e && (disposition==2 || disposition==4)) *last=existed?F_ALREADY:0;
    return e;
}
static bool is_temp(struct kwin_ff_scratch *s,u64 handle) {
    u16 kind,slot,flags;
    u32 rights;
    return kwin_ffh_describe(s->identity->broker,handle,&kind,&slot,&rights,&flags) &&
           kind==KFFH_TEMP;
}
/* Read/write preflight the complete transfer and count. A synchronous
 * transfer never enters guest callbacks or touches an aliased output. */
static u32 transfer(struct kwin_ff_scratch *s,const u64 *a,bool write) {
    struct kwin_ffh_object *o=NULL;
    struct kfs_file *f=NULL;
    u32 done=0;
    if (!a[3]) return F_BAD;
    if (!kwin_vm_check(s->owner,a[3],4,KWIN_VM_W)) return F_ACCESS;
    u32 e=kfs_access(s,a[0],write?0:KFS_READ,&o,&f);
    if (write && e==F_HANDLE) {
        u16 j;
        if (kwin_ffh_file_lookup(s->identity->broker,a[0],&j)) e=F_DENIED;
    }
    if (!e && (f->attributes&F_DIR)) e=F_DENIED;
    if (!e && a[4]) e=F_UNSUPPORTED;
    if (!e) {
        const u32 n=write?(u32)a[2]:o->cursor<f->bytes?MIN(f->bytes-(u32)o->cursor,(u32)a[2]):0;
        if (write && n>KFS_FILE_LIMIT) e=F_FULL;
        else if (n && !kwin_vm_check(s->owner,a[1],n,write?KWIN_VM_R:KWIN_VM_W)) e=F_ACCESS;
        else if (n && kwin_vm_overlap(s->owner,a[1],n,a[3],4)) return F_BAD;
        else if (write) e=kfs_write_guest(s,a[0],a[1],n);
        else if (n && !kwin_vm_write(s->owner,a[1],f->data+o->cursor,n)) e=F_ACCESS;
        if (!e) {
            if (!write) o->cursor+=n;
            done=n;
        }
    }
    return kwin_vm_write(s->owner,a[3],&done,sizeof done)?e:F_ACCESS;
}
static u32 seek(struct kwin_ff_scratch *s,const u64 *a) {
    struct kwin_ffh_object *o;
    struct kfs_file *f;
    u32 e=kfs_access(s,a[0],KFS_READ,&o,&f);
    if (e==F_DENIED) e=kfs_access(s,a[0],KFS_WRITE,&o,&f);
    if (e) return e;
    if (f->attributes&F_DIR) return F_DENIED;
    const u32 origin=(u32)a[3];
    if (origin>2) return F_BAD;
    u64 pos=a[1];
    if (origin) {
        const u64 start=origin==1?o->cursor:f->bytes;
        if (pos>>63) {
            const u64 distance=UINT64_C(0)-pos;
            if (distance>start) return F_SEEK;
            pos=start-distance;
        } else {
            if (pos>UINT64_MAX-start) return F_OVERFLOW;
            pos+=start;
        }
    }
    if (a[2] && !kwin_vm_write(s->owner,a[2],&pos,8)) return F_ACCESS;
    o->cursor=pos;
    return 0;
}
static u32 file_info(struct kwin_ff_scratch *s,const u64 *a,bool ex) {
    struct kwin_ffh_object *o;
    struct kfs_file *f;
    u32 e=kfs_access(s,a[0],0,&o,&f);
    if (e) return e;
    if (!ex) {
        u32 v[13]={[0]=f->attributes,[7]=F_VOLUME,[9]=f->bytes,[10]=1,[12]=f->serial};
        memcpy(v+1,f->times,sizeof f->times);
        return kwin_vm_write(s->owner,a[1],v,sizeof v)?0:F_ACCESS;
    }
    u64 data[5]={0};
    u32 size;
    switch ((u32)a[1]) {
    case 0: /* FILE_BASIC_INFO */
        memcpy(data,f->times,sizeof f->times);
        data[4]=f->attributes;
        size=40;
        break;
    case 1: /* FILE_STANDARD_INFO */
        data[0]=f->capacity; data[1]=f->bytes;
        data[2]=1|((u64)f->pending<<32)|((u64)!!(f->attributes&F_DIR)<<40);
        size=24;
        break;
    case 18: /* FILE_ID_INFO */
        data[0]=F_VOLUME; data[1]=f->serial;
        size=24;
        break;
    default: return F_UNSUPPORTED;
    }
    if ((u32)a[3]<size) return F_SHORT;
    return kwin_vm_write(s->owner,a[2],data,size)?0:F_ACCESS;
}
static u32 attributes(struct kwin_ff_scratch *s,const u16 *name,const u64 *a,bool ex,u64 *value) {
    if (ex && (u32)a[1]) return F_BAD;
    struct kfs_path q;
    u32 e=kfs_resolve(s,name,false,&q);
    if (e) return e;
    if (q.slot==F_NONE) return F_MISSING;
    const struct kfs_file *f=s->bank->files+q.slot;
    if (!ex) { *value=f->attributes; return 0; }
    u32 v[9]={[0]=f->attributes,[8]=f->bytes};
    memcpy(v+1,f->times,sizeof f->times);
    return kwin_vm_write(s->owner,a[2],v,sizeof v)?0:F_ACCESS;
}
static u32 disk(struct kwin_ff_scratch *s,const u16 *name,const u64 *a) {
    struct kfs_path q;
    u32 e=kfs_resolve(s,name,false,&q);
    if (e) return e;
    if (q.slot==F_NONE) return F_PATH;
    if (!(s->bank->files[q.slot].attributes&F_DIR)) return F_NOTDIR;
    u64 remaining=KFS_BYTES-s->bank->committed,values[3]={remaining,KFS_BYTES,remaining};
    for (u32 i=1;i<=3;i++) if (a[i]) {
        if (!kwin_vm_check(s->owner,a[i],8,KWIN_VM_W)) return F_ACCESS;
        for (u32 j=1;j<i;j++) if (a[j] && kwin_vm_overlap(s->owner,a[i],8,a[j],8)) return F_BAD;
    }
    for (u32 i=1;i<=3;i++) if (a[i] && !kwin_vm_write(s->owner,a[i],values+i-1,8)) return F_ACCESS;
    return 0;
}
static struct kfs_cursor *cursor(struct kwin_ff_scratch *s,u64 number) {
    for (u16 i=0;i<F_CURSORS;i++) if (s->bank->cursors[i].number==number) return s->bank->cursors+i;
    return NULL;
}
static u32 next(struct kwin_ff_scratch *s,struct kfs_cursor *c,u64 output) {
    for (u16 i=c->next;i<KFS_NODES;i++) {
        const struct kfs_file *f=s->bank->files+i;
        if (!f->serial || f->serial!=c->serial[i] || f->pending) continue;
        struct find_data info={.attr=f->attributes,.low=f->bytes};
        memcpy(info.times,f->times,sizeof info.times);
        memcpy(info.name,f->name+f->leaf,2u*(F_NAMELEN-f->leaf));
        if (!kwin_vm_write(s->owner,output,&info,sizeof info)) return F_ACCESS;
        c->next=(u16)(i+1);
        return 0;
    }
    return F_END;
}
static u32 first(struct kwin_ff_scratch *s,const u16 *name,const u64 *a,u64 *value) {
    if ((u32)a[1]>1 || (u32)a[3]>1 || a[4]) return F_BAD;
    if ((u32)a[5]&~3u) return F_UNSUPPORTED;
    struct kfs_path q;
    u32 e=kfs_resolve(s,name,true,&q);
    if (e) return e;
    struct kfs_cursor *c=cursor(s,0);
    if (!c || next_cursor>=0x3fffff) return F_LIMIT;
    memset(c,0,sizeof *c);
    for (u16 i=0;i<KFS_NODES;i++) {
        const struct kfs_file *f=s->bank->files+i;
        if (f->serial && f->parent==q.parent && !f->pending && (!(u32)a[3] || (f->attributes&F_DIR)) &&
            kfs_match(q.name+q.leaf,f->name+f->leaf,!!(a[5]&1))) c->serial[i]=f->serial;
    }
    e=next(s,c,a[2]);
    if (e) { memset(c,0,sizeof *c); return e==F_END?F_MISSING:e; }
    c->number=CURSOR_BASE+4u*(++next_cursor);
    *value=c->number;
    return 0;
}
static u32 copy_file(struct kwin_ff_scratch *s,const u16 *source,const u16 *target,const u64 *a) {
    struct copy_opts v={0};
    u32 cancel=0;
    if (a[2]) {
        if (!kwin_vm_read(s->owner,&v,a[2],sizeof v)) return F_ACCESS;
        if (v.size!=sizeof v) return F_BAD;
        if (v.progress || (v.flags&~UINT32_C(0x41801))) return F_UNSUPPORTED;
        if (v.cancel && !kwin_vm_read(s->owner,&cancel,v.cancel,4)) return F_ACCESS;
    }
    const u8 *bytes;
    u32 count,attrs;
    if (kfs_root(source)) {
        struct kfs_path from;
        u32 e=kfs_resolve(s,source,false,&from);
        if (e) return e;
        if (from.slot==F_NONE) return F_MISSING;
        struct kfs_file *src=s->bank->files+from.slot;
        if (src->attributes&F_DIR) return F_DENIED;
        const struct kwin_ff_handles *b=s->identity->broker;
        for (u32 j=0;j<KWIN_FFH_CAP;j++) {
            const struct kwin_ffh_object *o=b->objects+j;
            if (o->type==KFFH_TEMP && o->refs && o->asset==from.slot && !(o->share_mask&1)) return F_SHARE;
        }
        if (!kfs_root(target)) return F_DENIED;
        struct kfs_path to;
        e=kfs_resolve(s,target,false,&to);
        if (e) return e;
        if (to.slot==from.slot) return (v.flags&1)?F_EXISTS:F_DENIED;
        bytes=src->data; count=src->bytes; attrs=src->attributes;
    } else {
        u16 index=0;
        u32 e=kwin_ffi_lookup_path(s->identity,a[0],&index,true);
        if (e) return e;
        if (index>=s->identity->count || !s->identity->source[index]) return F_HANDLE;
        bytes=s->identity->source[index]; count=kfi_assets[index].bytes; attrs=F_RDONLY;
    }
    if (cancel) return F_CANCELLED;
    return kfs_copy(s,target,bytes,count,attrs,!!(v.flags&1));
}
/* The ordinary identity and directory providers first validate their real
 * RX thunk, VM and stack. This interceptor only handles paths or objects
 * known to the private mount; other calls fall back to those providers. */
static bool intercept(void *ctx,struct kwin_process *p,struct regs *r,const u64 a[12],bool *handled) {
    struct kwin_ff_scratch *s=ctx;
    if (!kfs_live(s) || !p || p->vm!=s->owner || !kwin_process_ready(p) || !r ||
        (r->cs&3)!=3 || !handled || !a || r->rax>=KWIN_OP_END ||
        !kcrt_exact(s->owner,(u32)r->rax)) return false;
    *handled=false;
    const u32 op=(u32)r->rax;
    u32 e=0,last=UINT32_MAX;
    u64 value=1,failure=0;
    if (op==KFI_GetFileType || op==KFI_ReadFile || op==KFI_SetFilePointerEx ||
        op==KFI_GetFileInformationByHandle || op==KFI_GetFileInformationByHandleEx) {
        if (!is_temp(s,a[0])) return true;
        if (op==KFI_ReadFile) e=transfer(s,a,false);
        else if (op==KFI_SetFilePointerEx) e=seek(s,a);
        else if (op!=KFI_GetFileType) e=file_info(s,a,op==KFI_GetFileInformationByHandleEx);
    } else if (op==KFFD_FindClose || op==KFFD_FindNextFileW) {
        struct kfs_cursor *c=a[0]?cursor(s,a[0]):NULL;
        if (!c) return true;
        if (op==KFFD_FindClose) memset(c,0,sizeof *c);
        else e=next(s,c,a[1]);
    } else {
        switch (op) {
        case KFI_CreateFileW: case KFI_GetFileAttributesW: case KFI_GetFileAttributesExW:
        case KFFD_CreateFile2: case KFFD_FindFirstFileExW: case KFFD_GetDiskFreeSpaceExW:
        case KFFD_CreateDirectoryW: case KFFD_RemoveDirectoryW: case KFFD_DeleteFileW:
        case KFFD_SetFileAttributesW: case KFFD_CopyFile2: case KFFD_CreateHardLinkW:
        case KFFD_CreateSymbolicLinkW: break;
        default: return true;
        }
        u16 path[F_NAMELEN];
        if (guest_name(s->owner,a[0],path)) return true;
        if (op==KFFD_CopyFile2 || op==KFFD_CreateHardLinkW || op==KFFD_CreateSymbolicLinkW) {
            u16 target[F_NAMELEN];
            e=guest_name(s->owner,a[1],target);
            if (!kfs_root(path) && (e || !kfs_root(target))) return true;
            if (op==KFFD_CopyFile2) {
                if (!e) e=copy_file(s,path,target,a);
                if (e==KFS_OUTSIDE) return false;
                *handled=true;
                r->rax=e?HR_ERROR(e):0;
                return true;
            }
            if (!e) {
                if (op==KFFD_CreateHardLinkW?a[2]!=0:((u32)a[2]&~3u)!=0) e=F_BAD;
                else e=F_UNSUPPORTED; /* profile volume does not support links */
            }
        } else {
            if (!kfs_root(path)) return true;
            switch (op) {
            case KFI_CreateFileW: case KFFD_CreateFile2:
                failure=UINT64_MAX; e=win_open(s,path,a,op==KFFD_CreateFile2,&value,&last); break;
            case KFI_GetFileAttributesW: case KFI_GetFileAttributesExW:
                if (op==KFI_GetFileAttributesW) failure=UINT32_MAX;
                e=attributes(s,path,a,op==KFI_GetFileAttributesExW,&value); break;
            case KFFD_GetDiskFreeSpaceExW: e=disk(s,path,a); break;
            case KFFD_FindFirstFileExW: failure=UINT64_MAX; e=first(s,path,a,&value); break;
            case KFFD_CreateDirectoryW:
                e=secure(s->owner,a[1]); if (!e) e=kfs_directory(s,path); break;
            case KFFD_RemoveDirectoryW: case KFFD_DeleteFileW:
                e=s->api.remove(s,path,op==KFFD_RemoveDirectoryW); break;
            case KFFD_SetFileAttributesW: e=kfs_set_attributes(s,path,(u32)a[1]); break;
            default: return false;
            }
        }
    }
    if (e==KFS_OUTSIDE) return false;
    *handled=true;
    r->rax=e?failure:value;
    if (e) return kwin_process_write_error(p,e);
    return last==UINT32_MAX || kwin_process_write_error(p,last);
}
bool kwin_ff_scratch_enable(struct kwin_ff_scratch *s,struct kwin_ff_identity *id) {
    if (!id || !id->owner) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(id->owner,ops[j].op)) return false;
    if (!kfs_storage_enable(s,id)) return false;
    s->api.intercept=intercept;
    return true;
}
void kwin_ff_scratch_release(struct kwin_ff_scratch *s) { kfs_storage_release(s); }
bool kwin_ff_scratch_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_ff_scratch_import(const struct kwin_ff_scratch *s,const char *dll,const char *name,u16 ordinal) {
    if (!kfs_live(s) || s->api.intercept!=intercept || !dll || strcmp(dll,"kernel32.dll") ||
        !name || ordinal) return 0;
    for (u32 i=0;i<ARRAY_LEN(ops);i++)
        if (!strcmp(ops[i].name,name) && kcrt_exact(s->owner,ops[i].op))
            return kwin_invoke_address(ops[i].op);
    return 0;
}
bool kwin_ff_scratch_call(struct kwin_ff_scratch *s,struct kwin_process *p,struct regs *r) {
    if (!kfs_live(s) || s->api.intercept!=intercept || !p || p->vm!=s->owner ||
        !kwin_process_ready(p) || !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *op=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12];
    if (!op || !kcrt_exact(s->owner,op->op) || !kwin_invoke_args(p->vm,r,op->argc,a)) return false;
    u32 e=0;
    switch (op->op) {
    case KFS_WriteFile: e=transfer(s,a,true); break;
    case KFS_FlushFileBuffers: case KFS_SetEndOfFile: {
        struct kwin_ffh_object *o;
        struct kfs_file *f;
        e=kfs_access(s,a[0],KFS_WRITE,&o,&f);
        if (e==F_HANDLE) {
            u16 i;
            if (kwin_ffh_file_lookup(s->identity->broker,a[0],&i)) e=F_DENIED;
        }
        if (!e && (f->attributes&F_DIR)) e=F_DENIED;
        if (!e && op->op==KFS_SetEndOfFile) e=s->api.truncate(s,a[0],o->cursor);
        /* Writes are synchronous on this volatile mount: no dirty cache. */
        break;
    }
    case KFS_MoveFileExW: {
        u16 from[F_NAMELEN],to[F_NAMELEN];
        if ((u32)a[2]&~1u) e=F_UNSUPPORTED;
        else if (!(e=guest_name(s->owner,a[0],from)) && !(e=guest_name(s->owner,a[1],to))) {
            e=kfs_move(s,from,to,!!((u32)a[2]&1));
            if (e==KFS_OUTSIDE) e=F_DENIED;
        }
        break;
    }
    default: return false;
    }
    r->rax=e?0:1;
    return !e || kwin_process_write_error(p,e);
}
