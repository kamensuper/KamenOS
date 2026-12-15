/* MSVCP metadata setters on the immutable installation. File identities
 * and rights are always resolved by the owning broker, never by a path
 * in a user record, nor by an ambient file API. */
#include "kwin_ff_filemeta.h"
#include "kwin_crtbytes.h"
#define ROW(name,id,n) {#name,"kernel32.dll",id,n},
static const struct kcrt_contract ops[]={ KWIN_FF_FILEMETA_APIS(ROW) };
#undef ROW
enum { DENIED=5,INVALID_HANDLE=6,UNSUPPORTED=50,INVALID=87,NO_ACCESS=998,
       BASIC=0,RENAME=3,DISPOSITION=4,ALLOCATION=5,END_OF_FILE=6,IO_PRIORITY=12,
       DISPOSITION_EX=21,RENAME_EX=22,CASE_SENSITIVE=23 };

static bool ready(const struct kwin_ff_identity *id) {
    if (!id || !id->owner || !id->broker || id->broker->owner!=id->owner ||
        (id->count!=2 && id->count!=KFI_MAX)) return false;
    for (u32 j=0;j<id->count;j++) if (!id->source[j]) return false;
    return true;
}
bool kwin_ff_filemeta_enable(struct kwin_ff_filemeta *s,const struct kwin_ff_identity *id) {
    if (!s || s->owner || s->identity || !ready(id) || kwin_vm_cr3(id->owner)) return false;
    for (u32 j=0;j<ARRAY_LEN(ops);j++) if (!kcrt_exact(id->owner,ops[j].op)) return false;
    s->owner=id->owner;
    s->identity=id;
    return true;
}
bool kwin_ff_filemeta_op(u64 op) { return kcrt_lookup(ops,ARRAY_LEN(ops),op)!=NULL; }
u64 kwin_ff_filemeta_import(const struct kwin_ff_filemeta *s,const char *dll,const char *name,u16 ordinal) {
    if (!s || !ready(s->identity) || s->identity->owner!=s->owner) return 0;
    return kcrt_import(ops,ARRAY_LEN(ops),s->owner,dll,name,ordinal);
}
static u32 rename_info(const kwin_vm *vm,u64 at,u32 bytes) {
    /* Win64 FILE_RENAME_INFO: the name begins at 20, not at sizeof
     * the padded C structure. It is counted UTF-16, not NUL terminated. */
    u32 count;
    u64 root;
    u8 replace;
    if (bytes<22) return INVALID;
    if (!kwin_vm_read(vm,&replace,at,1) || !kwin_vm_read(vm,&root,at+8,8) ||
        !kwin_vm_read(vm,&count,at+16,4)) return NO_ACCESS;
    if (replace>1 || !count || (count&1) || count>bytes-20 || count>65534) return INVALID;
    if (root) return UNSUPPORTED;
    for (u32 j=0;j<count;j+=2) {
        u16 ch;
        if (!kwin_vm_read(vm,&ch,at+20+j,2)) return NO_ACCESS;
        if (!ch) return INVALID;
    }
    return 0;
}
u32 kwin_ff_filemeta_validate(const kwin_vm *vm,u32 op,const u64 a[12]) {
    if (!vm || !a) return INVALID;
    if (op==KFM_SetFileTime) {
        /* NULL, zero and all-ones are supported sentinel values. They
         * change no authorization requirements on the installation. */
        for (u32 j=1;j<=3;j++) if (a[j] && !kwin_vm_check(vm,a[j],8,KWIN_VM_R))
            return NO_ACCESS;
        return 0;
    }
    if (op!=KFM_SetFileInformationByHandle) return INVALID;
    const u32 kind=(u32)a[1],bytes=(u32)a[3];
    u32 required;
    switch (kind) {
    case BASIC: required=40; break;
    case DISPOSITION: required=1; break;
    case ALLOCATION: case END_OF_FILE: required=8; break;
    case RENAME: required=22; break;
    case IO_PRIORITY: required=4; break;
    case DISPOSITION_EX: case RENAME_EX: case CASE_SENSITIVE: return UNSUPPORTED;
    default: return INVALID;
    }
    if (bytes<required) return INVALID;
    if (!kwin_vm_check(vm,a[2],bytes,KWIN_VM_R)) return NO_ACCESS;
    if (kind==RENAME) return rename_info(vm,a[2],bytes);
    if (kind==DISPOSITION) {
        u8 flag;
        if (!kwin_vm_read(vm,&flag,a[2],1)) return NO_ACCESS;
        if (flag>1) return INVALID;
    } else if (kind==ALLOCATION || kind==END_OF_FILE) {
        u64 size;
        if (!kwin_vm_read(vm,&size,a[2],8)) return NO_ACCESS;
        if (size>>63) return INVALID;
    } else if (kind==BASIC) {
        u32 attr;
        if (!kwin_vm_read(vm,&attr,a[2]+32,4)) return NO_ACCESS;
        if ((attr&0x80) && attr!=0x80) return INVALID;
        if (attr&~UINT32_C(0x31a7)) return UNSUPPORTED;
    } else if (kind==IO_PRIORITY) {
        u32 level;
        if (!kwin_vm_read(vm,&level,a[2],4)) return NO_ACCESS;
        /* The synchronous memory-backed reader has no I/O priority queues. */
        return level<=2?UNSUPPORTED:INVALID;
    }
    return 0;
}
/* A writable file is a different broker kind. No metadata mutation
 * reaches the immutable installer. Only bounded supervisor copies cross
 * into this volume; the volume checks rights and object type again. */
static u32 scratch(const struct kwin_ff_scratch_api *api,const kwin_vm *vm,u32 op,const u64 a[12]) {
    if (!api || !api->ctx || !api->view) return INVALID_HANDLE;
    struct kwin_ffh_object *file=NULL;
    const u8 *view=NULL;
    u32 size=0;
    u32 error=api->view(api->ctx,a[0],0,&file,&view,&size);
    if (error || !file) return error && error!=KFS_OUTSIDE?error:INVALID_HANDLE;
    error=kwin_ff_filemeta_validate(vm,op,a);
    if (error) return error;
    if (op==KFM_SetFileTime) {
        u64 values[3]={0};
        const u64 *fields[3]={0};
        for (u32 j=0;j<3;j++) if (a[j+1]) {
            if (!kwin_vm_read(vm,values+j,a[j+1],8)) return NO_ACCESS;
            fields[j]=values+j;
        }
        return api->times?api->times(api->ctx,a[0],fields[0],fields[1],fields[2]):UNSUPPORTED;
    }
    switch ((u32)a[1]) {
    case BASIC: {
        u64 data[5];
        if (!kwin_vm_read(vm,data,a[2],sizeof data)) return NO_ACCESS;
        /* No mutable attributes or separate change-time hook. Refuse
         * unsupported members atomically before setting any other date. */
        if ((data[3] && data[3]!=UINT64_MAX) || (u32)data[4]) return UNSUPPORTED;
        return api->times?api->times(api->ctx,a[0],data,data+1,data+2):UNSUPPORTED;
    }
    case END_OF_FILE: {
        u64 length;
        if (!kwin_vm_read(vm,&length,a[2],sizeof length)) return NO_ACCESS;
        return api->truncate?api->truncate(api->ctx,a[0],length):UNSUPPORTED;
    }
    case DISPOSITION: {
        u8 remove;
        if (!kwin_vm_read(vm,&remove,a[2],1)) return NO_ACCESS;
        return api->dispose?api->dispose(api->ctx,a[0],remove!=0):UNSUPPORTED;
    }
    default: return UNSUPPORTED;
    }
}
bool kwin_ff_filemeta_call(const struct kwin_ff_filemeta *s,struct kwin_process *p,struct regs *r) {
    if (!s || !ready(s->identity) || s->identity->owner!=s->owner ||
        !p || p->vm!=s->owner || !kwin_process_ready(p) || !r || (r->cs&3)!=3) return false;
    const struct kcrt_contract *e=kcrt_lookup(ops,ARRAY_LEN(ops),r->rax);
    u64 a[12];
    if (!e || !kwin_invoke_args(p->vm,r,e->argc,a)) return false;
    u16 index;
    u32 error=INVALID_HANDLE;
    if (kwin_ffh_file_lookup(s->identity->broker,a[0],&index) && index<s->identity->count) {
        error=kwin_ff_filemeta_validate(s->owner,e->op,a);
        /* KFFH_INSTALL_FILE handles are metadata-only or FILE_GENERIC_READ.
         * Neither grants FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA or DELETE.
         * Do not change any times, seek position, names, flags or bytes. */
        if (!error) error=DENIED;
    }
    else error=scratch(s->identity->scratch,p->vm,e->op,a);
    r->rax=error?0:1;
    return !error || kwin_process_write_error(p,error);
}
