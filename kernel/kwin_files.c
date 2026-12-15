/* There is no guest-controlled pathname translation. Only these two literal
 * native paths can enter KamenOS VFS, once, on a dedicated live RAM boot.
 * Once the guest starts, every per-handle read uses that immutable snapshot.
 * This intentionally does not implement Win32 writes, async, UNC, devices,
 * directory enumeration, path normalization, or unrestricted file handles. */
#include "kwin_files.h"
#include "desk.h"

enum {
    FILE_NOT_FOUND=2, TOO_MANY_OPEN_FILES=4, ACCESS_DENIED=5, INVALID_HANDLE=6,
    SHARING_VIOLATION=32, INVALID_PARAMETER=87, NEGATIVE_SEEK=131,
    NO_ACCESS=998, NAME_LIMIT=80
};
static const struct { const char *guest,*native; } paths[KWF_DOCS]={
    {"c:\\kamenos\\docs\\guide.txt","/usr/share/kwin/guide.txt"},
    {"c:\\kamenos\\docs\\notes.txt","/usr/share/kwin/notes.txt"}
};

/* Process identities come from a never-reused file-only token band. The
 * Win64 lab runs one CPU, one service call at a time. Stop on exhaustion. */
static u32 next_file=0x58000000u;
bool kwin_files_handle_kind(u64 h) {
    return h>=0x58000000u && h<0x59000000u && !(h&3);
}
void kwin_files_release(struct kwin_files *s) {
    if (!s) return;
    for (unsigned i=0;i<KWF_DOCS;++i) {
        if (s->docs[i].bytes) kfree(s->docs[i].bytes);
    }
    *s=(struct kwin_files){0};
}
bool kwin_files_snapshot(struct kwin_files *s,kwin_vm *vm,const struct blkdev *ram) {
    if (!s || s->owner || !vm || !kwin_vm_cr3(vm) || !ram || !ram->mem || ram->failed ||
        nmounts!=1 || strcmp(mounts[0].prefix,"/") || !mounts[0].fs ||
        mounts[0].fs->dev!=ram) return false;
    for (unsigned i=0;i<KWF_DOCS;++i) {
        ffs_stat_t st;
        const char *name=paths[i].native;
        if (vfs_stat(name,&st) || st.type!=FFS_T_FILE || st.size>KWF_BYTES) goto fail;
        struct kwin_document *doc=&s->docs[i];
        doc->bytes=vfs_read_all(name,&doc->length);
        if (!doc->bytes || doc->length!=st.size) goto fail;
    }
    s->owner=vm;
    return true;
fail:
    kwin_files_release(s);
    return false;
}
static const struct kwin_document *find_document(struct kwin_files *s,u64 ptr,u32 *error) {
    char name[NAME_LIMIT];
    *error=ACCESS_DENIED;
    if (ptr>KWIN_VM_END-2) { *error=NO_ACCESS; return NULL; }
    for (unsigned n=0;n<NAME_LIMIT;n++) {
        u16 ch;
        if (!kwin_vm_read(s->owner,&ch,ptr+2*n,sizeof ch)) { *error=NO_ACCESS; return NULL; }
        if (!ch) {
            name[n]=0;
            for (unsigned i=0;i<KWF_DOCS;i++) {
                if (!strcmp(name,paths[i].guest)) { *error=0; return &s->docs[i]; }
            }
            /* A leaf not in the two-file manifest is absent. Never look up
             * that spelling in the underlying Kamen filesystem. */
            const char prefix[]="c:\\kamenos\\docs\\";
            if (n>sizeof prefix-1 && !strncmp(name,prefix,sizeof prefix-1)) {
                const char *leaf=name+sizeof prefix-1;
                if (!strchr(leaf,'\\') && !strchr(leaf,'/') && !strchr(leaf,':') &&
                    !strstr(leaf,"..") && name[n-1]!='.' && name[n-1]!=' ')
                    *error=FILE_NOT_FOUND;
            }
            return NULL;
        }
        if (ch<32 || ch>126) return NULL;
        name[n]=(char)(ch>='A' && ch<='Z' ? ch-'A'+'a' : ch);
    }
    return NULL;
}
static struct kwin_file_slot *lookup(struct kwin_files *s,u64 handle) {
    if (kwin_files_handle_kind(handle))
        for (unsigned i=0;i<KWF_SLOTS;i++) if (s->slots[i].handle==handle) return &s->slots[i];
    return NULL;
}
static u32 open_document(struct kwin_files *s,const u64 *a,u64 *value) {
    *value=UINT64_MAX; /* INVALID_HANDLE_VALUE, not NULL */
    /* GENERIC_READ only, OPEN_EXISTING only. No handle inheritance,
     * alternate object, asynchronous mode, or create/truncate semantics. */
    if ((u32)a[1]!=0x80000000u || (u32)a[4]!=3) return ACCESS_DENIED;
    if (((u32)a[2]&~7u) || a[3] || ((u32)a[5]!=0 && (u32)a[5]!=0x80) || a[6])
        return INVALID_PARAMETER;
    u32 error;
    const struct kwin_document *doc=find_document(s,a[0],&error);
    if (!doc) return error;
    u32 index=(u32)(doc-s->docs);
    bool shared=a[2]&1;
    struct kwin_file_slot *slot=NULL;
    for (unsigned i=0;i<KWF_SLOTS;i++) {
        struct kwin_file_slot *h=&s->slots[i];
        if (!h->handle) { if (!slot) slot=h; }
        else if (h->index==index && !(h->share_read && shared)) return SHARING_VIOLATION;
    }
    if (!slot || !kwin_files_handle_kind(next_file)) return TOO_MANY_OPEN_FILES;
    *slot=(struct kwin_file_slot){.handle=next_file,.index=index,.share_read=shared};
    next_file+=4;
    *value=slot->handle;
    ++s->stats.opened;
    return 0;
}
static u32 read_document(struct kwin_files *s,struct kwin_file_slot *slot,const u64 *a) {
    u32 count=0;
    /* Win32 synchronous ReadFile initializes the byte count before checking
     * the request; an invalid buffer must not advance the file pointer. */
    if (!a[3]) return INVALID_PARAMETER;
    if (!kwin_vm_write(s->owner,a[3],&count,sizeof count)) return NO_ACCESS;
    if (!slot) return INVALID_HANDLE;
    if (a[4]) return INVALID_PARAMETER;
    struct kwin_document *doc=&s->docs[slot->index];
    if (slot->position<doc->length)
        count=MIN((u32)a[2],doc->length-(u32)slot->position);
    if (count) {
        if (!kwin_vm_check(s->owner,a[1],count,KWIN_VM_W)) return NO_ACCESS;
        if (a[3]<a[1]+count && a[1]<a[3]+sizeof count) return INVALID_PARAMETER;
        if (!kwin_vm_write(s->owner,a[1],doc->bytes+slot->position,count) ||
            !kwin_vm_write(s->owner,a[3],&count,sizeof count)) return NO_ACCESS;
    }
    slot->position+=count;
    ++s->stats.reads; s->stats.bytes+=count;
    return 0;
}
static u32 seek_document(struct kwin_files *s,struct kwin_file_slot *slot,const u64 *a) {
    u32 method=(u32)a[3];
    if (method>2) return INVALID_PARAMETER;
    /* Deliberate lab limit: accept only [0, INT64_MAX] positions even
     * for FILE_BEGIN. Work with unsigned magnitudes to avoid negating
     * INT64_MIN or overflowing a signed intermediate. */
    u64 base=method==0 ? 0 : (method==1 ? slot->position : s->docs[slot->index].length);
    u64 pos;
    if (a[1]>>63) {
        u64 distance=0-a[1];
        if (distance>base) return NEGATIVE_SEEK;
        pos=base-distance;
    } else {
        if (base>(u64)INT64_MAX-a[1]) return INVALID_PARAMETER;
        pos=base+a[1];
    }
    if (a[2] && !kwin_vm_write(s->owner,a[2],&pos,sizeof pos)) return NO_ACCESS;
    slot->position=pos;
    ++s->stats.seeks;
    return 0;
}

bool kwin_files_dispatch(struct kwin_files *s,kwin_vm *vm,u32 op,const u64 a[13],
                         u64 *value,u32 *error) {
    if (!s || !vm || s->owner!=vm || !a || !value || !error ||
        op<KWF_CreateFileW || op>KWF_GetFileSize) return false;
    *value=0;
    *error=0;
    if (op==KWF_CreateFileW) {
        *error=open_document(s,a,value);
    } else if (op==KWF_GetFileAttributesW) {
        *value=find_document(s,a[0],error)?1u:UINT32_MAX; /* READONLY */
    } else {
        struct kwin_file_slot *h=lookup(s,a[0]);
        if (op==KWF_ReadFile) {
            *error=read_document(s,h,a);
            *value=!*error;
        } else if (!h) {
            *error=INVALID_HANDLE;
            if (op==KWF_GetFileSize) *value=UINT32_MAX;
        } else {
            u64 size=s->docs[h->index].length;
            switch (op) {
            case KWF_GetFileType: *value=1; break; /* FILE_TYPE_DISK */
            case KWF_GetFileSizeEx:
                if (!kwin_vm_write(vm,a[1],&size,sizeof size)) *error=NO_ACCESS;
                else *value=1;
                break;
            case KWF_GetFileSize: {
                u32 high=0;
                if (a[1] && !kwin_vm_write(vm,a[1],&high,sizeof high)) {
                    *error=NO_ACCESS;
                    *value=UINT32_MAX;
                } else *value=size;
                break;
            }
            case KWF_SetFilePointerEx:
                *error=seek_document(s,h,a);
                *value=!*error;
                break;
            case KWF_CloseHandle:
                *h=(struct kwin_file_slot){0};
                ++s->stats.closed;
                *value=1;
                break;
            default: return false;
            }
        }
    }
    if (*error) ++s->stats.denied;
    return true;
}
