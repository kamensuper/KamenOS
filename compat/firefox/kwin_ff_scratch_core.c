/* One bounded, private RAM volume per sealed guest. Names are protected
 * supervisor copies, never passed to a native filesystem or PE loader.
 * No writable sharing across processes. Each service runs synchronously. */
#include "kwin_ff_scratch_private.h"
static const char mount[]="C:\\KamenOS";
_Static_assert(sizeof mount==F_MOUNT+1,"profile prefix");
_Static_assert(KFS_NODES<=256,"file object index range");
_Static_assert(sizeof(struct kfs_bank)<192*1024,"bounded volume metadata");

static u16 fold(u16 c) { return c>='A' && c<='Z'?(u16)(c+32):c; }
static bool equal(const u16 *a,const u16 *b) {
    while (*a && fold(*a)==fold(*b)) { a++; b++; }
    return *a==*b;
}
bool kfs_root(const u16 *name) {
    if (!name) return false;
    for (u32 j=0;j<F_MOUNT;j++) if (fold(name[j])!=fold((u16)mount[j])) return false;
    return !name[F_MOUNT] || name[F_MOUNT]=='\\';
}
bool kfs_match(const u16 *pat,const u16 *text,bool sensitive) {
    if (pat[0]=='*' && pat[1]=='.' && pat[2]=='*' && !pat[3]) return true;
    const u16 *star=NULL,*retry=NULL;
    while (*text) {
        if (*pat=='*') { star=++pat; retry=text; }
        else if (*pat=='?' || (sensitive?*pat==*text:fold(*pat)==fold(*text))) { pat++; text++; }
        else if (star) { pat=star; text=++retry; }
        else return false;
    }
    while (*pat=='*') pat++;
    return !*pat;
}
bool kfs_live(const struct kwin_ff_scratch *s) {
    return s && s->owner && s->bank && s->identity && s->identity->owner==s->owner &&
           s->identity->broker && s->identity->broker->owner==s->owner &&
           s->identity->scratch==&s->api && s->api.ctx==s;
}
static bool active(const struct kwin_ff_scratch *s,u16 slot,bool *deletable) {
    const struct kwin_ff_handles *b=s->identity->broker;
    bool any=false;
    *deletable=true;
    for (u32 j=0;j<KWIN_FFH_CAP;j++) {
        const struct kwin_ffh_object *o=b->objects+j;
        if (o->type==KFFH_TEMP && o->refs && o->asset==slot) {
            any=true;
            if (!(o->share_mask&4)) *deletable=false;
        }
    }
    return any;
}
static void discard(struct kwin_ff_scratch *s,struct kfs_file *f) {
    if (f->data) {
        memset(f->data,0,f->capacity);
        kfree(f->data);
        s->bank->committed-=f->capacity;
    }
    f->capacity=f->bytes=0;
    f->data=NULL;
}
/* Closing a duplicated handle is owned by the NT broker. Collect deleted
 * files only after its final object reference has gone; slot reuse cannot
 * revive a handle or return a new file to an old enumeration cursor. */
static void collect(struct kwin_ff_scratch *s) {
    for (u16 i=F_BASES;i<KFS_NODES;i++) {
        struct kfs_file *f=s->bank->files+i;
        bool can;
        if (f->pending && !active(s,i,&can)) {
            discard(s,f);
            memset(f,0,sizeof *f);
        }
    }
}
static u16 lookup(const struct kwin_ff_scratch *s,const u16 *name) {
    for (u16 i=0;i<KFS_NODES;i++) {
        const struct kfs_file *f=s->bank->files+i;
        if (f->serial && equal(f->name,name)) return i;
    }
    return F_NONE;
}
static bool device(const u16 *name,u32 n) {
    u32 i=0;
    while (i<n && name[i]!='.') i++;
    if (i!=3 && i!=4) return false;
    const u16 a=fold(name[0]),b=fold(name[1]),c=fold(name[2]);
    if (i==3) return (a=='a' && b=='u' && c=='x') || (a=='c' && b=='o' && c=='n') ||
                     (a=='p' && b=='r' && c=='n') || (a=='n' && b=='u' && c=='l');
    return name[3]>='1' && name[3]<='9' &&
           ((a=='c' && b=='o' && c=='m') || (a=='l' && b=='p' && c=='t'));
}
u32 kfs_resolve(struct kwin_ff_scratch *s,const u16 *name,bool wildcard,struct kfs_path *out) {
    if (!kfs_live(s) || !name || !out) return F_BAD;
    if (!kfs_root(name)) return KFS_OUTSIDE;
    collect(s);
    *out=(struct kfs_path){.parent=F_NONE,.slot=F_NONE,.leaf=3};
    for (u32 i=0;i<F_MOUNT;i++) out->name[i]=(u16)mount[i];
    u32 n=F_MOUNT;
    for (;n<F_NAMELEN && name[n];n++) {
        const u16 c=name[n];
        if (c<32 || c>126 || c==':' || c=='/' || c=='"' || c=='>' || c=='<' || c=='|')
            return F_NAME;
        out->name[n]=c;
    }
    if (n==F_NAMELEN) return F_LONG;
    if (out->name[n-1]=='\\') {
        if (wildcard) return F_NAME;
        out->trailing=true;
        out->name[--n]=0;
    }
    if (n==F_MOUNT) { out->slot=0; return 0; }
    out->parent=0;
    for (u32 i=F_MOUNT+1;i<=n;) {
        const u32 first=i;
        bool stars=false;
        while (i<n && out->name[i]!='\\') {
            if (out->name[i]=='*' || out->name[i]=='?') stars=true;
            i++;
        }
        if (i==first || out->name[i-1]==' ' || out->name[i-1]=='.' ||
            (stars && (!wildcard || i!=n)) || device(out->name+first,i-first)) return F_NAME;
        out->leaf=(u16)first;
        if (i==n) break;
        out->name[i]=0;
        u16 j=lookup(s,out->name);
        out->name[i++]='\\';
        if (j==F_NONE || s->bank->files[j].pending || !(s->bank->files[j].attributes&F_DIR))
            return F_PATH;
        out->parent=j;
    }
    out->slot=lookup(s,out->name);
    if (out->slot!=F_NONE && s->bank->files[out->slot].pending) return F_DENIED;
    if (out->slot!=F_NONE && out->trailing && !(s->bank->files[out->slot].attributes&F_DIR))
        return F_NOTDIR;
    return 0;
}
static u16 available(const struct kwin_ff_scratch *s) {
    if (s->bank->serial==UINT32_MAX) return F_NONE;
    for (u16 i=F_BASES;i<KFS_NODES;i++) if (!s->bank->files[i].serial) return i;
    return F_NONE;
}
static void place(struct kfs_file *f,const struct kfs_path *path) {
    memcpy(f->name,path->name,sizeof f->name);
    f->parent=path->parent;
    f->leaf=path->leaf;
}
static void insert(struct kwin_ff_scratch *s,u16 slot,const struct kfs_path *path,u32 attrs) {
    struct kfs_file *f=s->bank->files+slot;
    memset(f,0,sizeof *f);
    f->attributes=attrs;
    f->serial=++s->bank->serial;
    place(f,path);
}
static bool nonempty(const struct kwin_ff_scratch *s,u16 slot) {
    for (u16 i=1;i<KFS_NODES;i++) {
        const struct kfs_file *f=s->bank->files+i;
        if (f->serial && f->parent==slot) return true;
    }
    return false;
}
static u32 allocate_data(struct kwin_ff_scratch *s,struct kfs_file *f,u32 needed) {
    if (needed<=f->capacity) return 0;
    if (needed>KFS_FILE_LIMIT) return F_FULL;
    const u32 required=(needed+4095u)&~4095u;
    const u32 available_bytes=KFS_BYTES-s->bank->committed+f->capacity;
    if (required>available_bytes) return F_FULL;
    /* Amortize repeated single-byte stream writes, but fall back to the
     * exact page count under quota or allocator pressure. */
    u32 cap=MAX(required,MIN(2u*f->capacity,KFS_FILE_LIMIT));
    if (cap>available_bytes) cap=required;
    u8 *p=kmalloc_try(cap);
    if (!p && cap!=required) { cap=required; p=kmalloc_try(cap); }
    if (!p) return F_NOMEM;
    memset(p,0,cap);
    const u32 size=f->bytes;
    if (size) memcpy(p,f->data,size);
    discard(s,f);
    s->bank->committed+=cap;
    f->data=p; f->capacity=cap; f->bytes=size;
    return 0;
}
u32 kfs_access(struct kwin_ff_scratch *s,u64 handle,u32 rights,
               struct kwin_ffh_object **object,struct kfs_file **file) {
    if (!kfs_live(s) || !object || !file) return F_HANDLE;
    struct kwin_ffh_object *o=NULL;
    u32 err=kwin_ffh_temp_access(s->identity->broker,handle,rights,&o);
    if (err) return err;
    if (o->asset>=KFS_NODES || !s->bank->files[o->asset].serial) return F_HANDLE;
    *object=o; *file=s->bank->files+o->asset;
    return 0;
}
static u32 view(void *ctx,u64 handle,u32 rights,struct kwin_ffh_object **object,
                const u8 **bytes,u32 *size) {
    struct kfs_file *f;
    if (!bytes || !size) return F_BAD;
    u32 e=kfs_access(ctx,handle,rights,object,&f);
    if (e) return e;
    if ((f->attributes&F_DIR) && (rights&(KFS_READ|KFS_WRITE|KFS_APPEND))) return F_DENIED;
    *bytes=(rights&KFS_READ)?f->data:NULL; *size=f->bytes;
    return 0;
}
static const u16 *name_of(void *ctx,u16 asset) {
    const struct kwin_ff_scratch *s=ctx;
    if (!kfs_live(s) || asset>=KFS_NODES || !s->bank->files[asset].serial) return NULL;
    return s->bank->files[asset].name;
}
u32 kfs_open_file(struct kwin_ff_scratch *s,const u16 *path,u32 rights,u32 share,
                  u32 disposition,u32 attributes,bool directory,bool onclose,u64 *handle,bool *exists) {
    if (!kfs_live(s) || !path || !handle || !exists || disposition<1 || disposition>5 ||
        (share&~7u) || (attributes&~(u32)F_ATTRS)) return F_BAD;
    struct kfs_path q;
    u32 e=kfs_resolve(s,path,false,&q);
    if (e) return e;
    const bool present=q.slot!=F_NONE,truncate=disposition==2 || disposition==5;
    *exists=present;
    if (!present && q.trailing) return F_PATH;
    if (!present && (disposition==F_OPEN || disposition==5)) return F_MISSING;
    if (present && disposition==1) return F_EXISTS;
    if (truncate && !(rights&KFS_WRITE)) return F_DENIED;
    if (onclose) rights|=KFS_DELETE;
    if (present) {
        const struct kfs_file *f=s->bank->files+q.slot;
        if ((f->attributes&F_DIR) &&
            (!directory || disposition!=F_OPEN || onclose || (rights&(KFS_WRITE|KFS_APPEND))))
            return F_DENIED;
        if ((f->attributes&F_RDONLY) && (rights&(KFS_WRITE|KFS_APPEND|KFS_DELETE))) return F_DENIED;
        if (disposition==2 && (f->attributes&(F_HIDDEN|F_SYSTEM)&~attributes)) return F_DENIED;
    } else {
        q.slot=available(s);
        if (q.slot==F_NONE) return F_FULL;
    }
    e=kwin_ffh_temp_open(s->identity->broker,q.slot,rights,share,handle);
    if (e) return e;
    struct kfs_file *f=s->bank->files+q.slot;
    if (!present) insert(s,q.slot,&q,(attributes&~(u32)F_NORMAL)|F_ARCHIVE);
    if (truncate) {
        discard(s,f);
        if (disposition==2) f->attributes=(attributes&~(u32)F_NORMAL)|F_ARCHIVE;
    }
    if (onclose) f->pending=true;
    return 0;
}
static u32 open_crt(void *ctx,const u16 *path,u32 rights,u32 share,u32 disposition,u64 *handle) {
    bool existed;
    return kfs_open_file(ctx,path,rights,share,disposition,0,false,false,handle,&existed);
}
static u32 close_crt(void *ctx,u64 handle) {
    struct kwin_ff_scratch *s=ctx;
    if (!kfs_live(s)) return F_HANDLE;
    u32 e=kwin_ffh_temp_close(s->identity->broker,handle);
    if (!e) collect(s);
    return e;
}
static u32 write_common(struct kwin_ff_scratch *s,u64 handle,const u8 *data,u64 address,
                        u32 length,bool append,bool guest) {
    struct kwin_ffh_object *o;
    struct kfs_file *f;
    u32 e=kfs_access(s,handle,KFS_WRITE,&o,&f);
    if (e==F_DENIED) { e=kfs_access(s,handle,KFS_APPEND,&o,&f); append=true; }
    if (e) return e;
    if (f->attributes&F_DIR) return F_DENIED;
    if (!length) return 0;
    const u64 pos=append?f->bytes:o->cursor;
    if (pos>KFS_FILE_LIMIT || length>KFS_FILE_LIMIT-pos) return F_FULL;
    if (guest?!kwin_vm_check(s->owner,address,length,KWIN_VM_R):!data) return F_ACCESS;
    /* A trusted stream may feed part of its last read view back to this
     * same file. Pin an offset rather than a pointer across reallocation. */
    const uintptr_t offset=(uintptr_t)data-(uintptr_t)f->data;
    const bool own=!guest && f->data && offset<f->capacity;
    if (own && (offset>f->bytes || length>f->bytes-offset)) return F_BAD;
    const u32 end=(u32)pos+length;
    e=allocate_data(s,f,end);
    if (e) return e;
    if (pos>f->bytes) memset(f->data+f->bytes,0,(size_t)(pos-f->bytes));
    if (guest) {
        if (!kwin_vm_read(s->owner,f->data+pos,address,length)) return F_ACCESS;
    } else memmove(f->data+pos,own?f->data+offset:data,length);
    if (end>f->bytes) f->bytes=end;
    f->attributes=(f->attributes&~(u32)F_NORMAL)|F_ARCHIVE;
    o->cursor=end;
    return 0;
}
static u32 write_crt(void *ctx,u64 handle,const u8 *data,u32 length,bool append) {
    return write_common(ctx,handle,data,0,length,append,false);
}
u32 kfs_write_guest(struct kwin_ff_scratch *s,u64 handle,u64 address,u32 length) {
    return write_common(s,handle,NULL,address,length,false,true);
}
static u32 truncate_file(void *ctx,u64 handle,u64 size) {
    struct kwin_ff_scratch *s=ctx;
    struct kwin_ffh_object *o;
    struct kfs_file *f;
    u32 e=kfs_access(s,handle,KFS_WRITE,&o,&f);
    if (e) return e;
    if (f->attributes&F_DIR) return F_DENIED;
    if (size>KFS_FILE_LIMIT) return F_FULL;
    if (!size) discard(s,f);
    else {
        e=allocate_data(s,f,(u32)size);
        if (e) return e;
        if (size>f->bytes) memset(f->data+f->bytes,0,(size_t)(size-f->bytes));
        else if (f->bytes>size) memset(f->data+size,0,(size_t)(f->bytes-size));
        f->bytes=(u32)size;
    }
    f->attributes=(f->attributes&~(u32)F_NORMAL)|F_ARCHIVE;
    return 0;
}
u32 kfs_directory(struct kwin_ff_scratch *s,const u16 *path) {
    struct kfs_path q;
    u32 e=kfs_resolve(s,path,false,&q);
    if (e) return e;
    if (q.slot!=F_NONE) return F_ALREADY;
    const u16 slot=available(s);
    if (slot==F_NONE) return F_FULL;
    insert(s,slot,&q,F_DIR);
    return 0;
}
static u32 set_times(void *ctx,u64 handle,const u64 *creation,const u64 *access,const u64 *write) {
    struct kwin_ffh_object *o;
    struct kfs_file *f;
    u32 e=kfs_access(ctx,handle,KFS_SETATTR,&o,&f);
    if (e) return e;
    const u64 *times[3]={creation,access,write};
    for (u32 j=0;j<3;j++)
        if (times[j] && *times[j] && *times[j]!=UINT64_MAX) f->times[j]=*times[j];
    return 0;
}
u32 kfs_set_attributes(struct kwin_ff_scratch *s,const u16 *path,u32 attrs) {
    if (attrs&~(u32)F_ATTRS) return F_UNSUPPORTED;
    struct kfs_path q;
    u32 e=kfs_resolve(s,path,false,&q);
    if (e) return e;
    if (q.slot==F_NONE) return F_MISSING;
    if (q.slot<F_BASES) return F_DENIED;
    struct kfs_file *f=s->bank->files+q.slot;
    attrs=(attrs&~(u32)F_NORMAL)|(f->attributes&F_DIR);
    f->attributes=attrs?attrs:F_NORMAL;
    return 0;
}
static u32 dispose(void *ctx,u64 handle,bool remove) {
    struct kwin_ff_scratch *s=ctx;
    struct kwin_ffh_object *o;
    struct kfs_file *f;
    u32 e=kfs_access(s,handle,KFS_DELETE,&o,&f);
    if (e) return e;
    if (o->asset<F_BASES || (f->attributes&F_RDONLY)) return F_DENIED;
    if (remove && (f->attributes&F_DIR) && nonempty(s,o->asset)) return F_NOTEMPTY;
    f->pending=remove;
    return 0;
}
static u32 remove_crt(void *ctx,const u16 *path,bool directory) {
    struct kwin_ff_scratch *s=ctx;
    struct kfs_path q;
    u32 e=kfs_resolve(s,path,false,&q);
    if (e) return e;
    if (q.slot==F_NONE) return directory?F_PATH:F_MISSING;
    struct kfs_file *f=s->bank->files+q.slot;
    if (directory && !(f->attributes&F_DIR)) return F_NOTDIR;
    if (!directory && (f->attributes&(F_DIR|F_RDONLY))) return F_DENIED;
    if (directory && nonempty(s,q.slot)) return F_NOTEMPTY;
    if (q.slot<F_BASES) return F_DENIED;
    bool can;
    if (active(s,q.slot,&can) && !can) return F_SHARE;
    f->pending=true;
    collect(s);
    return 0;
}
u32 kfs_move(struct kwin_ff_scratch *s,const u16 *source,const u16 *target,bool replace) {
    struct kfs_path from,to;
    u32 e=kfs_resolve(s,source,false,&from);
    if (e==KFS_OUTSIDE && kfs_root(target)) return F_DIFFERENT;
    if (e) return e;
    if (from.slot==F_NONE) return F_MISSING;
    if (from.slot<F_BASES) return F_DENIED;
    e=kfs_resolve(s,target,false,&to);
    if (e==KFS_OUTSIDE) return F_DIFFERENT;
    if (e) return e;
    struct kfs_file *f=s->bank->files+from.slot;
    if ((f->attributes&F_DIR) && nonempty(s,from.slot)) return F_UNSUPPORTED;
    if (to.parent==from.slot) return F_BAD;
    if (to.trailing && !(f->attributes&F_DIR)) return F_NOTDIR;
    bool can;
    if (active(s,from.slot,&can) && !can) return F_SHARE;
    if (to.slot!=F_NONE && to.slot!=from.slot) {
        if (!replace) return F_ALREADY;
        struct kfs_file *old=s->bank->files+to.slot;
        if ((old->attributes&(F_RDONLY|F_DIR)) || (f->attributes&F_DIR)) return F_DENIED;
        if (active(s,to.slot,&can)) return F_SHARE;
        discard(s,old);
        memset(old,0,sizeof *old);
    }
    place(f,&to);
    return 0;
}
static u32 rename_crt(void *ctx,const u16 *source,const u16 *target) {
    return kfs_move(ctx,source,target,false);
}
u32 kfs_copy(struct kwin_ff_scratch *s,const u16 *target,const u8 *source,u32 bytes,
             u32 attributes,bool exclusive) {
    struct kfs_path to;
    if (bytes && !source) return F_BAD;
    u32 e=kfs_resolve(s,target,false,&to);
    if (e) return e;
    if (to.trailing) return F_NOTDIR;
    const bool present=to.slot!=F_NONE;
    if (present) {
        struct kfs_file *old=s->bank->files+to.slot;
        if (exclusive) return old->attributes&F_DIR?F_ALREADY:F_EXISTS;
        if ((old->attributes&(F_RDONLY|F_HIDDEN|F_DIR)) || (source && source==old->data))
            return F_DENIED;
        bool can;
        if (active(s,to.slot,&can)) return F_SHARE;
    } else {
        to.slot=available(s);
        if (to.slot==F_NONE) return F_FULL;
    }
    struct kfs_file *f=s->bank->files+to.slot;
    if (!present) insert(s,to.slot,&to,attributes);
    e=allocate_data(s,f,bytes);
    if (e) { if (!present) memset(f,0,sizeof *f); return e; }
    if (bytes) memcpy(f->data,source,bytes);
    if (f->bytes>bytes) memset(f->data+bytes,0,f->bytes-bytes);
    f->bytes=bytes;
    f->attributes=(attributes&~(u32)F_NORMAL)|F_ARCHIVE;
    return 0;
}
bool kfs_storage_enable(struct kwin_ff_scratch *s,struct kwin_ff_identity *id) {
    if (!s || s->owner || s->bank || !id || !id->owner || !id->broker || id->scratch ||
        id->broker->owner!=id->owner || kwin_vm_cr3(id->owner) ||
        (id->count!=2 && id->count!=KFI_MAX)) return false;
    for (u32 j=0;j<id->count;j++) if (!id->source[j]) return false;
    struct kfs_bank *b=kmalloc_try(sizeof *b);
    if (!b) return false;
    memset(b,0,sizeof *b);
    *s=(struct kwin_ff_scratch){.owner=id->broker->owner,.identity=id,.bank=b,
        .api={.ctx=s,.open=open_crt,.view=view,.write=write_crt,.close=close_crt,
              .remove=remove_crt,.rename=rename_crt,.name=name_of,.times=set_times,
              .truncate=truncate_file,.dispose=dispose}};
    id->scratch=&s->api;
    const char *names[F_BASES]={"C:\\KamenOS","C:\\KamenOS\\Temp","C:\\KamenOS\\AppData",
                                 "C:\\KamenOS\\AppData\\Local","C:\\KamenOS\\AppData\\Roaming"};
    const u16 parents[F_BASES]={F_NONE,0,0,2,2};
    for (u16 j=0;j<F_BASES;j++) {
        struct kfs_file *f=b->files+j;
        f->attributes=F_DIR; f->serial=++b->serial; f->parent=parents[j];
        for (u16 i=0;names[j][i];i++) {
            f->name[i]=(u16)names[j][i];
            if (f->name[i]=='\\') f->leaf=(u16)(i+1);
        }
    }
    return true;
}
void kfs_storage_release(struct kwin_ff_scratch *s) {
    if (!s) return;
    if (s->identity && s->identity->scratch==&s->api) s->identity->scratch=NULL;
    if (s->bank) {
        for (u16 j=0;j<KFS_NODES;j++) discard(s,s->bank->files+j);
        memset(s->bank,0,sizeof *s->bank);
        kfree(s->bank);
    }
    memset(s,0,sizeof *s);
}
