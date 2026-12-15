#pragma once
#include "kwin_ff_scratch.h"
enum {
    F_MISSING=2, F_PATH=3, F_LIMIT=4, F_DENIED=5, F_HANDLE=6, F_NOMEM=8,
    F_DIFFERENT=17, F_END=18, F_SHARE=32, F_UNSUPPORTED=50, F_EXISTS=80,
    F_BAD=87, F_SHORT=122, F_NAME=123, F_SEEK=131, F_NOTEMPTY=145, F_ALREADY=183,
    F_LONG=206, F_NOTDIR=267, F_OVERFLOW=534, F_ACCESS=998, F_FULL=112, F_CANCELLED=1235,
    F_RDONLY=1, F_HIDDEN=2, F_SYSTEM=4, F_DIR=16, F_ARCHIVE=32, F_NORMAL=128,
    F_TEMP=256, F_ATTRS=0x31a7, F_OPEN=3, F_BACKUP=0x02000000, F_SEQ=0x08000000,
    F_MOUNT=10, F_NAMELEN=260, F_NONE=KFS_NODES, F_BASES=5, F_CURSORS=16,
    F_VOLUME=0x4b465331
};
struct kfs_file {
    u16 name[F_NAMELEN];
    u16 parent,leaf;
    u32 serial,attributes,bytes,capacity;
    bool pending;
    u8 *data;
    u64 times[3];
};
struct kfs_path { u16 name[F_NAMELEN]; u16 parent,leaf,slot; bool trailing; };
struct kfs_cursor { u32 number,serial[KFS_NODES]; u16 next; };
struct kfs_bank {
    u32 serial,committed;
    struct kfs_file files[KFS_NODES];
    struct kfs_cursor cursors[F_CURSORS];
};
bool kfs_live(const struct kwin_ff_scratch *s);
bool kfs_match(const u16 *pat,const u16 *text,bool sensitive);
bool kfs_root(const u16 *path);
u32 kfs_resolve(struct kwin_ff_scratch *s,const u16 *name,bool wildcard,struct kfs_path *out);
u32 kfs_access(struct kwin_ff_scratch *s,u64 handle,u32 rights,
               struct kwin_ffh_object **object,struct kfs_file **file);
u32 kfs_open_file(struct kwin_ff_scratch *s,const u16 *path,u32 rights,u32 share,
                  u32 disposition,u32 attributes,bool directory,bool onclose,u64 *handle,bool *exists);
u32 kfs_write_guest(struct kwin_ff_scratch *s,u64 handle,u64 address,u32 length);
u32 kfs_directory(struct kwin_ff_scratch *s,const u16 *path);
u32 kfs_set_attributes(struct kwin_ff_scratch *s,const u16 *path,u32 attributes);
u32 kfs_move(struct kwin_ff_scratch *s,const u16 *source,const u16 *target,bool replace);
u32 kfs_copy(struct kwin_ff_scratch *s,const u16 *target,const u8 *source,u32 bytes,
             u32 attributes,bool exclusive);
bool kfs_storage_enable(struct kwin_ff_scratch *s,struct kwin_ff_identity *id);
void kfs_storage_release(struct kwin_ff_scratch *s);
