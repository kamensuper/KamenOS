/* FalsFS - the KamenOS filesystem. Shared between the kernel and the host image builder (FFS_HOST). */
#pragma once
#ifdef FFS_HOST
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64; typedef int64_t i64;
#else
#include "k.h"
#endif

#define FFS_BS 4096u
#define FFS_MAGIC 0x00315346534C4146ULL          /* the bytes "FALSFS1\0" on disk (little-endian) */
#define FFS_NAME_MAX 57
enum { FFS_T_FREE = 0, FFS_T_FILE = 1, FFS_T_DIR = 2 };
enum { FFS_OK = 0, FFS_ENOENT = -1, FFS_EEXIST = -2, FFS_ENOSPC = -3, FFS_ENOTDIR = -4, FFS_ENOTEMPTY = -5, FFS_EINVAL = -6, FFS_EIO = -7, FFS_EISDIR = -8 };

typedef struct blkdev {
    char name[24], model[44];
    u64 nblocks;                                  /* size in 4 KiB blocks */
    u8 *mem;                                      /* non-NULL for memory-backed devices */
    void *priv; u64 offset;                       /* driver data; partition offset in 512-byte sectors */
    int (*read)(struct blkdev *d, u64 blk, u32 n, void *buf);
    int (*write)(struct blkdev *d, u64 blk, u32 n, const void *buf);
    int (*flush)(struct blkdev *d);
    bool dirty, failed;
} blkdev_t;

struct ffs_super {
    u64 magic; u32 version, block_size; u64 total_blocks;
    u32 inode_count, bitmap_start, bitmap_blocks, itable_start, itable_blocks, data_start;
    u64 free_blocks; u32 free_inodes, root_ino, mount_count, pad; u64 wtime; char label[32];
};
struct ffs_inode { u16 type, nlink; u32 flags; u64 size, mtime, ctime; u32 direct[12], indirect, dindirect; u8 pad[40]; };
struct ffs_dirent { u32 ino; u8 type, namelen; char name[58]; };
typedef struct { u32 ino; int type; u64 size, mtime; } ffs_stat_t;

#define FFS_NCACHE 64
typedef struct ffs {
    blkdev_t *dev; struct ffs_super sb; u8 *bitmap; bool sb_dirty; u32 blk_hint, ino_hint, stamp;
    struct { u32 blk, stamp; u8 valid, dirty; u8 *data; } cache[FFS_NCACHE];
} ffs_t;

int ffs_format(blkdev_t *dev, const char *label);
ffs_t *ffs_mount(blkdev_t *dev);
int ffs_sync(ffs_t *f);
int ffs_writeback(ffs_t *f, int budget);  /* stage at most budget dirty pages; 1 if more remain */
int ffs_stat(ffs_t *f, const char *path, ffs_stat_t *st);
int ffs_create(ffs_t *f, const char *path, int type);            /* FFS_T_FILE or FFS_T_DIR */
int ffs_unlink(ffs_t *f, const char *path);
int ffs_rename(ffs_t *f, const char *from, const char *to);
int ffs_truncate(ffs_t *f, const char *path, u64 size);
i64 ffs_read(ffs_t *f, const char *path, u64 off, void *buf, u64 n);
i64 ffs_write(ffs_t *f, const char *path, u64 off, const void *buf, u64 n);   /* file must exist */
int ffs_replace(ffs_t *f, const char *path, const void *buf, u64 n);          /* file must exist; all or nothing */
int ffs_readdir(ffs_t *f, const char *path, u32 *cursor, struct ffs_dirent *out);  /* 1 = entry, 0 = end */
const char *ffs_strerror(int e);
