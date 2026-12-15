/* FalsFS implementation: bitmap allocator, 128-byte inodes (12 direct + indirect + double indirect), flat 64-byte directory entries */
#include "falsfs.h"
#ifdef FFS_HOST
#include <string.h>
#include <stdlib.h>
#include <time.h>
#define kmalloc malloc
#define kfree free
static u64 ffs_now(void) { return (u64)time(NULL); }
#else
static u64 ffs_now(void) { return clock_epoch(); }
#endif
#define PPB (FFS_BS / 4)
#define IPB (FFS_BS / sizeof(struct ffs_inode))
#define DPB (FFS_BS / sizeof(struct ffs_dirent))

const char *ffs_strerror(int e) {
    switch (e) {
    case FFS_OK: return "ok"; case FFS_ENOENT: return "no such file or directory"; case FFS_EEXIST: return "already exists";
    case FFS_ENOSPC: return "no space left on the volume"; case FFS_ENOTDIR: return "not a directory"; case FFS_ENOTEMPTY: return "directory not empty";
    case FFS_EINVAL: return "invalid name or argument"; case FFS_EISDIR: return "is a directory"; default: return "input/output error";
    }
}

/* ---- block cache ---- */
static int cflush_one(ffs_t *f, int i) {
    if (f->cache[i].valid && f->cache[i].dirty) { if (f->dev->write(f->dev, f->cache[i].blk, 1, f->cache[i].data)) return FFS_EIO; f->cache[i].dirty = 0; }
    return 0;
}
static u8 *cache_block(ffs_t *f, u32 blk, bool load) {
    if (f->dev->failed || blk >= f->sb.total_blocks) return NULL;
    if (f->dev->mem) return f->dev->mem + (u64)blk * FFS_BS;
    int victim = 0; u32 oldest = 0xFFFFFFFFu;
    for (int i = 0; i < FFS_NCACHE; i++) {
        if (f->cache[i].valid && f->cache[i].blk == blk) { f->cache[i].stamp = ++f->stamp; return f->cache[i].data; }
        u32 s = f->cache[i].valid ? f->cache[i].stamp : 0;
        if (s < oldest) { oldest = s; victim = i; }
    }
    if (cflush_one(f, victim)) return NULL;
    if (!f->cache[victim].data) f->cache[victim].data = kmalloc(FFS_BS);
    f->cache[victim].valid = 0;
    if (load && f->dev->read(f->dev, blk, 1, f->cache[victim].data)) return NULL;
    f->cache[victim].valid = 1; f->cache[victim].dirty = 0; f->cache[victim].blk = blk; f->cache[victim].stamp = ++f->stamp;
    return f->cache[victim].data;
}
static u8 *bget(ffs_t *f, u32 blk) { return cache_block(f, blk, true); }
static void bdirty(ffs_t *f, u32 blk) {
    if (f->dev->mem) return;
    f->dev->dirty = true;
    for (int i = 0; i < FFS_NCACHE; i++) if (f->cache[i].valid && f->cache[i].blk == blk) { f->cache[i].dirty = 1; return; }
}
static u8 *bzero_get(ffs_t *f, u32 blk) {                     /* fresh block: no need to read it first */
    u8 *p = cache_block(f, blk, false);
    if (p) { memset(p, 0, FFS_BS); bdirty(f, blk); }
    return p;
}

/* ---- allocation ---- */
static u32 balloc(ffs_t *f) {
    u32 total = (u32)f->sb.total_blocks;
    if (!f->sb.free_blocks) return 0;
    for (u32 n = 0, b = f->blk_hint; n < total; n++, b++) {
        if (b >= total || b < f->sb.data_start) b = f->sb.data_start;
        if (!(f->bitmap[b >> 3] & (1 << (b & 7)))) {
            if (!bzero_get(f, b)) return 0;
            f->bitmap[b >> 3] |= (u8)(1 << (b & 7));
            f->sb.free_blocks--; f->sb_dirty = true; f->blk_hint = b + 1;
            return b;
        }
    }
    return 0;
}
static void bfree(ffs_t *f, u32 b) {
    if (b < f->sb.data_start || b >= f->sb.total_blocks || !(f->bitmap[b >> 3] & (1 << (b & 7)))) return;
    f->bitmap[b >> 3] &= (u8)~(1 << (b & 7));
    f->sb.free_blocks++; f->sb_dirty = true;
    if (b < f->blk_hint) f->blk_hint = b;
}
static int iread(ffs_t *f, u32 ino, struct ffs_inode *o) {
    if (!ino || ino >= f->sb.inode_count) return FFS_EINVAL;
    u8 *b = bget(f, f->sb.itable_start + ino / IPB);
    if (!b) return FFS_EIO;
    memcpy(o, b + (ino % IPB) * sizeof *o, sizeof *o);
    return 0;
}
static int iwrite(ffs_t *f, u32 ino, const struct ffs_inode *in) {
    u32 blk = f->sb.itable_start + ino / IPB;
    u8 *b = bget(f, blk);
    if (!b) return FFS_EIO;
    memcpy(b + (ino % IPB) * sizeof *in, in, sizeof *in);
    bdirty(f, blk);
    return 0;
}
static u32 ialloc(ffs_t *f, int type) {
    struct ffs_inode in;
    if (!f->sb.free_inodes) return 0;
    for (u32 n = 0, i = f->ino_hint; n < f->sb.inode_count; n++, i++) {
        if (i >= f->sb.inode_count || i < 2) i = 2;
        if (iread(f, i, &in)) return 0;
        if (in.type == FFS_T_FREE) {
            memset(&in, 0, sizeof in);
            in.type = (u16)type; in.nlink = 1; in.mtime = in.ctime = ffs_now();
            if (iwrite(f, i, &in)) return 0;
            f->sb.free_inodes--; f->sb_dirty = true; f->ino_hint = i + 1;
            return i;
        }
    }
    return 0;
}

/* ---- block mapping ---- */
static u32 ptr_slot(ffs_t *f, u32 tbl, u32 idx, bool alloc) {
    u32 *p = (u32 *)bget(f, tbl);
    if (!p) return 0;
    u32 v = p[idx];
    if (!v && alloc) {
        v = balloc(f);
        if (!v) return 0;
        p = (u32 *)bget(f, tbl);
        if (!p) return 0;
        p[idx] = v; bdirty(f, tbl);
    }
    return v;
}
static u32 bmap(ffs_t *f, struct ffs_inode *in, u64 lblk, bool alloc, bool *idirty) {
    if (lblk < 12) {
        if (!in->direct[lblk] && alloc) { in->direct[lblk] = balloc(f); *idirty = true; }
        return in->direct[lblk];
    }
    lblk -= 12;
    if (lblk < PPB) {
        if (!in->indirect) { if (!alloc) return 0; in->indirect = balloc(f); *idirty = true; if (!in->indirect) return 0; }
        return ptr_slot(f, in->indirect, (u32)lblk, alloc);
    }
    lblk -= PPB;
    if (lblk >= (u64)PPB * PPB) return 0;
    if (!in->dindirect) { if (!alloc) return 0; in->dindirect = balloc(f); *idirty = true; if (!in->dindirect) return 0; }
    u32 mid = ptr_slot(f, in->dindirect, (u32)(lblk / PPB), alloc);
    return mid ? ptr_slot(f, mid, (u32)(lblk % PPB), alloc) : 0;
}
static void free_table(ffs_t *f, u32 tbl, int depth, u64 base, u64 keep) {     /* frees entries mapping logical blocks >= keep */
    u64 span = depth ? PPB : 1;
    for (u32 i = 0; i < PPB; i++) {
        u32 *p = (u32 *)bget(f, tbl);
        if (!p) return;
        u32 v = p[i]; u64 first = base + (u64)i * span;
        if (!v || first + span <= keep) continue;
        if (depth) free_table(f, v, depth - 1, first, keep);
        if (first >= keep) { bfree(f, v); p = (u32 *)bget(f, tbl); if (p) { p[i] = 0; bdirty(f, tbl); } }
    }
}
static void itrunc(ffs_t *f, struct ffs_inode *in, u64 size) {
    u64 keep = (size + FFS_BS - 1) / FFS_BS;
    for (u32 i = (u32)(keep < 12 ? keep : 12); i < 12; i++) if (in->direct[i]) { bfree(f, in->direct[i]); in->direct[i] = 0; }
    if (in->indirect) { free_table(f, in->indirect, 0, 12, keep); if (keep <= 12) { bfree(f, in->indirect); in->indirect = 0; } }
    if (in->dindirect) { free_table(f, in->dindirect, 1, 12 + PPB, keep); if (keep <= 12 + PPB) { bfree(f, in->dindirect); in->dindirect = 0; } }
    if (size < in->size && (size % FFS_BS)) {                       /* zero the tail of the last kept block */
        bool d = false; u32 b = bmap(f, in, size / FFS_BS, false, &d);
        u8 *p = b ? bget(f, b) : NULL;
        if (p) { memset(p + size % FFS_BS, 0, FFS_BS - size % FFS_BS); bdirty(f, b); }
    }
    in->size = size; in->mtime = ffs_now();
}

/* ---- inode data I/O ---- */
static i64 iread_data(ffs_t *f, struct ffs_inode *in, u64 off, void *buf, u64 n) {
    if (off >= in->size) return 0;
    if (n > in->size - off) n = in->size - off;
    u8 *o = buf; u64 done = 0; bool d = false;
    while (done < n) {
        u64 lb = (off + done) / FFS_BS, bo = (off + done) % FFS_BS, c = FFS_BS - bo;
        if (c > n - done) c = n - done;
        u32 b = bmap(f, in, lb, false, &d);
        if (f->dev->failed) return FFS_EIO;
        if (!b) memset(o + done, 0, c);
        else { u8 *p = bget(f, b); if (!p) return FFS_EIO; memcpy(o + done, p + bo, c); }
        done += c;
    }
    return (i64)done;
}
static i64 iwrite_data(ffs_t *f, u32 ino, struct ffs_inode *in, u64 off, const void *buf, u64 n) {
    if (!n) return 0;
    const u8 *s = buf; u64 done = 0; bool d = false; i64 err = 0;
    while (done < n) {
        u64 lb = (off + done) / FFS_BS, bo = (off + done) % FFS_BS, c = FFS_BS - bo;
        if (c > n - done) c = n - done;
        u32 b = bmap(f, in, lb, true, &d);
        if (!b) { err = FFS_ENOSPC; break; }
        u8 *p = bget(f, b);
        if (!p) { err = FFS_EIO; break; }
        memcpy(p + bo, s + done, c); bdirty(f, b);
        done += c;
    }
    if (done) {
        if (off + done > in->size) in->size = off + done;
        in->mtime = ffs_now();
    } else if (!d) return err;   /* no bytes written and no new block pointers to save */
    if (iwrite(f, ino, in)) return FFS_EIO;
    return done ? (i64)done : err;
}

/* ---- directories ---- */
static u32 dir_find(ffs_t *f, struct ffs_inode *dir, const char *name, size_t len, u64 *pos) {
    struct ffs_dirent de[16];
    for (u64 off = 0; off < dir->size;) {
        i64 got = iread_data(f, dir, off, de, sizeof de);
        if (got <= 0) break;
        for (u32 i = 0; i < (u32)got / sizeof de[0]; i++)
            if (de[i].ino && de[i].namelen == len && !memcmp(de[i].name, name, len)) { if (pos) *pos = off + i * sizeof de[0]; return de[i].ino; }
        off += (u64)got;
    }
    return 0;
}
static int dir_add(ffs_t *f, u32 dino, struct ffs_inode *dir, const char *name, size_t len, u32 ino, int type) {
    struct ffs_dirent de; u64 pos = dir->size;
    for (u64 off = 0; off < dir->size; off += sizeof de) {
        if (iread_data(f, dir, off, &de, sizeof de) != sizeof de) return FFS_EIO;
        if (!de.ino) { pos = off; break; }
    }
    memset(&de, 0, sizeof de);
    de.ino = ino; de.type = (u8)type; de.namelen = (u8)len; memcpy(de.name, name, len);
    i64 w = iwrite_data(f, dino, dir, pos, &de, sizeof de);
    return w == sizeof de ? 0 : w < 0 ? (int)w : FFS_ENOSPC;
}
/* resolves a path; returns the inode (0 if missing) and optionally the parent and the final component */
static u32 namei(ffs_t *f, const char *path, u32 *parent, const char **leaf, size_t *leaflen) {
    u32 cur = f->sb.root_ino, par = 0; struct ffs_inode in;
    const char *p = path;
    while (*p == '/') p++;
    if (leaf) { *leaf = p; *leaflen = 0; }
    while (*p) {
        const char *e = p; while (*e && *e != '/') e++;
        size_t len = (size_t)(e - p);
        const char *nx = e; while (*nx == '/') nx++;
        if (!cur || iread(f, cur, &in) || in.type != FFS_T_DIR) { if (parent) *parent = 0; return 0; }
        par = cur;
        if (leaf) { *leaf = p; *leaflen = len; }
        cur = len <= FFS_NAME_MAX ? dir_find(f, &in, p, len, NULL) : 0;
        if (!cur && *nx) { if (parent) *parent = 0; return 0; }           /* an intermediate component is missing */
        p = nx;
    }
    if (parent) *parent = par;
    return cur;
}

/* ---- public API ---- */
int ffs_stat(ffs_t *f, const char *path, ffs_stat_t *st) {
    struct ffs_inode in; u32 ino = namei(f, path, NULL, NULL, NULL);
    if (!ino) return FFS_ENOENT;
    if (iread(f, ino, &in)) return FFS_EIO;
    if (st) { st->ino = ino; st->type = in.type; st->size = in.size; st->mtime = in.mtime; }
    return 0;
}
int ffs_create(ffs_t *f, const char *path, int type) {
    u32 par; const char *leaf; size_t len; struct ffs_inode dir;
    u32 ino = namei(f, path, &par, &leaf, &len);
    if (ino) return FFS_EEXIST;
    if (!par) return FFS_ENOENT;
    if (!len || len > FFS_NAME_MAX) return FFS_EINVAL;
    if (iread(f, par, &dir)) return FFS_EIO;
    ino = ialloc(f, type);
    if (!ino) return FFS_ENOSPC;
    int r = dir_add(f, par, &dir, leaf, len, ino, type);
    if (r) { struct ffs_inode z; memset(&z, 0, sizeof z); iwrite(f, ino, &z); f->sb.free_inodes++; }
    return r;
}
int ffs_unlink(ffs_t *f, const char *path) {
    u32 par; const char *leaf; size_t len; struct ffs_inode dir, in; u64 pos; struct ffs_dirent de;
    u32 ino = namei(f, path, &par, &leaf, &len);
    if (!ino || !par) return ino ? FFS_EINVAL : FFS_ENOENT;
    if (iread(f, ino, &in) || iread(f, par, &dir)) return FFS_EIO;
    if (in.type == FFS_T_DIR) {
        for (u64 off = 0; off < in.size; off += sizeof de) { if (iread_data(f, &in, off, &de, sizeof de) != sizeof de) return FFS_EIO; if (de.ino) return FFS_ENOTEMPTY; }
    }
    if (!dir_find(f, &dir, leaf, len, &pos)) return FFS_ENOENT;
    memset(&de, 0, sizeof de);
    if (iwrite_data(f, par, &dir, pos, &de, sizeof de) != sizeof de) return FFS_EIO;
    itrunc(f, &in, 0);
    memset(&in, 0, sizeof in);
    if (iwrite(f, ino, &in)) return FFS_EIO;
    f->sb.free_inodes++; f->sb_dirty = true;
    if (ino < f->ino_hint) f->ino_hint = ino;
    return 0;
}
int ffs_rename(ffs_t *f, const char *from, const char *to) {
    u32 p1, p2; const char *l1, *l2; size_t n1, n2; struct ffs_inode d1, d2, in; u64 pos; struct ffs_dirent de;
    u32 ino = namei(f, from, &p1, &l1, &n1);
    if (!ino || !p1) return FFS_ENOENT;
    if (namei(f, to, &p2, &l2, &n2)) return FFS_EEXIST;
    if (!p2) return FFS_ENOENT;
    if (!n2 || n2 > FFS_NAME_MAX) return FFS_EINVAL;
    if (iread(f, ino, &in)) return FFS_EIO;
    if (in.type == FFS_T_DIR) {                                    /* refuse to move a directory into itself */
        size_t fl = strlen(from); while (fl > 1 && from[fl - 1] == '/') fl--;
        if (!strncmp(from, to, fl) && to[fl] == '/') return FFS_EINVAL;
    }
    if (iread(f, p2, &d2)) return FFS_EIO;
    int r = dir_add(f, p2, &d2, l2, n2, ino, in.type);
    if (r) return r;
    if (iread(f, p1, &d1)) return FFS_EIO;
    if (!dir_find(f, &d1, l1, n1, &pos)) return FFS_EIO;
    memset(&de, 0, sizeof de);
    return iwrite_data(f, p1, &d1, pos, &de, sizeof de) == sizeof de ? 0 : FFS_EIO;
}
int ffs_truncate(ffs_t *f, const char *path, u64 size) {
    struct ffs_inode in; u32 ino = namei(f, path, NULL, NULL, NULL);
    if (!ino) return FFS_ENOENT;
    if (iread(f, ino, &in)) return FFS_EIO;
    if (in.type != FFS_T_FILE) return FFS_EISDIR;
    itrunc(f, &in, size);
    return iwrite(f, ino, &in);
}
i64 ffs_read(ffs_t *f, const char *path, u64 off, void *buf, u64 n) {
    struct ffs_inode in; u32 ino = namei(f, path, NULL, NULL, NULL);
    if (!ino) return FFS_ENOENT;
    if (iread(f, ino, &in)) return FFS_EIO;
    if (in.type != FFS_T_FILE) return FFS_EISDIR;
    return iread_data(f, &in, off, buf, n);
}
i64 ffs_write(ffs_t *f, const char *path, u64 off, const void *buf, u64 n) {
    struct ffs_inode in; u32 ino = namei(f, path, NULL, NULL, NULL);
    if (!ino) return FFS_ENOENT;
    if (iread(f, ino, &in)) return FFS_EIO;
    if (in.type != FFS_T_FILE) return FFS_EISDIR;
    return iwrite_data(f, ino, &in, off, buf, n);
}
/* Replace the whole content of an existing file, all or nothing. The new data is stored in blocks of its own, held by a scratch inode,
   while the file stays as it is; only once every byte is stored does the file's inode take those blocks over and give up the old ones.
   So the volume has to hold both versions for a moment: when it cannot (or has no inode to spare) this fails with FFS_ENOSPC and the
   file is untouched. The file keeps its inode number and its directory entry is never written. */
int ffs_replace(ffs_t *f, const char *path, const void *buf, u64 n) {
    struct ffs_inode old, nw; u32 ino = namei(f, path, NULL, NULL, NULL);
    if (!ino) return FFS_ENOENT;
    if (iread(f, ino, &old)) return FFS_EIO;
    if (old.type != FFS_T_FILE) return FFS_EISDIR;
    u32 tmp = ialloc(f, FFS_T_FILE);
    if (!tmp) return FFS_ENOSPC;
    memset(&nw, 0, sizeof nw); nw.type = FFS_T_FILE; nw.nlink = 1;
    i64 w = n ? iwrite_data(f, tmp, &nw, 0, buf, n) : 0;
    int r = w == (i64)n ? 0 : w < 0 ? (int)w : FFS_ENOSPC;
    if (!r) {
        struct ffs_inode sw = nw;
        sw.nlink = old.nlink; sw.flags = old.flags; sw.ctime = old.ctime; sw.mtime = ffs_now();
        if (iwrite(f, ino, &sw)) r = FFS_EIO;                       /* the switch: one inode write */
    }
    itrunc(f, r ? &nw : &old, 0);                                   /* release whichever set of blocks is not the file's */
    memset(&nw, 0, sizeof nw);
    if (iwrite(f, tmp, &nw) && !r) r = FFS_EIO;
    f->sb.free_inodes++; f->sb_dirty = true;
    if (tmp < f->ino_hint) f->ino_hint = tmp;
    return r;
}
int ffs_readdir(ffs_t *f, const char *path, u32 *cursor, struct ffs_dirent *out) {
    struct ffs_inode in; u32 ino = namei(f, path, NULL, NULL, NULL);
    if (!ino) return FFS_ENOENT;
    if (iread(f, ino, &in)) return FFS_EIO;
    if (in.type != FFS_T_DIR) return FFS_ENOTDIR;
    for (;;) {
        u64 off = (u64)*cursor * sizeof *out;
        if (off >= in.size) return 0;
        if (iread_data(f, &in, off, out, sizeof *out) != sizeof *out) return FFS_EIO;
        (*cursor)++;
        if (out->ino) { out->name[out->namelen < 58 ? out->namelen : 57] = 0; return 1; }
    }
}
int ffs_writeback(ffs_t *f, int budget) {
    for (int i = 0; i < FFS_NCACHE; i++) if (f->cache[i].valid && f->cache[i].dirty) {
        if (!budget--) return 1;
        if (cflush_one(f, i)) return FFS_EIO;
    }
    return 0;
}
int ffs_sync(ffs_t *f) {
    if (f->dev->failed) return FFS_EIO;
    int err = 0;
    if (f->sb_dirty) {
        f->sb.wtime = ffs_now();
        u8 *b = bget(f, 0);
        if (!b) return FFS_EIO;
        memcpy(b, &f->sb, sizeof f->sb); bdirty(f, 0);
        if (f->dev->mem) memcpy(f->dev->mem + (u64)f->sb.bitmap_start * FFS_BS, f->bitmap, (u64)f->sb.bitmap_blocks * FFS_BS);
        else if (f->dev->write(f->dev, f->sb.bitmap_start, f->sb.bitmap_blocks, f->bitmap)) err = FFS_EIO;
        if (!err) f->sb_dirty = false;      /* retry the bitmap on the next sync after a failed write */
    }
    if (ffs_writeback(f, FFS_NCACHE)) err = FFS_EIO;
    if (!err && f->dev->flush && f->dev->flush(f->dev)) err = FFS_EIO;
    if (!err) f->dev->dirty = false;
    return err;
}
ffs_t *ffs_mount(blkdev_t *dev) {
    u8 *blk = kmalloc(FFS_BS);
    if (dev->nblocks < 64 || dev->read(dev, 0, 1, blk)) { kfree(blk); return NULL; }
    struct ffs_super sb; memcpy(&sb, blk, sizeof sb); kfree(blk);
    if (sb.magic != FFS_MAGIC || sb.block_size != FFS_BS || sb.version != 1 || sb.total_blocks > dev->nblocks || sb.total_blocks < 64 ||
        sb.total_blocks > 0xFFFFFFF0ull || sb.bitmap_start != 1 || sb.itable_start != 1 + sb.bitmap_blocks ||
        sb.inode_count < 2 || sb.inode_count > 262144 || sb.itable_blocks != (sb.inode_count + IPB - 1) / IPB ||
        sb.data_start != sb.itable_start + sb.itable_blocks || sb.free_inodes > sb.inode_count - 2 ||
        sb.free_blocks > sb.total_blocks - sb.data_start || sb.label[sizeof sb.label - 1] ||
        sb.data_start >= sb.total_blocks || sb.bitmap_blocks != (sb.total_blocks + FFS_BS * 8 - 1) / (FFS_BS * 8) || sb.root_ino != 1) return NULL;
    ffs_t *f = kmalloc(sizeof *f); memset(f, 0, sizeof *f);
    f->dev = dev; f->sb = sb; f->blk_hint = sb.data_start; f->ino_hint = 2;
    f->bitmap = kmalloc((size_t)sb.bitmap_blocks * FFS_BS);
    if (dev->read(dev, sb.bitmap_start, sb.bitmap_blocks, f->bitmap)) { kfree(f->bitmap); kfree(f); return NULL; }
    u64 free_blocks = 0;
    for (u32 b = 0; b < sb.total_blocks; b++) if (!(f->bitmap[b >> 3] & (1 << (b & 7)))) {
        if (b < sb.data_start) { kfree(f->bitmap); kfree(f); return NULL; }
        free_blocks++;
    }
    if (free_blocks != sb.free_blocks) { kfree(f->bitmap); kfree(f); return NULL; }
    return f;
}
int ffs_format(blkdev_t *dev, const char *label) {
    struct ffs_super sb; memset(&sb, 0, sizeof sb);
    u64 total = dev->nblocks;
    if (total < 64) return FFS_EINVAL;
    if (total > 0xFFFFFFF0ull) total = 0xFFFFFFF0ull;
    u64 inodes = total / 4; if (inodes < 256) inodes = 256; if (inodes > 262144) inodes = 262144;
    sb.magic = FFS_MAGIC; sb.version = 1; sb.block_size = FFS_BS; sb.total_blocks = total;
    sb.inode_count = (u32)inodes; sb.bitmap_start = 1; sb.bitmap_blocks = (u32)((total + FFS_BS * 8 - 1) / (FFS_BS * 8));
    sb.itable_start = 1 + sb.bitmap_blocks; sb.itable_blocks = (u32)((inodes + IPB - 1) / IPB);
    sb.data_start = sb.itable_start + sb.itable_blocks; sb.root_ino = 1;
    sb.free_blocks = total - sb.data_start; sb.free_inodes = sb.inode_count - 2; sb.wtime = ffs_now();
    size_t ll = strlen(label); if (ll > 31) ll = 31; memcpy(sb.label, label, ll);
    u8 *z = kmalloc(FFS_BS); int err = 0;
    memset(z, 0, FFS_BS);
    for (u32 b = sb.itable_start; b < sb.data_start && !err; b++) err = dev->write(dev, b, 1, z);
    u8 *bm = kmalloc((size_t)sb.bitmap_blocks * FFS_BS); memset(bm, 0, (size_t)sb.bitmap_blocks * FFS_BS);
    for (u32 b = 0; b < sb.data_start; b++) bm[b >> 3] |= (u8)(1 << (b & 7));
    for (u64 b = total; b < (u64)sb.bitmap_blocks * FFS_BS * 8; b++) bm[b >> 3] |= (u8)(1 << (b & 7));
    if (!err) err = dev->write(dev, sb.bitmap_start, sb.bitmap_blocks, bm);
    struct ffs_inode root; memset(&root, 0, sizeof root);
    root.type = FFS_T_DIR; root.nlink = 1; root.mtime = root.ctime = ffs_now();
    memcpy(z + sizeof root, &root, sizeof root);                     /* inode 1 */
    if (!err) err = dev->write(dev, sb.itable_start, 1, z);
    memset(z, 0, FFS_BS); memcpy(z, &sb, sizeof sb);
    if (!err) err = dev->write(dev, 0, 1, z);
    kfree(z); kfree(bm);
    return err ? FFS_EIO : 0;
}
