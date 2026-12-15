/* Host test for the VFS layer (kernel/vfs.c + kernel/falsfs.c built as kernel code against small shims). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "desk.h"
void *kmalloc(size_t n) { return malloc(n); }
void *kmalloc_try(size_t n) { return malloc(n); }
void kfree(void *p) { free(p); }
u64 clock_epoch(void) { return 1; }
int ksnprintf(char *b, size_t c, const char *f, ...) { va_list ap; va_start(ap, f); int n = vsnprintf(b, c, f, ap); va_end(ap); return n; }
static int rd(blkdev_t *d, u64 b, u32 n, void *buf) { memcpy(buf, (u8 *)d->priv + b * FFS_BS, (size_t)n * FFS_BS); return 0; }
static int wr(blkdev_t *d, u64 b, u32 n, const void *buf) { memcpy((u8 *)d->priv + b * FFS_BS, buf, (size_t)n * FFS_BS); return 0; }
static ffs_t *mk(blkdev_t *d, u64 blocks) { memset(d, 0, sizeof *d); d->nblocks = blocks; d->read = rd; d->write = wr; d->priv = calloc(blocks, FFS_BS); if (ffs_format(d, "t")) return NULL; return ffs_mount(d); }
static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
static void norm(const char *cwd, const char *p, const char *want) { char o[256]; vfs_norm(o, sizeof o, cwd, p); CHECK(!strcmp(o, want), "norm(%s, %s) = %s, want %s", cwd, p, o, want); }
/* blocks in use on a volume must equal what its root directory holds once everything else is removed */
static void leakcheck(const char *what, ffs_t *f, u64 free_at_format) {
    ffs_stat_t st; CHECK(ffs_stat(f, "/", &st) == 0 && st.type == FFS_T_DIR, "%s: stat root", what);
    u64 held = (st.size + FFS_BS - 1) / FFS_BS, used = 0;
    for (u64 b = f->sb.data_start; b < f->sb.total_blocks; b++) used += (f->bitmap[b >> 3] >> (b & 7)) & 1;
    CHECK(f->sb.free_blocks == free_at_format - held, "%s leaked blocks: %llu free, %llu at format, root dir holds %llu", what,
          (unsigned long long)f->sb.free_blocks, (unsigned long long)free_at_format, (unsigned long long)held);
    CHECK(used == held, "%s: bitmap has %llu blocks in use, root dir holds %llu", what, (unsigned long long)used, (unsigned long long)held);
    printf("%s: root dir %llu bytes (%llu block), %llu blocks in use, %llu free of %llu at format\n", what, (unsigned long long)st.size,
           (unsigned long long)held, (unsigned long long)used, (unsigned long long)f->sb.free_blocks, (unsigned long long)free_at_format);
}
static int count(const char *dir) { u32 c = 0; struct ffs_dirent de; int n = 0; while (vfs_readdir(dir, &c, &de) == 1) n++; return n; }
static u64 used(ffs_t *f) { u64 n = 0; for (u64 b = f->sb.data_start; b < f->sb.total_blocks; b++) n += (f->bitmap[b >> 3] >> (b & 7)) & 1; return n; }
int main(void) {
    norm("/", "a/b", "/a/b"); norm("/home", "../etc//x/./y/", "/etc/x/y"); norm("/a/b", "../../../..", "/"); norm("/a", "/", "/"); norm("/a/b", ".", "/a/b"); norm("", "x", "/x");
    char path[5]; vfs_norm(path, sizeof path, "/", "abc");
    CHECK(!strcmp(path, "/abc"), "exact-fit path: %s", path);
    vfs_norm(path, sizeof path, "/a", "bc/x");
    CHECK(!*path, "overflow must not resolve to a different path: %s", path);
    vfs_norm(path, sizeof path, "/abc/def", "..");
    CHECK(!strcmp(path, "/abc"), "parent of long path: %s", path);
    static blkdev_t d0, d1; ffs_t *root = mk(&d0, 2048), *disk = mk(&d1, 2048);
    CHECK(root && disk, "format/mount");
    u64 free_root = root->sb.free_blocks, free_disk = disk->sb.free_blocks;      /* sampled before anything is created */
    vfs_mount("/", root); vfs_mount("/disk", disk);
    ffs_stat_t st;
    CHECK(vfs_stat("/disk", &st) == 0 && st.type == FFS_T_DIR, "mount point visible");
    CHECK(count("/") == 1, "root lists the mount point, got %d entries", count("/"));
    CHECK(vfs_unlink("/disk") == FFS_EINVAL, "mount point must not be removable");
    CHECK(vfs_write_all("/disk/keep", "ok", 2) == 0, "write mount marker");
    CHECK(vfs_rm_r("/disk") == FFS_EINVAL && !vfs_stat("/disk/keep", NULL), "recursive delete emptied mount");
    CHECK(!vfs_unlink("/disk/keep"), "remove mount marker");
    CHECK(vfs_copy("/", "/snapshot") == FFS_EINVAL && vfs_stat("/snapshot", NULL) == FFS_ENOENT, "copy of root created a recursive tree");
    CHECK(vfs_mkdir("/home") == 0 && vfs_mkdir("/home/docs") == 0 && vfs_mkdir("/home/docs/deep") == 0, "mkdir tree");
    char *big = malloc(300000); for (int i = 0; i < 300000; i++) big[i] = (char)(i * 7 + i / 251);
    CHECK(vfs_write_all("/home/docs/a.txt", "hello", 5) == 0, "write a");
    CHECK(vfs_write_all("/home/docs/deep/big.bin", big, 300000) == 0, "write big");
    CHECK(vfs_write_all("/home/docs/empty", "", 0) == 0, "write empty");
    CHECK(vfs_append("/home/docs/a.txt", " world", 6) == 0 && vfs_append("/home/docs/new.log", "x", 1) == 0, "append");
    u32 len = 0; char *g = vfs_read_all("/home/docs/a.txt", &len);
    CHECK(g && len == 11 && !strcmp(g, "hello world"), "read a: %s (%u)", g ? g : "(null)", len);
    CHECK(vfs_write_all("/home/docs/a.txt", "hi", 2) == 0, "overwrite"); free(g); g = vfs_read_all("/home/docs/a.txt", &len);
    CHECK(g && len == 2 && !strcmp(g, "hi"), "overwrite shrinks the file: %s (%u)", g ? g : "(null)", len);
    CHECK(vfs_write_all("/home/docs", "x", 1) == FFS_EISDIR, "writing over a directory");
    CHECK(vfs_read_all("/home/docs", &len) == NULL && vfs_read_all("/nope", &len) == NULL, "read_all on dir / missing");
    CHECK(vfs_copy("/home/docs", "/home/docs/deep/again") == FFS_EINVAL, "copy into itself");
    CHECK(vfs_copy("/home/docs", "/disk/backup") == 0, "copy tree across volumes");
    CHECK(count("/disk/backup") == 4 && count("/disk/backup/deep") == 1, "copied tree shape: %d, %d", count("/disk/backup"), count("/disk/backup/deep"));
    free(g); g = vfs_read_all("/disk/backup/deep/big.bin", &len); CHECK(g && len == 300000 && !memcmp(g, big, len), "copied big file matches");
    CHECK(vfs_stat("/disk/backup/empty", &st) == 0 && st.size == 0, "copied empty file");
    CHECK(vfs_rename("/home/docs/a.txt", "/home/b.txt") == 0 && vfs_stat("/home/docs/a.txt", NULL) == FFS_ENOENT && vfs_stat("/home/b.txt", NULL) == 0, "rename on one volume");
    CHECK(vfs_rename("/disk/backup", "/home/restored") == 0, "move tree across volumes");
    CHECK(vfs_stat("/disk/backup", NULL) == FFS_ENOENT && count("/disk") == 0, "source gone after the move, /disk has %d entries", count("/disk"));
    free(g); g = vfs_read_all("/home/restored/deep/big.bin", &len); CHECK(g && len == 300000 && !memcmp(g, big, len), "moved big file matches");
    /* Whole-file writes are all or nothing: a save that does not fit leaves the previous content, a new file that does not fit does not appear. */
    {
        u32 na = 1200 * FFS_BS, nb = 1000 * FFS_BS, nc = 600 * FFS_BS, nd = 2100 * FFS_BS; ffs_stat_t s0, s1; int r;
        char *xa = malloc(na), *xb = malloc(nd);
        for (u32 i = 0; i < na; i++) xa[i] = (char)(i * 13 + i / 4093);
        for (u32 i = 0; i < nd; i++) xb[i] = (char)(i * 31 + i / 509 + 7);
        u64 f0 = disk->sb.free_blocks; u32 i0 = disk->sb.free_inodes;
        CHECK(vfs_write_all("/disk/s.bin", xa, na) == 0 && vfs_stat("/disk/s.bin", &s0) == 0 && s0.size == na, "write s.bin");
        u64 f1 = disk->sb.free_blocks;
        CHECK(f0 - f1 == 1200 + 3, "s.bin should hold 1200 data blocks and 3 pointer blocks, holds %llu", (unsigned long long)(f0 - f1));
        r = vfs_write_all("/disk/s.bin", xb, nb);
        CHECK(r == FFS_ENOSPC, "saving over s.bin with data that does not fit beside it: %d", r);
        free(g); g = vfs_read_all("/disk/s.bin", &len);
        CHECK(g && len == na && !memcmp(g, xa, na), "a failed save must leave the old content; the file now has %u bytes", g ? len : 0);
        CHECK(disk->sb.free_blocks == f1 && disk->sb.free_inodes == i0 - 1, "a failed save must not leak: %llu blocks free (was %llu), %u inodes free (was %u)",
              (unsigned long long)disk->sb.free_blocks, (unsigned long long)f1, disk->sb.free_inodes, i0 - 1);
        CHECK(used(disk) + disk->sb.free_blocks == free_disk, "bitmap and counter disagree after a failed save: %llu + %llu != %llu",
              (unsigned long long)used(disk), (unsigned long long)disk->sb.free_blocks, (unsigned long long)free_disk);
        r = vfs_write_all("/disk/s.bin", xb, nd);                   /* larger than the whole volume: truncating first would lose the file here */
        CHECK(r == FFS_ENOSPC, "saving over s.bin with data larger than the volume: %d", r);
        free(g); g = vfs_read_all("/disk/s.bin", &len);
        CHECK(g && len == na && !memcmp(g, xa, na), "a save larger than the volume must leave the old content; the file now has %u bytes", g ? len : 0);
        CHECK(disk->sb.free_blocks == f1 && disk->sb.free_inodes == i0 - 1 && used(disk) + disk->sb.free_blocks == free_disk, "an oversized save leaked: %llu blocks free (was %llu), %u inodes free",
              (unsigned long long)disk->sb.free_blocks, (unsigned long long)f1, disk->sb.free_inodes);
        r = vfs_write_all("/disk/new.bin", xb, nd);
        CHECK(r == FFS_ENOSPC && vfs_stat("/disk/new.bin", NULL) == FFS_ENOENT, "a new file that does not fit must not be left behind: %d, stat %d", r, vfs_stat("/disk/new.bin", NULL));
        CHECK(disk->sb.free_blocks == f1 && disk->sb.free_inodes == i0 - 1 && used(disk) + disk->sb.free_blocks == free_disk, "a failed new file leaked: %llu blocks free (was %llu), %u inodes free",
              (unsigned long long)disk->sb.free_blocks, (unsigned long long)f1, disk->sb.free_inodes);
        r = vfs_write_all("/disk/s.bin", xb, nc);
        CHECK(r == 0, "saving over s.bin with data that fits: %d", r);
        free(g); g = vfs_read_all("/disk/s.bin", &len);
        CHECK(g && len == nc && !memcmp(g, xb, nc), "replaced content reads back (%u bytes)", g ? len : 0);
        CHECK(vfs_stat("/disk/s.bin", &s1) == 0 && s1.ino == s0.ino && s1.size == nc, "the file keeps its inode: %u -> %u", s0.ino, s1.ino);
        CHECK(f0 - disk->sb.free_blocks == 600 + 1 && disk->sb.free_inodes == i0 - 1, "old blocks released after the replace: file holds %llu blocks, %u inodes free (want %u)",
              (unsigned long long)(f0 - disk->sb.free_blocks), disk->sb.free_inodes, i0 - 1);
        CHECK(vfs_write_all("/disk/s.bin", "", 0) == 0 && vfs_stat("/disk/s.bin", &s1) == 0 && s1.size == 0 && disk->sb.free_blocks == f0, "replace with nothing");
        CHECK(vfs_write_all("/disk/s.bin", "hello", 5) == 0, "replace an empty file");
        if (disk->sb.inode_count <= 4096) {                         /* no inode to spare for the scratch copy: the save is refused, the file is as it was */
            char fp[64]; int nf = 0, before = fails;
            CHECK(vfs_mkdir("/disk/fill") == 0, "mkdir fill");
            for (; nf < 8192; nf++) { snprintf(fp, sizeof fp, "/disk/fill/%d", nf); if (vfs_write_all(fp, "", 0)) break; }
            CHECK(disk->sb.free_inodes == 0, "expected to run out of inodes: %u left after %d files", disk->sb.free_inodes, nf);
            r = vfs_write_all("/disk/s.bin", "bye", 3);
            CHECK(r == FFS_ENOSPC, "saving with no inode to spare: %d", r);
            free(g); g = vfs_read_all("/disk/s.bin", &len);
            CHECK(g && len == 5 && !memcmp(g, "hello", 5), "a save refused for want of an inode must leave the old content (%u bytes)", g ? len : 0);
            CHECK(vfs_rm_r("/disk/fill") == 0, "remove fill");
            printf("inode exhaustion: %d files filled the %u-inode volume; %s\n", nf, disk->sb.inode_count,
                   fails == before ? "the save was refused and the file read back intact" : "CHECKS FAILED, see above");
        } else printf("inode exhaustion: SKIPPED (volume has %u inodes)\n", disk->sb.inode_count);
        free(g); g = vfs_read_all("/disk/s.bin", &len);
        CHECK(g && len == 5 && !memcmp(g, "hello", 5), "small replace reads back");
        CHECK(vfs_unlink("/disk/s.bin") == 0 && disk->sb.free_inodes == i0, "unlink s.bin: %u inodes free, want %u", disk->sb.free_inodes, i0);
        free(xa); free(xb);
    }
    leakcheck("second volume", disk, free_disk);
    u64 t, a; CHECK(vfs_statfs("/disk/x", &t, &a) == 0 && t == 2048ull * FFS_BS && a == disk->sb.free_blocks * FFS_BS, "statfs routes to the mounted volume");
    CHECK(vfs_statfs("/home", &t, &a) == 0 && a == root->sb.free_blocks * FFS_BS, "statfs on the root volume");
    CHECK(vfs_rm_r("/home") == 0 && vfs_stat("/home", NULL) == FFS_ENOENT, "remove tree");
    CHECK(count("/") == 1, "root holds only the mount point again, got %d", count("/"));
    leakcheck("root volume", root, free_root);
    CHECK(!vfs_mkdir("/media") && !vfs_write_all("/media/local", "a", 1), "create mount parent");
    vfs_mount("/media/data", disk);
    CHECK(vfs_rename("/media", "/moved") == FFS_EINVAL && !vfs_stat("/media/local", NULL), "moved a mount's parent");
    CHECK(vfs_rm_r("/media") == FFS_EINVAL && !vfs_stat("/media/local", NULL), "partially removed mount parent");
    nmounts--;  /* detach the temporary alias */
    CHECK(!vfs_rm_r("/media"), "remove mount parent after detach");
    CHECK(!strcmp(path_base("/a/b/c.txt"), "c.txt") && !strcmp(path_ext("/a/b.d/c.tar.gz"), "gz") && !strcmp(path_ext("/a/.hidden"), "") && !strcmp(path_ext("/a.b/c"), ""), "path helpers");
    free(g); free(big);
    if (fails) printf("vfstest: %d FAILED\n", fails);
    else printf("vfstest: PASS (root free %llu/%llu, disk free %llu/%llu)\n", (unsigned long long)root->sb.free_blocks, (unsigned long long)free_root,
                (unsigned long long)disk->sb.free_blocks, (unsigned long long)free_disk);
    fflush(stdout);
    return fails != 0;
}
