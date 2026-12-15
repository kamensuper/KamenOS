/* Host stress test for FalsFS, run through the block cache (non-memory device) against a shadow model. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "falsfs.h"
static u8 *disk; static u64 rd_n, wr_n; static int fail_bitmap;
static int drd(blkdev_t *d, u64 b, u32 n, void *buf) { memcpy(buf, disk + b * FFS_BS, (size_t)n * FFS_BS); rd_n++; return 0; }
static int dwr(blkdev_t *d, u64 b, u32 n, const void *buf) {
    if (fail_bitmap && b == 1) { fail_bitmap = 0; return -1; }
    memcpy(disk + b * FFS_BS, buf, (size_t)n * FFS_BS); wr_n++; return 0;
}
#define NF 40
static u8 *shadow[NF]; static u64 slen[NF]; static int exists[NF]; static int n_full, n_write, n_trunc, n_unlink, n_verify, n_repl, n_repl_full;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); exit(1); } } while (0)
int main(void) {
    blkdev_t dev; memset(&dev, 0, sizeof dev); dev.nblocks = 8192; dev.read = drd; dev.write = dwr;   /* 32 MiB */
    disk = calloc(dev.nblocks, FFS_BS);
    CHECK(ffs_format(&dev, "test") == 0, "format");
    ffs_t *f = ffs_mount(&dev); CHECK(f, "mount");
    u64 free0 = f->sb.free_blocks; u32 ifree0 = f->sb.free_inodes;
    CHECK(ffs_create(f, "/a", FFS_T_DIR) == 0, "mkdir a"); CHECK(ffs_create(f, "/a/b", FFS_T_DIR) == 0, "mkdir a/b");
    ffs_stat_t st;
    CHECK(!ffs_create(f, "/a/check", FFS_T_FILE) && ffs_write(f, "/a/check", 0, "ok", 2) == 2, "write check");
    CHECK(!ffs_write(f, "/a/check", 123, "", 0) && !ffs_stat(f, "/a/check", &st) && st.size == 2, "zero-byte write changed file size");
    CHECK(ffs_write(f, "/a/check", 5ull << 30, "x", 1) < 0 && !ffs_stat(f, "/a/check", &st) && st.size == 2, "failed write changed file size");
    fail_bitmap = 1;
    CHECK(ffs_sync(f) == FFS_EIO && !ffs_sync(f), "retry sync after device error");
    CHECK(!memcmp(disk + f->sb.bitmap_start * FFS_BS, f->bitmap, f->sb.bitmap_blocks * FFS_BS), "retry skipped the allocation bitmap");
    CHECK(!ffs_unlink(f, "/a/check"), "unlink check");
    CHECK(ffs_create(f, "/a", FFS_T_DIR) == FFS_EEXIST, "dup mkdir"); CHECK(ffs_create(f, "/zz/q", FFS_T_FILE) == FFS_ENOENT, "missing parent");
    srand(42); char path[64]; u8 *tmp = malloc(6 << 20);
    for (int it = 0; it < 4000; it++) {
        int i = rand() % NF, op = rand() % 12; snprintf(path, sizeof path, "/a/%sfile%d", i & 1 ? "b/" : "", i);
        if (!exists[i]) { CHECK(ffs_create(f, path, FFS_T_FILE) == 0, "create %s", path); exists[i] = 1; slen[i] = 0; shadow[i] = calloc(1, 6 << 20); continue; }
        if (op < 5) {                                          /* write at a random offset, sometimes large enough for double indirection */
            u64 off = rand() % (op == 0 ? (5 << 20) : 200000), n = 1 + rand() % (op == 0 ? 700000 : 30000);
            if (off + n > (6 << 20)) n = (6 << 20) - off;
            for (u64 k = 0; k < n; k++) tmp[k] = (u8)rand();
            i64 w = ffs_write(f, path, off, tmp, n);
            if (w == FFS_ENOSPC || (w >= 0 && (u64)w < n)) {       /* volume full: the model can no longer follow, so start this file over */
                CHECK(ffs_unlink(f, path) == 0, "unlink full %s", path); free(shadow[i]); exists[i] = 0; n_full++; continue; }
            CHECK(w == (i64)n, "write %s -> %lld", path, (long long)w);
            memcpy(shadow[i] + off, tmp, n); if (off + n > slen[i]) slen[i] = off + n; n_write++;
        } else if (op < 7) {
            u64 ns = slen[i] ? rand() % slen[i] : 0; CHECK(ffs_truncate(f, path, ns) == 0, "truncate");
            memset(shadow[i] + ns, 0, (6 << 20) - ns); slen[i] = ns; n_trunc++;
        } else if (op == 7) { CHECK(ffs_unlink(f, path) == 0, "unlink %s", path); free(shadow[i]); exists[i] = 0; n_unlink++; }
        else if (op >= 10) {                                   /* replace the whole content; if the volume cannot hold both versions the file must be exactly as it was */
            u64 n = rand() % ((op == 10 && rand() % 4 == 0) ? (3 << 20) : 60000);
            for (u64 k = 0; k < n; k++) tmp[k] = (u8)rand();
            int r = ffs_replace(f, path, tmp, n);
            if (r == FFS_ENOSPC) {
                i64 g = ffs_read(f, path, 0, tmp, 6 << 20); CHECK(g == (i64)slen[i] && !memcmp(tmp, shadow[i], slen[i]), "a failed replace changed %s (iter %d)", path, it);
                n_repl_full++; continue;
            }
            CHECK(r == 0, "replace %s -> %d", path, r);
            memset(shadow[i], 0, 6 << 20); memcpy(shadow[i], tmp, n); slen[i] = n; n_repl++;
        }
        else {
            ffs_stat_t st; CHECK(ffs_stat(f, path, &st) == 0 && st.size == slen[i], "stat %s size %llu want %llu", path, (unsigned long long)st.size, (unsigned long long)slen[i]);
            i64 g = ffs_read(f, path, 0, tmp, 6 << 20); CHECK(g == (i64)slen[i] && !memcmp(tmp, shadow[i], slen[i]), "readback %s iter %d", path, it); n_verify++;
        }
        if (it % 500 == 499) { CHECK(ffs_sync(f) == 0, "sync"); ffs_t *g = ffs_mount(&dev); CHECK(g && g->sb.free_blocks == f->sb.free_blocks, "remount free count"); }
    }
    for (int i = 0; i < NF; i++) if (exists[i]) {              /* final verification through a fresh mount */
        snprintf(path, sizeof path, "/a/%sfile%d", i & 1 ? "b/" : "", i);
        ffs_sync(f); ffs_t *g = ffs_mount(&dev); i64 r = ffs_read(g, path, 0, tmp, 6 << 20);
        CHECK(r == (i64)slen[i] && !memcmp(tmp, shadow[i], slen[i]), "final readback %s", path);
    }
    CHECK(ffs_rename(f, "/a/b", "/c") == 0, "rename dir"); CHECK(ffs_rename(f, "/a", "/a/x") == FFS_EINVAL, "rename into self");
    CHECK(ffs_create(f, "/c/keep", FFS_T_FILE) == 0, "create keep");
    CHECK(ffs_unlink(f, "/c") == FFS_ENOTEMPTY, "removing a non-empty directory must fail");
    CHECK(ffs_stat(f, "/c", NULL) == 0 && ffs_stat(f, "/a/b", NULL) == FFS_ENOENT, "rename left the tree inconsistent");
    u32 cur = 0, cnt = 0; struct ffs_dirent de; while (ffs_readdir(f, "/c", &cur, &de) == 1) { snprintf(path, sizeof path, "/c/%s", de.name); CHECK(ffs_unlink(f, path) == 0, "rm %s", path); cnt++; }
    cur = 0; while (ffs_readdir(f, "/a", &cur, &de) == 1) { snprintf(path, sizeof path, "/a/%s", de.name); CHECK(ffs_unlink(f, path) == 0, "rm %s", path); cnt++; }
    CHECK(ffs_unlink(f, "/c") == 0 && ffs_unlink(f, "/a") == 0, "rmdir");
    ffs_stat_t rs; CHECK(ffs_stat(f, "/", &rs) == 0 && rs.type == FFS_T_DIR, "stat root");
    u64 root_blocks = (rs.size + FFS_BS - 1) / FFS_BS;            /* directories never shrink, so the root keeps its entry blocks */
    CHECK(f->sb.free_blocks == free0 - root_blocks, "block leak: %llu free, started with %llu, root holds %llu", (unsigned long long)f->sb.free_blocks, (unsigned long long)free0, (unsigned long long)root_blocks);
    u64 used = 0; for (u64 b = f->sb.data_start; b < f->sb.total_blocks; b++) used += (f->bitmap[b >> 3] >> (b & 7)) & 1;
    CHECK(used == root_blocks, "bitmap disagrees with the counter: %llu bits set, root holds %llu", (unsigned long long)used, (unsigned long long)root_blocks);
    CHECK(f->sb.free_inodes == ifree0, "inode leak: %u vs %u", f->sb.free_inodes, ifree0);
    printf("ops: %d writes, %d truncates, %d unlinks, %d replaces (+%d refused for space, file verified unchanged), %d full readbacks, %d volume-full restarts (partial writes not modelled); root dir %llu bytes\n",
           n_write, n_trunc, n_unlink, n_repl, n_repl_full, n_verify, n_full, (unsigned long long)rs.size);
    printf("PASS: 4000 random ops, %u files removed at the end, free blocks %llu (start %llu), device reads %llu writes %llu\n", cnt,
           (unsigned long long)f->sb.free_blocks, (unsigned long long)free0, (unsigned long long)rd_n, (unsigned long long)wr_n);
    return 0;
}
