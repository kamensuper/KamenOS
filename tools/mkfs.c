/* mkfs.falsfs: builds a FalsFS image from a host directory, then verifies every file by reading it back. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dirent.h>
#include <sys/stat.h>
#include "falsfs.h"
static int mrd(blkdev_t *d, u64 b, u32 n, void *buf) { memcpy(buf, d->mem + b * FFS_BS, (size_t)n * FFS_BS); return 0; }
static int mwr(blkdev_t *d, u64 b, u32 n, const void *buf) { memcpy(d->mem + b * FFS_BS, buf, (size_t)n * FFS_BS); return 0; }
static int nfiles, ndirs; static u64 nbytes;
static void die(const char *what, const char *path, int e) { fprintf(stderr, "mkfs: %s %s: %s\n", what, path, ffs_strerror(e)); exit(1); }
static void add(ffs_t *f, const char *host, const char *dst) {
    DIR *d = opendir(host); struct dirent *e; char hp[4096], dp[4096];
    if (!d) { perror(host); exit(1); }
    while ((e = readdir(d))) {
        if (!strcmp(e->d_name, ".") || !strcmp(e->d_name, "..")) continue;
        snprintf(hp, sizeof hp, "%s/%s", host, e->d_name); snprintf(dp, sizeof dp, "%s/%s", dst, e->d_name);
        struct stat st; if (stat(hp, &st)) { perror(hp); exit(1); }
        if (S_ISDIR(st.st_mode)) { int r = ffs_create(f, dp, FFS_T_DIR); if (r) die("mkdir", dp, r); ndirs++; add(f, hp, dp); continue; }
        FILE *fp = fopen(hp, "rb"); if (!fp) { perror(hp); exit(1); }
        u8 *buf = malloc(st.st_size + 1), *chk = malloc(st.st_size + 1);
        if (fread(buf, 1, st.st_size, fp) != (size_t)st.st_size) { perror(hp); exit(1); }
        fclose(fp);
        int r = ffs_create(f, dp, FFS_T_FILE); if (r) die("create", dp, r);
        i64 w = ffs_write(f, dp, 0, buf, st.st_size); if (w != st.st_size) die("write", dp, w < 0 ? (int)w : FFS_ENOSPC);
        i64 g = ffs_read(f, dp, 0, chk, st.st_size);
        if (g != st.st_size || memcmp(buf, chk, st.st_size)) { fprintf(stderr, "mkfs: verify failed for %s\n", dp); exit(1); }
        free(buf); free(chk); nfiles++; nbytes += st.st_size;
    }
    closedir(d);
}
int main(int argc, char **argv) {
    if (argc < 4) { fprintf(stderr, "usage: mkfs image size_mib rootdir\n"); return 1; }
    blkdev_t dev; memset(&dev, 0, sizeof dev);
    dev.nblocks = (u64)atoi(argv[2]) * 256; dev.read = mrd; dev.write = mwr;
    u8 *mem = calloc(dev.nblocks, FFS_BS);
    dev.mem = mem;                                       /* memory-backed: the block cache is bypassed here (fstest covers it) */
    if (!mem) { perror("mkfs"); return 1; }
    int r = ffs_format(&dev, argc > 4 ? argv[4] : "kamenos-root"); if (r) die("format", argv[1], r);
    ffs_t *f = ffs_mount(&dev); if (!f) { fprintf(stderr, "mkfs: mount failed\n"); return 1; }
    add(f, argv[3], "");
    ffs_sync(f);
    FILE *o = fopen(argv[1], "wb"); if (!o || fwrite(mem, FFS_BS, dev.nblocks, o) != dev.nblocks) { perror(argv[1]); return 1; }
    fclose(o);
    printf("falsfs: %d files, %d dirs, %llu KiB data, %llu of %llu blocks free\n", nfiles, ndirs, (unsigned long long)nbytes / 1024,
           (unsigned long long)f->sb.free_blocks, (unsigned long long)f->sb.total_blocks);
    return 0;
}
