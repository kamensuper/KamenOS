/* A RAM copy of a real mkstick data partition. Interrupt every write and
   barrier of an overwrite, including a torn checkpoint header, then remount. */
#include "store.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "storetest:%d: %s\n", __LINE__, #x); exit(1); } } while (0)
static u8 *media;
static store_id_t id;
static int steps, cut, barriers;
static int transfer(void *ctx, bool write, u32 sector, int n, void *buf) {
    CHECK(n == 8 && sector + n <= id.sectors);
    u8 *p = media + (size_t)sector * 512;
    if (!write) memcpy(buf, p, FFS_BS);
    else if (++steps == cut) { memcpy(p, buf, 512); return -1; }
    else memcpy(p, buf, FFS_BS);
    return 0;
}
static int flush(void *ctx) { barriers++; return ++steps == cut ? -1 : 0; }
static blkdev_t disk;
static ffs_t *mount_disk(void) {
    CHECK(store_open(&disk, &id, (store_io_t){ NULL, transfer, flush }));
    ffs_t *fs = ffs_mount(&disk); CHECK(fs);
    return fs;
}
static void drop(ffs_t *fs) {
    for (int i = 0; i < FFS_NCACHE; i++) free(fs->cache[i].data);
    free(fs->bitmap); free(fs); store_close(&disk);
}
static u8 data[80 * FFS_BS];
static void verify(int old, int newer) {
    ffs_t *fs = mount_disk();
    CHECK(ffs_read(fs, "/saved", 0, data, sizeof data) == sizeof data);
    CHECK(data[0] == old || data[0] == newer);
    for (size_t i = 1; i < sizeof data; i++) CHECK(data[i] == data[0]);
    drop(fs);
}
int main(void) {
    u8 mbr[512];
    CHECK(fread(mbr, 1, 512, stdin) == 512 && fread(&id, sizeof id, 1, stdin) == 1);
    CHECK(store_match(&id, mbr, (u64)id.start + id.sectors));
    CHECK(!store_match(&id, mbr, id.start + id.sectors - 1));
    mbr[466] = 0x0c; CHECK(!store_match(&id, mbr, id.start + id.sectors));
    size_t len = (size_t)id.sectors * 512;
    media = malloc(len); u8 *saved = malloc(len);
    CHECK(media && saved && fread(media, 1, len, stdin) == len);
    store_io_t io = { NULL, transfer, flush };
    id.id[0] ^= 1; CHECK(!store_open(&disk, &id, io)); id.id[0] ^= 1;
    ffs_t *fs = mount_disk();
    CHECK(!ffs_create(fs, "/saved", FFS_T_FILE));
    memset(data, 1, sizeof data);
    CHECK(ffs_write(fs, "/saved", 0, data, sizeof data) == sizeof data);
    CHECK(!ffs_sync(fs) && barriers == 2); drop(fs); verify(1, 1);
    memcpy(saved, media, len);
    for (cut = 1; ; cut++) {
        memcpy(media, saved, len); steps = barriers = 0; fs = mount_disk();
        memset(data, 2, sizeof data);
        int r = ffs_replace(fs, "/saved", data, sizeof data);
        if (!r) r = ffs_sync(fs);
        if (!r) { CHECK(steps < cut && barriers == 2); drop(fs); verify(2, 2); break; }
        CHECK(disk.failed && ffs_sync(fs) == FFS_EIO);
        drop(fs); verify(1, barriers == 2 ? 2 : 1);
    }
    media[0] ^= 1; verify(1, 1);             /* newest header lost: older checkpoint */
    media[1024 * 1024] ^= 1; CHECK(!store_open(&disk, &id, io));
    free(saved); free(media);
    printf("storetest: PASS (%d interrupted writes/barriers, remounts, bad markers and headers)\n", cut - 1);
    return 0;
}
