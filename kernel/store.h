/* KamenOS boot disk. All sector I/O is relative to the dedicated data partition. */
#pragma once
#include "falsfs.h"

typedef struct {
    char magic[8]; u8 id[16]; u32 start, sectors;
} store_id_t;
typedef struct {
    void *ctx;
    int (*transfer)(void *ctx, bool write, u32 sector, int count, void *buf);
    int (*flush)(void *ctx);
} store_io_t;
bool store_match(const store_id_t *id, const u8 *mbr, u64 sectors);
bool store_open(blkdev_t *disk, const store_id_t *id, store_io_t io);
void store_close(blkdev_t *disk);
