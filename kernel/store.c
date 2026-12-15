/* Two checkpoint headers. Each points at checksummed map pages, which in turn
   point at checksummed 4 KiB blocks. A commit only rewrites changed pages and
   never overwrites a block reachable from the last committed header. */
#include "store.h"
#ifdef FFS_HOST
#include <stdlib.h>
#include <string.h>
#define kmalloc_try malloc
#define kfree free
#endif

#define BANK 0x80000000u
#define PER_PAGE (FFS_BS / sizeof(u32))
#define META 256u                         /* 1 MiB per bank including its header */
typedef struct {
    store_id_t id;
    u64 generation;
    u32 blocks, pages, map[META - 1];
    u8 reserved[FFS_BS - 48 - (META - 1) * 4 - 4];
    u32 crc;
} header_t;
_Static_assert(sizeof(header_t) == FFS_BS && sizeof(store_id_t) == 32, "USB image layout");
typedef struct {
    store_io_t io;
    header_t h[2]; int active;
    u32 *base, *pending;
    bool changed[META];
} store_t;

static u32 crc(const void *data, size_t len) {
    static u32 table[256];
    if (!table[1]) for (u32 i = 0; i < 256; i++) {
        u32 v = i;
        for (int k = 0; k < 8; k++) v = (v >> 1) ^ ((v & 1) ? 0xedb88320u : 0);
        table[i] = v;
    }
    u32 v = ~0u; const u8 *p = data;
    while (len--) v = table[(v ^ *p++) & 255] ^ (v >> 8);
    return ~v;
}
static u32 checksum(const void *p) { return crc(p, FFS_BS) & ~BANK; }
static u32 word(const u8 *p) { u32 v; memcpy(&v, p, 4); return v; }
bool store_match(const store_id_t *id, const u8 *m, u64 sectors) {
    const u8 *boot = m + 446, *data = boot + 16;
    return !memcmp(id->magic, "KAMUSB01", 8) && m[510] == 0x55 && m[511] == 0xaa &&
        boot[4] == 0x0c && word(boot + 8) == 2048 && word(boot + 12) == id->start - 2048 &&
        data[4] == 0xda && word(data + 8) == id->start && word(data + 12) == id->sectors &&
        !data[20] && !data[36] && id->start == 128 * 2048 && !(id->sectors % 16) &&
        id->sectors >= 4 * 2048 && (u64)id->start + id->sectors <= sectors;
}
static int page(store_t *s, bool write, u32 index, void *buf) {
    return s->io.transfer(s->io.ctx, write, index * 8, 8, buf);
}
static int blocks(blkdev_t *disk, u64 b, u32 n, void *buf, bool write) {
    store_t *s = disk->priv;
    if (disk->failed || b > disk->nblocks || n > disk->nblocks - b) return -1;
    for (u32 i = 0; i < n; i++, b++) {
        u8 *p = (u8 *)buf + i * FFS_BS;
        u32 bank = (write ? ~s->base[b] : s->pending[b]) & BANK;
        u32 index = 2 * META + b + (bank ? disk->nblocks : 0);
        if (page(s, write, index, p)) { disk->failed = true; return -1; }
        u32 entry = bank | checksum(p);
        if (write) { s->pending[b] = entry; s->changed[b / PER_PAGE] = true; }
        else if (s->pending[b] != entry) { disk->failed = true; return -1; }
    }
    return 0;
}
static int rd(blkdev_t *d, u64 b, u32 n, void *p) { return blocks(d, b, n, p, false); }
static int wr(blkdev_t *d, u64 b, u32 n, const void *p) { return blocks(d, b, n, (void *)p, true); }
static int commit(blkdev_t *d) {
    store_t *s = d->priv;
    if (d->failed) return -1;
    header_t *h = &s->h[1 - s->active];
    *h = s->h[s->active];
    bool any = false;
    for (u32 i = 0; i < h->pages; i++) if (s->changed[i]) {
        any = true;
        u32 bank = ~h->map[i] & BANK, *map = s->pending + i * PER_PAGE;
        if (page(s, true, (bank ? META : 0) + 1 + i, map)) goto fail;
        h->map[i] = bank | checksum(map);
    }
    if (!any) return 0;
    h->generation++;
    h->crc = crc(h, FFS_BS - 4);
    /* First barrier makes data durable before publishing its location. */
    if (s->io.flush(s->io.ctx) || page(s, true, (1 - s->active) * META, h) || s->io.flush(s->io.ctx)) goto fail;
    s->active ^= 1;
    memcpy(s->base, s->pending, h->pages * FFS_BS);
    memset(s->changed, 0, sizeof s->changed);
    return 0;
fail:
    d->failed = true;                  /* an uncertain commit must not reuse either bank */
    return -1;
}
void store_close(blkdev_t *disk) {
    store_t *s = disk->priv;
    if (s) { kfree(s->base); kfree(s); }
    memset(disk, 0, sizeof *disk);
}
bool store_open(blkdev_t *disk, const store_id_t *id, store_io_t io) {
    u32 count = id->sectors / 16 - META, pages = (count + PER_PAGE - 1) / PER_PAGE;
    if (count < 256 || pages >= META) return false;
    store_t *s = kmalloc_try(sizeof *s);
    if (!s) return false;
    memset(s, 0, sizeof *s); s->io = io;
    s->base = kmalloc_try(2 * pages * FFS_BS);
    if (!s->base) { kfree(s); return false; }
    s->pending = s->base + pages * PER_PAGE;
    *disk = (blkdev_t){ .name = "usb0", .model = "KamenOS USB", .nblocks = count, .priv = s,
                        .read = rd, .write = wr, .flush = commit };
    bool valid[2];
    for (int i = 0; i < 2; i++) {
        header_t *h = &s->h[i];
        if (page(s, false, i * META, h)) goto fail;
        valid[i] = !memcmp(&h->id, id, sizeof *id) &&
            h->blocks == count && h->pages == pages && h->crc == crc(h, FFS_BS - 4);
    }
    for (int attempt = 0; attempt < 2; attempt++) {
        int a = (s->h[1].generation > s->h[0].generation) ^ attempt;
        if (!valid[a]) continue;
        header_t *h = &s->h[a]; u32 i;
        for (i = 0; i < pages; i++) {
            u32 *map = s->base + i * PER_PAGE, entry = h->map[i];
            if (page(s, false, ((entry & BANK) ? META : 0) + i + 1, map)) goto fail;
            if (checksum(map) != (entry & ~BANK)) break;
        }
        if (i != pages) continue;
        s->active = a; memcpy(s->pending, s->base, pages * FFS_BS);
        return true;
    }
fail:
    store_close(disk); return false;
}
