/* USB Mass Storage, SCSI transparent command set, Bulk-Only Transport, LUN 0.
   Discovery is read-only and limited to the initial USB scan. Never adopt a
   replacement device under a mounted filesystem, even at the same port. */
#include "usb.h"
#include "store.h"

typedef struct { usb_pipe_t in, out; u32 tag; } bot_t;
struct PACKED cbw { u32 signature, tag, bytes; u8 flags, lun, length, cdb[16]; };
struct PACKED csw { u32 signature, tag, residue; u8 status; };
static store_id_t wanted;
static bool looking;
static int matches;
static bot_t selected;
static blkdev_t disk;

static u32 be32(u32 x) { return __builtin_bswap32(x); }
/* Distinguish a SCSI check condition from a broken transfer. On a transport
   error no further requests are submitted to the affected drive this boot. */
static int command(bot_t *b, u8 op, u32 lba, void *data, int len) {
    usb_dev_t *d = b->in.dev;
    if (!d) return -1;
    bool write = op == 0x2a;
    struct cbw c = { .signature = 0x43425355, .tag = ++b->tag, .bytes = len,
                     .flags = write ? 0 : 0x80, .length = op < 0x20 ? 6 : 10, .cdb = {op} };
    struct csw status;
    if (op == 0x28 || write) {
        u32 addr = be32(lba); memcpy(c.cdb + 2, &addr, 4); c.cdb[8] = len / 512;
    } else if (op == 0x03 || op == 0x12 || op == 0x1a) {
        c.cdb[4] = len;
        if (op == 0x1a) { c.cdb[1] = 8; c.cdb[2] = 0x3f; }
    }
    if (d->hc->bulk(&b->out, &c, sizeof c) != sizeof c) return -1;
    int done = len ? d->hc->bulk(write ? &b->out : &b->in, data, len) : 0;
    if (done < 0 || d->hc->bulk(&b->in, &status, sizeof status) != sizeof status ||
        status.signature != 0x53425355 || status.tag != c.tag) return -1;
    if (status.status == 1) return 1;
    return status.status || status.residue || done != len ? -1 : 0;
}
static int transfer(void *ctx, bool write, u32 sector, int n, void *buf) {
    if (n < 1 || n > 8 || (u64)sector + n > wanted.sectors) return -1;
    return command(ctx, write ? 0x2a : 0x28, wanted.start + sector, buf, n * 512);
}
static int flush(void *ctx) { return command(ctx, 0x35, 0, NULL, 0); }

void msc_begin(const void *marker, size_t size) {
    if (size != sizeof wanted || memcmp(marker, "KAMUSB01", 8)) return;
    memcpy(&wanted, marker, size); looking = true;
}
void msc_probe(usb_dev_t *d, const u8 *cfg, int len) {
    if (!looking || !d->hc->bulk || d->speed < USB_HIGH) return;
    bot_t b = {0}; bool bot = false;
    for (int i = 0; i + 2 <= len && cfg[i] >= 2 && i + cfg[i] <= len; i += cfg[i]) {
        const u8 *p = cfg + i;
        if (p[1] == 4) {
            bot = p[0] >= 9 && !p[3] && p[5] == 8 && p[6] == 6 && p[7] == 0x50;
            b = (bot_t){0};
        } else if (bot && p[1] == 5 && p[0] >= 7 && (p[3] & 3) == 2 && (p[2] & 15)) {
            u16 mps = p[4] | p[5] << 8;
            if (mps != (d->speed == USB_SUPER ? 1024 : 512)) return;
            usb_pipe_t *pipe = (p[2] & 128) ? &b.in : &b.out;
            *pipe = (usb_pipe_t){ .dev = d, .ep = p[2], .mps = mps, .bulk = true };
            if (b.in.dev && b.out.dev) break;
        }
    }
    if (!b.in.dev || !b.out.dev) return;
    if (d->hc->pipe_open(d->hc, &b.in) || d->hc->pipe_open(d->hc, &b.out)) {
        klog("usb: could not configure storage endpoints"); return;
    }
    u8 buf[512]; u32 capacity[2];
    if (command(&b, 0x12, 0, buf, 36) || (buf[0] & 31)) return;
    for (int i = 0; ; i++) {
        int r = command(&b, 0, 0, NULL, 0);
        if (!r) break;
        if (r < 0 || i >= 15 || command(&b, 3, 0, buf, 18)) return;
        sleep_ms(100);
    }
    if (command(&b, 0x25, 0, capacity, 8) || be32(capacity[1]) != 512) return;
    u64 sectors = (u64)be32(capacity[0]) + 1;
    klog("usb: mass storage, %lu MiB, 512-byte sectors", sectors / 2048);
    if (command(&b, 0x28, 0, buf, 512) || !store_match(&wanted, buf, sectors)) return;
    for (int i = 0; i < 2; i++) {
        if (transfer(&b, false, i * 2048, 1, buf)) return;
        if (!memcmp(buf, &wanted, sizeof wanted)) { matches++; selected = b; break; }
    }
}
void msc_detach(usb_dev_t *d) {
    if (selected.in.dev != d) return;
    selected.in.dev = selected.out.dev = NULL; disk.failed = true;
}
blkdev_t *msc_boot_disk(void) {
    if (!looking) return NULL;
    looking = false;
    if (matches != 1 || !selected.in.dev) { klog("usb: %d matching boot disks; need exactly one", matches); return NULL; }
    u8 mode[4];
    if (command(&selected, 0x1a, 0, mode, sizeof mode) || (mode[2] & 0x80) || flush(&selected)) {
        klog("usb: boot disk is read-only or cannot confirm writes"); return NULL;
    }
    if (!store_open(&disk, &wanted, (store_io_t){ &selected, transfer, flush })) {
        klog("usb: cannot load a valid checkpoint; leaving the drive untouched"); return NULL;
    }
    return &disk;
}
