/* KamenOS kernel - xHCI: the USB 3 host controller, which also serves the USB 2 and 1.1 devices on its ports. Its interrupt is
   not used: what it reports is looked for when the USB core polls */
#include "usb.h"

typedef struct { u32 a, b, c, d; } trb_t;                  /* parameter (two halves), status, control */
#define RING_TRBS 256                                      /* one page; the last one links back to the first */
#define PORT_KEEP 0x0E00C3E0u                              /* port register bits written back as read: link state, power, indicators, wake.
                                                              The rest must be written as 0: writing 1 to "enabled" disables the port */
#define PORT_CHANGES 0x00FE0000u
#define CC_OK(cc) ((cc) == 1 || (cc) == 13)                /* success, or less data than asked for */
typedef struct { volatile trb_t *t; u64 phys; int enq; u32 cycle; } ring_t;
typedef struct { ring_t ring; u8 *buf; u64 wait_trb, data_trb; u32 resid, data_left; u8 cc, errs, dci; bool done, queued; } xep_t;
typedef struct { u32 *in, *out; xep_t *ep[32]; int id, last_dci; } xslot_t;
typedef struct {
    usb_hc_t hc; char name[8];
    volatile u8 *cap, *op, *rt; volatile u32 *db;
    int csz, nslots; u32 usb3; bool dead;
    u64 *dcbaa; ring_t cmd; volatile trb_t *ev; u64 ev_phys; int ev_deq; u32 ev_cycle;
    xslot_t *slot[256];
    u64 cmd_trb; bool cmd_done; u8 cmd_cc, cmd_slot;
} xhci_t;

static inline void w64(volatile u8 *b, u32 off, u64 v) { w32(b, off, (u32)v); w32(b, off + 4, (u32)(v >> 32)); }

static void ring_init(ring_t *r) { r->t = usb_dma(4096); r->phys = virt_to_phys((void *)r->t); r->enq = 0; r->cycle = 1; }
static u64 ring_at(ring_t *r) { return r->phys + (u64)r->enq * 16; }
static u64 ring_push(ring_t *r, u32 a, u32 b, u32 c, u32 d) {
    volatile trb_t *t = &r->t[r->enq]; u64 at = ring_at(r);
    t->a = a; t->b = b; t->c = c; t->d = d | r->cycle;                 /* the cycle bit hands the entry to the controller: last */
    if (++r->enq == RING_TRBS - 1) {
        volatile trb_t *l = &r->t[RING_TRBS - 1];
        l->a = (u32)r->phys; l->b = (u32)(r->phys >> 32); l->c = 0; l->d = 6 << 10 | 2 | r->cycle;
        r->enq = 0; r->cycle ^= 1;
    }
    return at;
}
static xep_t *ep_new(int dci) { xep_t *e = kzalloc(sizeof *e); ring_init(&e->ring); e->buf = usb_dma(4096); e->dci = (u8)dci; return e; }
static void ep_free(xep_t *e) { if (!e) return; usb_dma_free((void *)e->ring.t); usb_dma_free(e->buf); kfree(e); }

static void die(xhci_t *x, const char *why) {
    if (x->dead) return;
    x->dead = true;
    w32(x->op, 0, r32(x->op, 0) & ~1u);                                /* stopped, so that it writes to no memory that gets freed */
    klog("%s: %s; its ports are given up", x->name, why);
}
static void events(xhci_t *x) {
    bool any = false;
    if (x->dead) return;
    for (;;) {
        volatile trb_t *e = &x->ev[x->ev_deq];
        u32 d = e->d;
        if ((d & 1) != x->ev_cycle) break;
        u32 c = e->c; u64 ptr = e->a | (u64)e->b << 32;
        int type = (d >> 10) & 63, cc = c >> 24, slot = d >> 24;
        if (type == 33) { if (ptr == x->cmd_trb) { x->cmd_done = true; x->cmd_cc = (u8)cc; x->cmd_slot = (u8)slot; } }
        else if (type == 32) {
            xep_t *ep = x->slot[slot] ? x->slot[slot]->ep[(d >> 16) & 31] : NULL;
            if (ep && ptr == ep->data_trb && CC_OK(cc)) ep->data_left = c & 0xFFFFFF;
            else if (ep && (!CC_OK(cc) || ptr == ep->wait_trb)) { ep->done = true; ep->cc = (u8)cc; ep->resid = c & 0xFFFFFF; }
        }
        if (++x->ev_deq == RING_TRBS) { x->ev_deq = 0; x->ev_cycle ^= 1; }
        any = true;
    }
    if (any) w64(x->rt, 0x38, (x->ev_phys + (u64)x->ev_deq * 16) | 8);
    u32 sts = r32(x->op, 4);
    if (sts == 0xFFFFFFFF || (sts & 0x1004)) die(x, "the controller reports an internal error");
}
static int cmd(xhci_t *x, u64 param, u32 ctl, int *slot) {             /* the completion code: 1 is success */
    if (x->dead) return -1;
    x->cmd_done = false;
    x->cmd_trb = ring_push(&x->cmd, (u32)param, (u32)(param >> 32), 0, ctl);
    x->db[0] = 0;
    for (u64 t = time_ms(); !x->cmd_done && !x->dead && time_ms() - t < 3000; cpu_pause()) events(x);
    if (!x->cmd_done) { die(x, "the controller does not answer a command"); return -1; }
    if (slot) *slot = x->cmd_slot;
    return x->cmd_cc;
}

static u32 *ctx(xhci_t *x, u32 *base, int i) { return (u32 *)((u8 *)base + i * x->csz); }
static void slot_fill(xhci_t *x, usb_dev_t *d, xslot_t *s) {           /* what the controller is told about the device itself */
    u32 *c = ctx(x, s->in, 1);
    memset(c, 0, x->csz);
    c[0] = d->route | (u32)d->speed << 20 | (u32)s->last_dci << 27;
    c[1] = (u32)d->root_port << 16;
    if (d->nports) { c[0] |= 1u << 26; c[1] |= (u32)d->nports << 24; if (d->speed == USB_HIGH) c[2] |= (u32)d->ttt << 16; }
    if (d->tt_hub && d->tt_hub->priv) c[2] |= (u32)((xslot_t *)d->tt_hub->priv)->id | (u32)d->tt_port << 8;
}
static int address(xhci_t *x, usb_dev_t *d, bool hold) {               /* hold: set everything up but do not send the address yet */
    xslot_t *s = d->priv; xep_t *e = s->ep[1];
    memset(s->in, 0, 4096);
    s->in[1] = 3;
    slot_fill(x, d, s);
    u32 *c = ctx(x, s->in, 2); u64 deq = ring_at(&e->ring);
    c[1] = 3 << 1 | 4 << 3 | (u32)d->mps0 << 16;
    c[2] = (u32)deq | e->ring.cycle; c[3] = (u32)(deq >> 32); c[4] = 8;
    return cmd(x, virt_to_phys(s->in), 11 << 10 | (hold ? 1u << 9 : 0) | (u32)s->id << 24, NULL) == 1 ? 0 : -1;
}
static void xdev_close(usb_hc_t *hc, usb_dev_t *d) {
    xhci_t *x = hc->priv; xslot_t *s = d->priv;
    if (!s) return;
    cmd(x, 0, 10 << 10 | (u32)s->id << 24, NULL);
    if (!x->dead) events(x);
    x->dcbaa[s->id] = 0; x->slot[s->id] = NULL;
    for (int i = 0; i < 32; i++) ep_free(s->ep[i]);
    usb_dma_free(s->in); usb_dma_free(s->out); kfree(s);
    d->priv = NULL;
}
static int xdev_open(usb_hc_t *hc, usb_dev_t *d) {
    xhci_t *x = hc->priv; int id = 0;
    if (cmd(x, 0, 9 << 10, &id) != 1 || id < 1 || id > x->nslots || x->slot[id]) return -1;
    xslot_t *s = kzalloc(sizeof *s);
    s->id = id; s->last_dci = 1; s->in = usb_dma(4096); s->out = usb_dma(4096); s->ep[1] = ep_new(1);
    x->slot[id] = s; x->dcbaa[id] = virt_to_phys(s->out); d->priv = s;
    return address(x, d, true);
}
static int xdev_addressed(usb_hc_t *hc, usb_dev_t *d) {
    xhci_t *x = hc->priv; xslot_t *s = d->priv;
    if (address(x, d, false) < 0) return -1;
    sleep_ms(2);                                                        /* the device may take this long to answer at its new address */
    d->addr = (u8)ctx(x, s->out, 0)[3];
    if (d->mps0 == usb_default_mps0(d->speed)) return 0;
    memset(s->in, 0, 4096);                                             /* the packet size was a guess: tell the controller the real one */
    s->in[1] = 2;
    ctx(x, s->in, 2)[1] = 3 << 1 | 4 << 3 | (u32)d->mps0 << 16;
    return cmd(x, virt_to_phys(s->in), 13 << 10 | (u32)s->id << 24, NULL) == 1 ? 0 : -1;
}
/* an endpoint that stopped on an error (halted), or one that has to be stopped because nothing came back: make it usable again */
static void ep_restart(xhci_t *x, xslot_t *s, xep_t *e, bool halted) {
    u32 to = (u32)e->dci << 16 | (u32)s->id << 24;
    cmd(x, 0, (halted ? 14u : 15u) << 10 | to, NULL);
    cmd(x, ring_at(&e->ring) | e->ring.cycle, 16 << 10 | to, NULL);
    e->queued = false;
}
static int xcontrol(usb_hc_t *hc, usb_dev_t *d, const struct usb_setup *su, void *data) {
    xhci_t *x = hc->priv; xslot_t *s = d->priv; xep_t *e = s ? s->ep[1] : NULL;
    bool in = su->type & 0x80; int len = su->len; u32 w[2];
    if (x->dead || !e || len > USB_CTL_MAX) return -1;
    memcpy(w, su, 8);
    if (len && !in) memcpy(e->buf, data, len);
    e->done = false; e->data_trb = 0; e->data_left = 0;
    ring_push(&e->ring, w[0], w[1], 8, 2 << 10 | 1 << 6 | (len ? (in ? 3u : 2u) << 16 : 0));
    if (len) { u64 b = virt_to_phys(e->buf); e->data_trb = ring_push(&e->ring, (u32)b, (u32)(b >> 32), len, 3 << 10 | 1 << 5 | 1 << 2 | (in ? 1u << 16 : 0)); }
    e->wait_trb = ring_push(&e->ring, 0, 0, 0, 4 << 10 | 1 << 5 | (len && in ? 0 : 1u << 16));
    x->db[s->id] = 1;
    for (u64 t = time_ms(); !e->done && !x->dead && time_ms() - t < 2000; cpu_pause()) events(x);
    if (x->dead) return -1;
    if (!e->done || !CC_OK(e->cc)) { ep_restart(x, s, e, e->done); return -1; }
    int got = len - (int)MIN(e->data_left, (u32)len);
    if (len && in) memcpy(data, e->buf, got);
    return got;
}
static int xpipe_open(usb_hc_t *hc, usb_pipe_t *p) {
    xhci_t *x = hc->priv; usb_dev_t *d = p->dev; xslot_t *s = d->priv;
    bool in = p->ep & 0x80;
    int dci = (p->ep & 15) * 2 + in, was = s ? s->last_dci : 0;
    if (!s || dci < 2 || s->ep[dci] || p->len > 4096) return -1;
    xep_t *e = ep_new(dci);
    memset(s->in, 0, 4096);
    s->in[1] = 1 | 1u << dci;
    s->last_dci = MAX(was, dci);
    slot_fill(x, d, s);
    u32 *c = ctx(x, s->in, dci + 1);
    c[0] = p->bulk ? 0 : (u32)xhci_interval(d->speed, p->interval) << 16;
    c[1] = 3 << 1 | (p->bulk ? (in ? 6u : 2u) : 7u) << 3 | (u32)p->mps << 16;
    c[2] = (u32)e->ring.phys | 1; c[3] = (u32)(e->ring.phys >> 32);
    c[4] = p->bulk ? 4096 : (p->mps | (u32)p->mps << 16);
    if (cmd(x, virt_to_phys(s->in), 12 << 10 | (u32)s->id << 24, NULL) != 1) { s->last_dci = was; ep_free(e); return -1; }
    s->ep[dci] = e; p->priv = e;
    return 0;
}
static int xbulk(usb_pipe_t *p, void *buf, int len) {
    xhci_t *x = p->dev->hc->priv; xslot_t *s = p->dev->priv; xep_t *e = p->priv;
    if (x->dead || !s || !e || len <= 0 || len > 4096) return -1;
    bool in = p->ep & 0x80;
    if (!in) memcpy(e->buf, buf, len);
    u64 b = virt_to_phys(e->buf);
    e->done = false; e->data_trb = 0;
    e->wait_trb = ring_push(&e->ring, (u32)b, (u32)(b >> 32), len, 1 << 10 | 1 << 5 | (in ? 4 : 0));
    x->db[s->id] = e->dci;
    for (u64 t = time_ms(); !e->done && !x->dead && time_ms() - t < 5000; cpu_pause()) {
        events(x);
        if (!e->done) usb_bulk_input();
    }
    if (x->dead) return -1;
    if (!e->done || !CC_OK(e->cc)) { ep_restart(x, s, e, e->done); return -1; }
    int n = len - (int)MIN(e->resid, (u32)len);
    if (in) memcpy(buf, e->buf, n);
    return n;
}
static int xpipe_poll(usb_hc_t *hc, usb_pipe_t *p, u8 *buf) {
    xhci_t *x = hc->priv; xslot_t *s = p->dev->priv; xep_t *e = p->priv;
    if (x->dead || !s || !e) return -1;
    if (!e->queued) {
        u64 b = virt_to_phys(e->buf);
        e->done = false; e->data_trb = 0;
        e->wait_trb = ring_push(&e->ring, (u32)b, (u32)(b >> 32), p->len, 1 << 10 | 1 << 5 | 1 << 2);
        e->queued = true;
        x->db[s->id] = e->dci;
    }
    events(x);
    if (!e->done) return x->dead ? -1 : 0;
    e->queued = false;
    if (CC_OK(e->cc)) {
        int n = p->len - (int)MIN(e->resid, (u32)p->len);
        e->errs = 0;
        memcpy(buf, e->buf, n);
        return n;
    }
    if (++e->errs > 3) return -1;
    ep_restart(x, s, e, true);
    if (e->cc == 6) { struct usb_setup su = { 0x02, 1, 0, p->ep, 0 }; xcontrol(hc, p->dev, &su, NULL); }      /* it refused: clear that in the device as well */
    return 0;
}

static volatile u32 *portsc(xhci_t *x, int port) { return (volatile u32 *)(x->op + 0x400 + 0x10 * (port - 1)); }
static int xport_state(usb_hc_t *hc, int port) {
    xhci_t *x = hc->priv;
    if (x->dead) return 0;
    u32 v = *portsc(x, port);
    if (v == 0xFFFFFFFF) { die(x, "the controller is gone"); return 0; }
    if (v & PORT_CHANGES) *portsc(x, port) = (v & PORT_KEEP) | (v & PORT_CHANGES);
    return (v & 1) | (v & 1 << 17 ? 2 : 0);
}
static int xport_reset(usb_hc_t *hc, int port) {
    xhci_t *x = hc->priv; volatile u32 *r = portsc(x, port);
    u32 v = *r;
    if (x->dead || !(v & 1)) return 0;
    if ((x->usb3 & 1u << port) || ((v & 2) && ((v >> 10) & 15) >= 4)) return USB_SUPER;      /* a USB 3 port brings its device up by itself */
    *r = (v & PORT_KEEP) | 1 << 4;
    for (int i = 0; i < 50 && !(*r & 1 << 21); i++) sleep_ms(10);
    v = *r;
    *r = (v & PORT_KEEP) | (v & PORT_CHANGES & ~(1u << 17));           /* "connection changed" stays, for the next look at the port */
    sleep_ms(20);                                                       /* the device may take this long to listen after a reset */
    v = *r;
    int sp = (v >> 10) & 15;
    return !(v & 2) ? 0 : sp >= 1 && sp <= 3 ? sp : sp >= 4 ? USB_SUPER : 0;
}

void xhci_init(struct pcidev *p) {
    static int count; bool io;
    u64 bar = pci_bar(p, 0, &io), size = pci_bar_size(p, 0);
    if (io || !bar || size < 0x1000) { klog("xhci: %02x:%02x.%d has no usable register window", p->bus, p->dev, p->fn); return; }
    pci_enable(p);
    pci_w16(p, 4, pci_r16(p, 4) | 0x400);                              /* its interrupt line stays quiet: nothing here would answer it */
    xhci_t *x = kzalloc(sizeof *x);
    ksnprintf(x->name, sizeof x->name, "xhci%d", count++);
    x->cap = phys_map(bar, size);
    u32 base = r32(x->cap, 0), hcs1 = r32(x->cap, 4), hcs2 = r32(x->cap, 8), hcc = r32(x->cap, 0x10);
    u32 caplen = base & 0xFF, dboff = r32(x->cap, 0x14) & ~3u, rtoff = r32(x->cap, 0x18) & ~31u;
    int nports = hcs1 >> 24;
    x->nslots = hcs1 & 0xFF; x->csz = hcc & 4 ? 64 : 32;
    if (base == 0xFFFFFFFF || caplen < 0x20 || !nports || !x->nslots || caplen + 0x400 + nports * 0x10 > size ||
        (u64)dboff + 4 * (x->nslots + 1) > size || (u64)rtoff + 0x40 > size) { klog("%s: its registers make no sense", x->name); return; }
    x->op = x->cap + caplen; x->rt = x->cap + rtoff; x->db = (volatile u32 *)(x->cap + dboff);

    /* extended capabilities: take the controller from the firmware, and learn which ports are the USB 3 halves of a socket */
    for (u32 off = (hcc >> 16) << 2, n = 0; off && off + 16 <= size && n < 64; n++) {
        u32 v = r32(x->cap, off);
        if ((v & 0xFF) == 1) {
            if (v & 1 << 16) {
                w32(x->cap, off, v | 1 << 24);
                if (!wait_for(x->cap, off, 1 << 16, 0, 1000)) {
                    klog("%s: the firmware did not let go of the controller; taking it anyway", x->name);
                    w32(x->cap, off, (r32(x->cap, off) | 1 << 24) & ~(1u << 16));
                }
            }
            w32(x->cap, off + 4, (r32(x->cap, off + 4) & 0x000E1FEEu) | 0xE0000000u);      /* none of its events goes to the firmware any more */
        } else if ((v & 0xFF) == 2 && v >> 24 == 3) {
            u32 w = r32(x->cap, off + 8);
            for (u32 q = w & 0xFF; q < (w & 0xFF) + ((w >> 8) & 0xFF); q++) if (q >= 1 && q < 32) x->usb3 |= 1u << q;
        }
        if (!((v >> 8) & 0xFF)) break;
        off += ((v >> 8) & 0xFF) << 2;
    }

    w32(x->op, 0, r32(x->op, 0) & ~1u);
    wait_for(x->op, 4, 1, 1, 100);
    w32(x->op, 0, r32(x->op, 0) | 2);
    sleep_ms(1);
    if (!wait_for(x->op, 0, 2, 0, 1000) || !wait_for(x->op, 4, 1 << 11, 0, 1000)) { klog("%s: the controller does not come out of its reset", x->name); return; }
    if (!(r32(x->op, 8) & 1)) { klog("%s: the controller cannot work with 4 KiB pages", x->name); return; }

    w32(x->op, 0x38, x->nslots);
    x->dcbaa = usb_dma(4096);
    int nscratch = (int)(((hcs2 >> 21) & 0x1F) << 5 | ((hcs2 >> 27) & 0x1F));
    if (nscratch) {                                                     /* memory the controller wants for itself */
        u64 *list = usb_dma((size_t)nscratch * 8); u8 *pages = usb_dma((size_t)nscratch * 4096);
        for (int i = 0; i < nscratch; i++) list[i] = virt_to_phys(pages + (size_t)i * 4096);
        x->dcbaa[0] = virt_to_phys(list);
    }
    w64(x->op, 0x30, virt_to_phys(x->dcbaa));
    ring_init(&x->cmd);
    w64(x->op, 0x18, x->cmd.phys | 1);
    x->ev = usb_dma(4096); x->ev_phys = virt_to_phys((void *)x->ev); x->ev_cycle = 1;
    u32 *erst = usb_dma(4096);
    erst[0] = (u32)x->ev_phys; erst[1] = (u32)(x->ev_phys >> 32); erst[2] = RING_TRBS;
    w32(x->rt, 0x28, 1);
    w64(x->rt, 0x30, virt_to_phys(erst));
    w64(x->rt, 0x38, x->ev_phys);
    w32(x->op, 0, 1);
    if (!wait_for(x->op, 4, 1, 0, 100)) { klog("%s: the controller does not start", x->name); return; }

    x->hc = (usb_hc_t){ .name = x->name, .priv = x, .nports = MIN(nports, 31), .port_state = xport_state, .port_reset = xport_reset,
        .dev_open = xdev_open, .dev_addressed = xdev_addressed, .dev_close = xdev_close, .control = xcontrol,
        .pipe_open = xpipe_open, .pipe_poll = xpipe_poll, .bulk = xbulk };
    for (int q = 1; q <= x->hc.nports; q++) { u32 v = *portsc(x, q); if (!(v & 0x200)) *portsc(x, q) = (v & PORT_KEEP) | 0x200; }
    int n3 = 0;
    for (int q = 1; q <= x->hc.nports; q++) if (x->usb3 & 1u << q) n3++;
    klog("%s: %02x:%02x.%d xHCI %x.%02x, %d ports (%d of them USB 3), %d device slots", x->name, p->bus, p->dev, p->fn,
         base >> 24, (base >> 16) & 0xFF, x->hc.nports, n3, x->nslots);
    usb_register(&x->hc);
}
