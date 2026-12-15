/* KamenOS kernel - USB core: finds what is plugged in, through hubs as well, and turns the reports of keyboards and mice into the
   same input the PS/2 driver produces. Everything is polled from the main loop; plugging a device in stops the desktop for the
   few tenths of a second its set-up takes */
#include "usb.h"
#include "idle.h"

#define HID_POLL_MS 8                              /* how often reports are looked for: the rate at which a common mouse sends them */
#define SCAN_MS 250                                /* how often ports are looked at for something plugged in or pulled out */

static usb_hc_t *hcs[8]; static int nhc;
static usb_dev_t *devs[USB_MAX_DEVS];
static u64 last_scan; static int nhid;
static const char *const speed_name[] = { "?", "full speed", "low speed", "high speed", "USB 3" };

void *usb_dma(size_t n) {
    n = (n + 4095) & ~(size_t)4095;
    u8 *raw = kzalloc(n + 4096 + sizeof(void *));
    u8 *p = (u8 *)(((u64)raw + sizeof(void *) + 4095) & ~4095ULL);
    ((void **)p)[-1] = raw;
    return p;
}
void usb_dma_free(void *p) { if (p) kfree(((void **)p)[-1]); }
void usb_register(usb_hc_t *hc) { if (nhc < ARRAY_LEN(hcs)) hcs[nhc++] = hc; }

static int ctl(usb_dev_t *d, u8 type, u8 req, u16 value, u16 index, void *data, u16 len) {
    struct usb_setup s = { type, req, value, index, len };
    return d->hc->control(d->hc, d, &s, data);
}
static const char *where(usb_hc_t *hc, usb_dev_t *hub, int port, char *buf, size_t cap) {      /* "xhci0 port 2.1": port 1 of the hub on port 2 */
    int ports[8], n = 0;
    ports[n++] = port;
    for (usb_dev_t *h = hub; h && n < ARRAY_LEN(ports); h = h->parent) ports[n++] = h->port;
    int len = ksnprintf(buf, cap, "%s port %d", hc->name, ports[n - 1]);
    for (int i = n - 2; i >= 0 && len < (int)cap; i--) len += ksnprintf(buf + len, cap - len, ".%d", ports[i]);
    return buf;
}

/* ---- keyboards and mice ---- */
static void key_emit(u16 sc, bool down, void *ctx) { input_key(sc, down); }
static void buttons_update(void) {
    int b = 0;
    for (int i = 0; i < USB_MAX_DEVS; i++) if (devs[i]) for (int k = 0; k < devs[i]->nhid; k++) if (devs[i]->hid[k].kind == HID_MOUSE) b |= devs[i]->hid[k].btn;
    input_buttons(b);
}
static void hid_stop(struct usb_hid *h) {                              /* nothing stays held when its device is gone */
    static const u8 none[8];
    if (h->kind == HID_KBD) hid_kbd_diff(h->last, none, key_emit, NULL);
    if (h->kind != HID_NONE) nhid--;
    h->kind = HID_NONE; h->btn = 0;
    buttons_update();
}
static void hid_report(struct usb_hid *h, const u8 *r, int n) {
    if (h->kind == HID_KBD) {
        if (n >= 8 && hid_kbd_diff(h->last, r, key_emit, NULL)) memcpy(h->last, r, 8);
    } else {
        int dx, dy, b, w;
        if (!hid_mouse_decode(&h->lay, r, n, &dx, &dy, &b, &w)) return;
        h->btn = (u8)b;
        input_mouse(dx, dy, -w);                                        /* a HID wheel counts up when turned away from the user, a PS/2 one when turned towards */
        buttons_update();
    }
}
static bool hid_start(usb_dev_t *d, int ifn, int sub, int proto, int rlen, u8 ep, u16 mps, u8 interval) {
    if (d->nhid >= ARRAY_LEN(d->hid)) return false;
    struct usb_hid *h = &d->hid[d->nhid];
    memset(h, 0, sizeof *h);
    int bytes = 8;
    if (sub == 1 && proto == 1) {
        if (ctl(d, 0x21, 0x0B, 0, (u16)ifn, NULL, 0) < 0) return false;       /* boot protocol: the fixed report of modifiers and six keys */
        h->kind = HID_KBD;
    } else {
        u8 rd[USB_REPORT_MAX];
        int n = rlen > 0 ? ctl(d, 0x81, 6, 0x2200, (u16)ifn, rd, (u16)MIN(rlen, (int)sizeof rd)) : -1;
        if (n > 0 && hid_mouse_parse(rd, n, &h->lay)) { if (sub == 1) ctl(d, 0x21, 0x0B, 1, (u16)ifn, NULL, 0); }       /* its own reports: they carry the wheel */
        else if (sub == 1 && proto == 2 && ctl(d, 0x21, 0x0B, 0, (u16)ifn, NULL, 0) >= 0) h->lay = HID_MOUSE_BOOT;
        else return false;
        h->kind = HID_MOUSE; bytes = (h->lay.bits + 7) / 8;
    }
    ctl(d, 0x21, 0x0A, 0, (u16)ifn, NULL, 0);                           /* report changes only; a device may refuse, and then repeats itself */
    int len = usb_report_len(mps, bytes);
    if (!len || len > USB_REPORT_MAX) { h->kind = HID_NONE; return false; }
    h->pipe = (usb_pipe_t){ .dev = d, .ep = ep, .interval = interval, .mps = mps, .len = (u16)len };
    if (d->hc->pipe_open(d->hc, &h->pipe) < 0) { h->kind = HID_NONE; return false; }
    d->nhid++; nhid++;
    return true;
}

/* ---- ports: of a controller (hub NULL) or of a hub ---- */
static usb_dev_t *attach(usb_hc_t *hc, usb_dev_t *hub, int port, int speed);
static void detach(usb_dev_t *d);
static bool hub_status(usb_dev_t *hub, int port, u16 *status, u16 *change) {
    u8 st[4];
    if (ctl(hub, 0xA3, 0, 0, (u16)port, st, 4) < 4) return false;
    *status = (u16)(st[0] | st[1] << 8); *change = (u16)(st[2] | st[3] << 8);
    for (int b = 0; b < 5; b++) if (*change & (1 << b)) ctl(hub, 0x23, 1, (u16)(16 + b), (u16)port, NULL, 0);
    return true;
}
static int hub_reset(usb_dev_t *hub, int port) {
    u16 st = 0, ch = 0, seen = 0;
    if (ctl(hub, 0x23, 3, 4, (u16)port, NULL, 0) < 0) return 0;
    for (int i = 0; i < 50 && !(seen & 0x10); i++) { sleep_ms(10); if (!hub_status(hub, port, &st, &ch)) return 0; seen |= ch; }
    sleep_ms(10);                                                       /* the device may take this long to listen after a reset */
    if (!(seen & 0x10) || (st & 3) != 3) return 0;
    return st & 0x200 ? USB_LOW : st & 0x400 ? USB_HIGH : USB_FULL;
}
static void port_update(usb_hc_t *hc, usb_dev_t *hub, int port, bool connected, bool changed) {
    usb_dev_t **slot = hub ? &hub->child[port] : &hc->root[port];
    u8 *bad = hub ? &hub->bad[port] : &hc->bad[port];
    char w[48]; u16 st, ch;
    if (changed || !connected) {
        if (*slot) { detach(*slot); *slot = NULL; }
        *bad = 0;
    }
    if (!connected || *slot || *bad) return;
    sleep_ms(100);                                                      /* a plug makes and breaks contact for a moment */
    if (hub ? !hub_status(hub, port, &st, &ch) || !(st & 1) : !(hc->port_state(hc, port) & 1)) return;
    for (int try = 0; try < 2 && !*slot; try++) {
        int speed = hub ? hub_reset(hub, port) : hc->port_reset(hc, port);
        if (speed <= 0) { if (!speed) klog("usb: %s: the device did not come out of its reset", where(hc, hub, port, w, sizeof w)); break; }
        *slot = attach(hc, hub, port, speed);
    }
    if (!*slot) *bad = 1;                                               /* not again until it is pulled out */
}
static void hub_port_check(usb_dev_t *hub, int port) {
    u16 st, ch;
    if (hub_status(hub, port, &st, &ch)) port_update(hub->hc, hub, port, st & 1, ch & 1);
}
static void hub_poll(usb_dev_t *hub) {
    static u8 buf[USB_REPORT_MAX];
    u8 bm[2] = { 0xFF, 0xFF };                                          /* without its change reports every port is asked */
    if (hub->hub_pipe_ok) {
        int n = hub->hc->pipe_poll(hub->hc, &hub->hub_pipe, buf);
        if (n < 0) hub->hub_pipe_ok = false;
        if (n <= 0) return;
        bm[0] = buf[0]; bm[1] = n > 1 ? buf[1] : 0;
    }
    for (int p = 1; p <= hub->nports; p++) if (bm[p / 8] & (1 << (p % 8))) hub_port_check(hub, p);
}
static bool hub_start(usb_dev_t *d, u8 ep, u16 mps, u8 interval) {
    u8 hd[8];
    if (d->depth >= 5 || ctl(d, 0xA0, 6, 0x2900, 0, hd, 8) < 7 || !hd[2]) return false;
    d->nports = MIN(hd[2], USB_HUB_PORTS); d->ttt = (hd[3] >> 5) & 3;
    d->hub_pipe = (usb_pipe_t){ .dev = d, .ep = ep, .interval = interval, .mps = mps, .len = (u16)usb_report_len(mps, 1 + d->nports / 8) };
    d->hub_pipe_ok = d->hub_pipe.len && d->hub_pipe.len <= USB_REPORT_MAX && d->hc->pipe_open(d->hc, &d->hub_pipe) == 0;
    for (int p = 1; p <= d->nports; p++) ctl(d, 0x23, 3, 8, (u16)p, NULL, 0);          /* power */
    sleep_ms(MAX(hd[5] * 2, 100));
    klog("usb:   a hub with %d ports", d->nports);
    for (int p = 1; p <= d->nports; p++) hub_port_check(d, p);
    return true;
}

/* ---- a device ---- */
static void functions(usb_dev_t *d, const u8 *cfg, int len) {
    int cls = -1, sub = 0, proto = 0, ifn = 0, rlen = 0; bool taken = false;
    for (int i = 0; i + 2 <= len && cfg[i] >= 2 && i + cfg[i] <= len; i += cfg[i]) {
        const u8 *p = cfg + i;
        if (p[1] == 4 && p[0] >= 9) { cls = p[3] ? -1 : p[5]; sub = p[6]; proto = p[7]; ifn = p[2]; rlen = 0; taken = false; }      /* alternate settings are not used */
        else if (p[1] == 0x21 && p[0] >= 9 && p[6] == 0x22) rlen = p[7] | p[8] << 8;
        else if (p[1] == 5 && p[0] >= 7 && !taken && (p[2] & 0x80) && (p[3] & 3) == 3) {           /* the interface's first interrupt IN endpoint */
            u16 mps = (u16)((p[4] | p[5] << 8) & 0x7FF);
            if (cls == 9 && !d->nports) taken = hub_start(d, p[2], mps, p[6]);
            else if (cls == 3 && hid_start(d, ifn, sub, proto, rlen, p[2], mps, p[6])) {
                taken = true;
                klog("usb:   a %s", d->hid[d->nhid - 1].kind == HID_KBD ? "keyboard" : d->hid[d->nhid - 1].lay.ws ? "mouse with a wheel" : "mouse");
            }
        }
    }
}
static usb_dev_t *attach(usb_hc_t *hc, usb_dev_t *hub, int port, int speed) {
    char w[48]; u8 dd[18], cfg[512]; int n, slot = 0;
    const char *why = "there is no room for another device";
    where(hc, hub, port, w, sizeof w);
    while (slot < USB_MAX_DEVS && devs[slot]) slot++;
    if (slot == USB_MAX_DEVS || (hub && hub->depth >= 5)) { klog("usb: %s: %s", w, why); return NULL; }
    usb_dev_t *d = kzalloc(sizeof *d);
    d->hc = hc; d->parent = hub; d->port = (u8)port; d->speed = (u8)speed; d->mps0 = usb_default_mps0(speed);
    d->depth = hub ? hub->depth + 1 : 1; d->root_port = hub ? hub->root_port : (u8)port;
    d->route = hub ? usb_route(hub->route, hub->depth, port) : 0;
    if (hub && speed != USB_HIGH) {                                     /* slower than its bus: a high speed hub above translates */
        if (hub->speed == USB_HIGH) { d->tt_hub = hub; d->tt_port = (u8)port; }
        else { d->tt_hub = hub->tt_hub; d->tt_port = hub->tt_port; }
    }
    why = "the controller could not take it on";
    if (hc->dev_open(hc, d) < 0) goto fail;
    why = "it does not answer";
    if (ctl(d, 0x80, 6, 0x0100, 0, dd, 8) < 8) goto fail;
    why = "it states an impossible packet size";
    if (speed == USB_SUPER) { if (dd[7] != 9) goto fail; }
    else {
        if (dd[7] != 8 && dd[7] != 16 && dd[7] != 32 && dd[7] != 64) goto fail;
        d->mps0 = dd[7];
    }
    why = "it did not take its address";
    if (hc->dev_addressed(hc, d) < 0) goto fail;
    why = "it does not describe itself";
    if (ctl(d, 0x80, 6, 0x0100, 0, dd, 18) < 18 || ctl(d, 0x80, 6, 0x0200, 0, cfg, 9) < 9) goto fail;
    if ((n = ctl(d, 0x80, 6, 0x0200, 0, cfg, (u16)MIN(cfg[2] | cfg[3] << 8, (int)sizeof cfg))) < 9) goto fail;
    why = "it refused its configuration";
    if (ctl(d, 0x00, 9, cfg[5], 0, NULL, 0) < 0) goto fail;
    devs[slot] = d;
    klog("usb: %s: %s device %04x:%04x", w, speed_name[speed], dd[8] | dd[9] << 8, dd[10] | dd[11] << 8);
    if (speed != USB_SUPER) functions(d, cfg, n);
    msc_probe(d, cfg, n);
    return d;
fail:
    klog("usb: %s: a %s device was left alone: %s", w, speed_name[speed], why);
    hc->dev_close(hc, d);
    kfree(d);
    return NULL;
}
static void detach(usb_dev_t *d) {
    char w[48];
    for (int p = 1; p <= d->nports; p++) if (d->child[p]) { detach(d->child[p]); d->child[p] = NULL; }
    for (int i = 0; i < d->nhid; i++) hid_stop(&d->hid[i]);
    msc_detach(d);
    d->hc->dev_close(d->hc, d);
    for (int i = 0; i < USB_MAX_DEVS; i++) if (devs[i] == d) devs[i] = NULL;
    klog("usb: %s: device removed", where(d->hc, d->parent, d->port, w, sizeof w));
    kfree(d);
}

static void scan(void) {
    for (int h = 0; h < nhc; h++) for (int p = 1; p <= hcs[h]->nports; p++) {
        int s = hcs[h]->port_state(hcs[h], p);
        port_update(hcs[h], NULL, p, s & 1, s & 2);
    }
    for (int i = 0; i < USB_MAX_DEVS; i++) if (devs[i] && devs[i]->nports) hub_poll(devs[i]);
}
static void poll_hid(void) {
    static u8 buf[USB_REPORT_MAX];
    if (!nhc) return;
    for (int i = 0; i < USB_MAX_DEVS; i++) for (int k = 0; devs[i] && k < devs[i]->nhid; k++) {
        struct usb_hid *h = &devs[i]->hid[k];
        for (int n, more = 4; h->kind != HID_NONE && more > 0; more--) {
            if ((n = devs[i]->hc->pipe_poll(devs[i]->hc, &h->pipe, buf)) > 0) { hid_report(h, buf, n); continue; }
            if (n < 0) { klog("usb: a %s stopped answering", h->kind == HID_KBD ? "keyboard" : "mouse"); hid_stop(h); }
            break;
        }
    }
}
void usb_bulk_input(void) {
    static u64 next;
    u64 now = time_ms();
    if (now < next) return;
    next = now + 2;
    /* Re-arm interrupt endpoints even while a flash drive is busy. Calling
       scan() here could free the storage pipe that is waiting for completion. */
    poll_hid(); ps2_poll();
}
void usb_poll(void) {
    if (!nhc) return;
    poll_hid();
    if (time_ms() - last_scan >= SCAN_MS) { scan(); last_scan = time_ms(); }
}
u64 usb_next_wake(void) { return !nhc ? WAKE_NEVER : nhid ? time_ms() + HID_POLL_MS : last_scan + SCAN_MS; }
void usb_init(void) {
    static const char *const other[] = { "UHCI", "OHCI" };
    for (int i = 0; i < pci_ndevs; i++) {
        struct pcidev *p = &pci_devs[i];
        if (p->cls != 0x0C || p->sub != 3) continue;
        if (p->progif == 0x30) xhci_init(p);
        else if (p->progif == 0x20) ehci_init(p);
        else if (p->progif == 0x00 || p->progif == 0x10)
            klog("usb: %02x:%02x.%d is a %s controller, for which there is no driver: its ports stay dead", p->bus, p->dev, p->fn, other[p->progif >> 4]);
    }
    if (!nhc) { klog("usb: no controller in use"); return; }
    sleep_ms(100);                                                      /* ports that were just powered notice what is plugged in */
    scan(); last_scan = time_ms();
    int kb = 0, ms = 0;
    for (int i = 0; i < USB_MAX_DEVS; i++) for (int k = 0; devs[i] && k < devs[i]->nhid; k++) { if (devs[i]->hid[k].kind == HID_KBD) kb++; else if (devs[i]->hid[k].kind == HID_MOUSE) ms++; }
    klog("usb: %d keyboard%s and %d %s in use; others are picked up when plugged in", kb, kb == 1 ? "" : "s", ms, ms == 1 ? "mouse" : "mice");
}
