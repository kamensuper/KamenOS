/* KamenOS - USB: what the core (usb.c) and the host controller drivers (xhci.c, ehci.c) share. The arithmetic at the end is kept
   apart from the hardware so that tools/usbtest.c can run it */
#pragma once
#include "k.h"
#include "usbhid.h"

enum { USB_FULL = 1, USB_LOW, USB_HIGH, USB_SUPER };       /* the numbers xHCI uses for the speed of a port */
#define USB_MAX_DEVS 32
#define USB_HUB_PORTS 15
#define USB_CTL_MAX 4096                                   /* the most data one control transfer carries here */
#define USB_REPORT_MAX 1024

struct PACKED usb_setup { u8 type, req; u16 value, index, len; };
typedef struct usb_hc usb_hc_t;
typedef struct usb_dev usb_dev_t;
/* Interrupt IN or bulk endpoint. Each pipe owns one page of DMA storage. */
typedef struct { usb_dev_t *dev; u8 ep, interval; u16 mps, len; void *priv; bool bulk; } usb_pipe_t;
enum { HID_NONE, HID_KBD, HID_MOUSE };
struct usb_hid { u8 kind, btn; usb_pipe_t pipe; u8 last[8]; hid_mouse_t lay; };

struct usb_dev {
    usb_hc_t *hc; void *priv;
    usb_dev_t *parent, *tt_hub;                            /* the hub it is plugged into (NULL: a port of the controller); the high speed hub that translates for a slower device */
    u8 port, root_port, tt_port, speed, addr, depth; u16 mps0;
    u32 route;                                             /* xHCI route string: the hub ports on the way down, four bits each */
    u8 nports, ttt; bool hub_pipe_ok;                      /* a hub: nports is not 0 */
    usb_pipe_t hub_pipe;
    usb_dev_t *child[USB_HUB_PORTS + 1]; u8 bad[USB_HUB_PORTS + 1];
    struct usb_hid hid[3]; int nhid;
};
struct usb_hc {
    const char *name; void *priv; int nports;
    usb_dev_t *root[32]; u8 bad[32];
    int (*port_state)(usb_hc_t *, int port);               /* bit 0: something is connected; bit 1: that changed since the last call */
    int (*port_reset)(usb_hc_t *, int port);               /* the speed of what came up, 0, or -1: nothing did, and the driver has said why */
    int (*dev_open)(usb_hc_t *, usb_dev_t *);              /* before the first transfer, with mps0 a guess */
    int (*dev_addressed)(usb_hc_t *, usb_dev_t *);         /* once mps0 is known: the device has its address when this returns */
    void (*dev_close)(usb_hc_t *, usb_dev_t *);            /* also ends its pipes */
    int (*control)(usb_hc_t *, usb_dev_t *, const struct usb_setup *, void *data);   /* bytes moved, or -1 */
    int (*pipe_open)(usb_hc_t *, usb_pipe_t *);
    int (*pipe_poll)(usb_hc_t *, usb_pipe_t *, u8 *buf);   /* the length of a report that arrived (the next one is asked for), 0, or -1: it gave up */
    int (*bulk)(usb_pipe_t *, void *buf, int len);
};

void msc_probe(usb_dev_t *d, const u8 *cfg, int len);
void msc_detach(usb_dev_t *d);
void usb_bulk_input(void);       /* queue input during disk waits; never scan ports or dispatch GUI events */

void usb_register(usb_hc_t *hc);
void *usb_dma(size_t n);                                   /* zeroed, page aligned, below 4 GiB, not crossing into memory that is not its own */
void usb_dma_free(void *p);
struct pcidev;
void xhci_init(struct pcidev *p);
void ehci_init(struct pcidev *p);

/* ---- a controller's registers ---- */
static inline u32 r32(volatile u8 *b, u32 off) { return *(volatile u32 *)(b + off); }
static inline void w32(volatile u8 *b, u32 off, u32 v) { *(volatile u32 *)(b + off) = v; }
static inline bool wait_for(volatile u8 *b, u32 off, u32 mask, u32 want, int ms) {
    for (u64 t = time_ms(); (r32(b, off) & mask) != want;) { if (time_ms() - t > (u64)ms) return false; cpu_pause(); }
    return true;
}

/* ---- arithmetic ---- */
static inline int usb_default_mps0(int speed) { return speed == USB_HIGH ? 64 : speed >= USB_SUPER ? 512 : 8; }
/* the route string of a device on `port` of a hub that is itself at parent_depth; a port above 15 is entered as 15, as xHCI asks */
static inline u32 usb_route(u32 parent_route, int parent_depth, int port) {
    if (parent_depth < 1 || parent_depth > 5) return parent_route;
    return parent_route | (u32)MIN(port, 15) << (4 * (parent_depth - 1));
}
/* xHCI wants an interrupt endpoint's period as a power of two of 125 us microframes. Full and low speed devices state it in
   milliseconds, rounded down here to a power of two between 1 and 128 ms; faster ones already state the exponent, plus one */
static inline int xhci_interval(int speed, int binterval) {
    if (speed >= USB_HIGH) return CLAMP(binterval, 1, 16) - 1;
    int v = binterval * 8, e = 0;
    while (v > 1) { v >>= 1; e++; }
    return CLAMP(e, 3, 10);
}
/* how much to ask an interrupt endpoint for: whole packets, enough for the report. A device may send any of its reports, and one
   that is longer than what was asked for is an error that stops the endpoint */
static inline int usb_report_len(int mps, int report_bytes) {
    if (mps <= 0) return 0;
    return MAX(1, (report_bytes + mps - 1) / mps) * mps;
}
/* whether an interrupt endpoint is content with a visit every 8 ms rather than every 1; it states its period as described above */
static inline bool ehci_slow(int speed, int binterval) { return speed >= USB_HIGH ? binterval >= 7 : binterval >= 8; }
/* EHCI queue head, the two words that describe the endpoint. A full or low speed device is reached through the transaction
   translator of a high speed hub: hub_addr and hub_port say which, and its control endpoint is marked as one */
static inline u32 ehci_qh_info1(int addr, int ep, int speed, int mps, bool control) {
    u32 v = (u32)addr | (u32)ep << 8 | (u32)mps << 16 | (speed == USB_HIGH ? 2u : speed == USB_LOW ? 1u : 0u) << 12;
    if (control) v |= 1u << 14 | (speed == USB_HIGH ? 4u << 28 : 1u << 27);      /* the toggle comes from the qTDs; retry a NAK four times in a pass at high speed */
    return v;
}
/* an interrupt endpoint is visited in microframe 0 of every frame; through a translator that visit only starts the transaction,
   and its result is fetched in microframes 2, 3 and 4 */
static inline u32 ehci_qh_info2(int speed, int hub_addr, int hub_port, bool intr) {
    u32 v = 1u << 30;
    if (speed != USB_HIGH) v |= (u32)hub_addr << 16 | (u32)hub_port << 23;
    if (intr) v |= speed == USB_HIGH ? 0x0001u : 0x1C01u;
    return v;
}
