/* KamenOS kernel - EHCI: the USB 2 host controller. It drives high speed devices on its own ports, and slower ones behind a high
   speed hub, whose transaction translator it talks to. A slower device straight on one of its ports belongs to a companion
   controller (OHCI or UHCI), for which there is no driver. Its interrupt is not used: what it reports is looked for when the USB
   core polls */
#include "usb.h"

enum { R_CMD = 0x00, R_STS = 0x04, R_INTR = 0x08, R_SEGMENT = 0x10, R_FRAMELIST = 0x14, R_ASYNCLIST = 0x18, R_CONFIGFLAG = 0x40, R_PORTSC = 0x44 };
enum { PID_OUT = 0 << 8, PID_IN = 1 << 8, PID_SETUP = 2 << 8 };
#define END 1u                                             /* a pointer that leads nowhere */
#define QH_PTR(phys) ((u32)(phys) | 2)
#define TD_ACTIVE 0x80u
#define TD_HALTED 0x40u
#define TD_TOGGLE 0x80000000u
#define PORT_RWC 0x2Au                                     /* port register bits that writing 1 clears: connection, enable and overcurrent changed */

typedef struct { u32 next, alt, token, buf[5], buf_hi[5], pad[3]; } qtd_t;                           /* one transfer */
typedef struct { u32 next, info1, info2, cur, qnext, qalt, token, buf[5], buf_hi[5], pad[15]; } qh_t; /* an endpoint, and the controller's copy of the transfer it is on */
typedef struct { qh_t qh; qtd_t td[3]; struct usb_setup setup; } epmem_t;
_Static_assert(sizeof(qtd_t) == 64 && sizeof(qh_t) == 128, "the controller finds these at addresses that are multiples of 32");

struct chain;
typedef struct eep { volatile epmem_t *m; u32 phys; u8 *buf; struct eep *next; struct chain *in; u8 errs; bool queued; } eep_t;
/* a queue head that is always there, and the endpoints linked in behind it */
typedef struct chain { volatile qh_t *head; eep_t *first; bool async; } chain_t;
typedef struct { eep_t *ctl, *pipe[8]; int npipe; } edev_t;
typedef struct {
    usb_hc_t hc; char name[8];
    volatile u8 *op; bool dead;
    chain_t async, per8, per1;                             /* control transfers; interrupt endpoints visited every 8 ms, and every 1 ms */
    bool addr_used[128];
} ehci_t;

static void die(ehci_t *x, const char *why) {
    if (x->dead) return;
    x->dead = true;
    w32(x->op, R_CMD, r32(x->op, R_CMD) & ~1u);                        /* stopped, so that it writes to no memory that gets freed */
    klog("%s: %s; its ports are given up", x->name, why);
}
static bool sick(ehci_t *x) {
    if (x->dead) return true;
    u32 s = r32(x->op, R_STS);
    if (s == 0xFFFFFFFF) die(x, "the controller is gone");
    else if (s & (1 << 4 | 1 << 12)) die(x, "the controller stopped on an internal error");
    return x->dead;
}

static u32 td_at(eep_t *e, int i) { return e->phys + (u32)sizeof(qh_t) + (u32)i * (u32)sizeof(qtd_t); }
static void td_fill(eep_t *e, int i, u32 next, u32 alt, u32 token, u32 buf) {
    volatile qtd_t *t = &e->m->td[i];
    t->next = next; t->alt = alt; t->buf[0] = buf;
    t->token = token | 3 << 10 | TD_ACTIVE;                            /* three tries at a packet that gets garbled */
}
static eep_t *ep_new(u32 info1, u32 info2) {
    eep_t *e = kzalloc(sizeof *e);
    e->m = usb_dma(sizeof(epmem_t)); e->phys = (u32)virt_to_phys((void *)e->m); e->buf = usb_dma(4096);
    e->m->qh.info1 = info1; e->m->qh.info2 = info2;
    e->m->qh.qnext = END; e->m->qh.qalt = END;
    return e;
}
static void chain_add(chain_t *c, eep_t *e) {
    e->m->qh.next = c->head->next;
    e->next = c->first; c->first = e; e->in = c;
    c->head->next = QH_PTR(e->phys);                                   /* this shows it to the controller: last */
}
/* takes an endpoint out, and returns once the controller cannot be looking at it any more */
static void chain_del(ehci_t *x, eep_t *e) {
    chain_t *c = e->in;
    if (!c) return;
    volatile qh_t *before = c->head;
    for (eep_t **pp = &c->first; *pp; before = &(*pp)->m->qh, pp = &(*pp)->next) if (*pp == e) { *pp = e->next; break; }
    before->next = e->m->qh.next;                                      /* its own pointer stays: the controller may be standing on it */
    e->in = NULL;
    if (x->dead) return;
    if (!c->async) { sleep_ms(3); return; }                            /* the list is read anew in every frame, which is 1 ms */
    if (!(r32(x->op, R_STS) & 1 << 15)) return;
    w32(x->op, R_STS, 1 << 5);
    w32(x->op, R_CMD, r32(x->op, R_CMD) | 1 << 6);                     /* asks for a sign when it has moved on in the ring */
    wait_for(x->op, R_STS, 1 << 5, 1 << 5, 20);
    w32(x->op, R_STS, 1 << 5);
}
static void ep_end(ehci_t *x, eep_t *e) {
    if (!e) return;
    chain_del(x, e);
    usb_dma_free((void *)e->m); usb_dma_free(e->buf); kfree(e);
}

static u32 info2(usb_dev_t *d, bool intr) { return ehci_qh_info2(d->speed, d->tt_hub ? d->tt_hub->addr : 0, d->tt_port, intr); }
static int edev_open(usb_hc_t *hc, usb_dev_t *d) {
    ehci_t *x = hc->priv;
    if (sick(x)) return -1;
    edev_t *ed = kzalloc(sizeof *ed);
    ed->ctl = ep_new(ehci_qh_info1(0, 0, d->speed, d->mps0, true), info2(d, false));       /* a device that was just reset listens at address 0 */
    chain_add(&x->async, ed->ctl);
    d->priv = ed;
    return 0;
}
static void edev_close(usb_hc_t *hc, usb_dev_t *d) {
    ehci_t *x = hc->priv; edev_t *ed = d->priv;
    if (!ed) return;
    for (int i = 0; i < ed->npipe; i++) ep_end(x, ed->pipe[i]);
    ep_end(x, ed->ctl);
    x->addr_used[d->addr] = false;
    kfree(ed); d->priv = NULL;
}
static int econtrol(usb_hc_t *hc, usb_dev_t *d, const struct usb_setup *su, void *data) {
    ehci_t *x = hc->priv; edev_t *ed = d->priv; eep_t *e = ed ? ed->ctl : NULL;
    bool in = su->type & 0x80, ok = false; int len = su->len;
    if (sick(x) || !e || len > USB_CTL_MAX) return -1;
    volatile qh_t *q = &e->m->qh; volatile qtd_t *t = e->m->td;
    memcpy((void *)&e->m->setup, su, sizeof *su);
    if (len && !in) memcpy(e->buf, data, len);
    /* the request, its data if it has any, and an empty packet the other way to confirm. Data that comes in short goes straight
       on to the confirmation */
    td_fill(e, 0, td_at(e, len ? 1 : 2), END, 8 << 16 | PID_SETUP, e->phys + (u32)__builtin_offsetof(epmem_t, setup));
    if (len) td_fill(e, 1, td_at(e, 2), in ? td_at(e, 2) : END, (u32)len << 16 | (in ? PID_IN : PID_OUT) | TD_TOGGLE, (u32)virt_to_phys(e->buf));
    td_fill(e, 2, END, END, (len && in ? PID_OUT : PID_IN) | TD_TOGGLE, 0);
    q->qalt = END; q->token = 0;
    q->qnext = td_at(e, 0);                                            /* this hands them to the controller: last */
    for (u64 t0 = time_ms(); time_ms() - t0 < 2000 && !sick(x); cpu_pause()) {
        if ((t[0].token | (len ? t[1].token : 0) | t[2].token) & TD_HALTED) break;
        if (!(t[2].token & TD_ACTIVE)) { ok = true; break; }
    }
    if (x->dead) return -1;
    if (!ok) {                                                         /* refused, or no answer: out of the ring, so that it can be made idle again */
        chain_del(x, e);
        q->qnext = END; q->qalt = END; q->token = 0; q->cur = 0;
        chain_add(&x->async, e);
        return -1;
    }
    int got = len ? len - (int)MIN((t[1].token >> 16) & 0x7FFF, (u32)len) : 0;
    if (len && in) memcpy(data, e->buf, got);
    return got;
}
static int edev_addressed(usb_hc_t *hc, usb_dev_t *d) {
    ehci_t *x = hc->priv; edev_t *ed = d->priv; int a = 1;
    while (a < 128 && x->addr_used[a]) a++;
    if (!ed || a == 128) return -1;
    ed->ctl->m->qh.info1 = ehci_qh_info1(0, 0, d->speed, d->mps0, true);
    struct usb_setup su = { 0x00, 5, (u16)a, 0, 0 };
    if (econtrol(hc, d, &su, NULL) < 0) return -1;
    sleep_ms(10);                                                       /* the device may take 2 ms to answer at its new address; this allows it five times that */
    x->addr_used[a] = true; d->addr = (u8)a;
    ed->ctl->m->qh.info1 = ehci_qh_info1(a, 0, d->speed, d->mps0, true);
    return 0;
}
static int epipe_open(usb_hc_t *hc, usb_pipe_t *p) {
    ehci_t *x = hc->priv; usb_dev_t *d = p->dev; edev_t *ed = d->priv;
    if (sick(x) || !ed || ed->npipe >= ARRAY_LEN(ed->pipe) || !p->mps || p->len > 4096) return -1;
    eep_t *e = ep_new(ehci_qh_info1(d->addr, p->ep & 15, d->speed, p->mps, false), info2(d, true));
    if (p->bulk) {
        e->m->qh.info1 |= 4u << 28;
        e->m->qh.info2 = info2(d, false);
        chain_add(&x->async, e);
    } else chain_add(ehci_slow(d->speed, p->interval) ? &x->per8 : &x->per1, e);
    ed->pipe[ed->npipe++] = e; p->priv = e;
    return 0;
}
static int ebulk(usb_pipe_t *p, void *buf, int len) {
    ehci_t *x = p->dev->hc->priv; eep_t *e = p->priv;
    if (sick(x) || !e || len <= 0 || len > 4096) return -1;
    bool in = p->ep & 0x80;
    if (!in) memcpy(e->buf, buf, len);
    td_fill(e, 0, END, END, (u32)len << 16 | (in ? PID_IN : PID_OUT), (u32)virt_to_phys(e->buf));
    e->m->qh.qnext = td_at(e, 0);
    for (u64 start = time_ms(); !sick(x) && time_ms() - start < 5000; cpu_pause()) {
        u32 tok = e->m->td[0].token;
        if (tok & TD_ACTIVE) { usb_bulk_input(); continue; }
        if (tok & TD_HALTED) break;
        int n = len - (int)MIN((tok >> 16) & 0x7FFF, (u32)len);
        if (in) memcpy(buf, e->buf, n);
        return n;
    }
    chain_del(x, e);
    return -1;
}
static int epipe_poll(usb_hc_t *hc, usb_pipe_t *p, u8 *buf) {
    ehci_t *x = hc->priv; eep_t *e = p->priv;
    if (x->dead || !e) return -1;
    volatile qh_t *q = &e->m->qh;
    if (!e->queued) {
        td_fill(e, 0, END, END, (u32)p->len << 16 | PID_IN, (u32)virt_to_phys(e->buf));
        q->qnext = td_at(e, 0);
        e->queued = true;
        return 0;
    }
    u32 tok = e->m->td[0].token;
    if (tok & TD_ACTIVE) return sick(x) ? -1 : 0;
    e->queued = false;
    if (!(tok & TD_HALTED)) {
        int n = p->len - (int)MIN((tok >> 16) & 0x7FFF, (u32)p->len);
        e->errs = 0;
        memcpy(buf, e->buf, n);
        return n;
    }
    if (++e->errs > 3) return -1;
    bool refused = !(tok & 0x38);                                       /* halted, and not for a garbled, overlong or lost packet */
    q->qnext = END; q->qalt = END;                                      /* in this order: idle at every step, while the controller keeps visiting */
    q->token = refused ? 0 : q->token & TD_TOGGLE;
    if (refused) { struct usb_setup su = { 0x02, 1, 0, p->ep, 0 }; econtrol(hc, p->dev, &su, NULL); }     /* clear that in the device as well; both start over at toggle 0 */
    return 0;
}

static volatile u32 *portsc(ehci_t *x, int port) { return (volatile u32 *)(x->op + R_PORTSC + 4 * (port - 1)); }
static int eport_state(usb_hc_t *hc, int port) {
    ehci_t *x = hc->priv;
    if (sick(x)) return 0;
    u32 v = *portsc(x, port);
    if (v & PORT_RWC) *portsc(x, port) = v;                             /* written back as read: clears the changes that were seen */
    return v & 3;                                                       /* bit 0 connected, bit 1 that changed: as the core wants them */
}
static int eport_reset(usb_hc_t *hc, int port) {
    ehci_t *x = hc->priv; volatile u32 *r = portsc(x, port);
    if (sick(x)) return 0;
    u32 v = *r;
    if (!(v & 1)) return 0;
    bool low = (v & 3 << 10) == 1 << 10;                               /* how the lines rest tells a low speed device before any reset */
    if (!low) {
        *r = (v & ~(PORT_RWC | 4)) | 1 << 8;
        sleep_ms(50);
        *r = *r & ~(PORT_RWC | 1 << 8);
        for (int i = 0; i < 10 && (*r & 1 << 8); i++) sleep_ms(1);
        sleep_ms(20);                                                   /* the device may take this long to listen after a reset */
        v = *r;
        if (!(v & 1)) return 0;
        if (v & 4) return USB_HIGH;                                     /* the controller enables the port by itself, and only for a high speed device */
    }
    klog("%s port %d: a %s speed device straight on a USB 2 port is not driven: that takes the port's companion controller, for which there is no driver. Try a USB 3 port, or a USB 2 hub in between",
         x->name, port, low ? "low" : "full");
    return -1;
}

static void take_from_firmware(struct pcidev *p, const char *name, u32 hcc) {
    for (int off = (hcc >> 8) & 0xFF, n = 0; off >= 0x40 && !(off & 3) && n < 16; n++) {
        u32 v = pci_r32(p, off);
        if ((v & 0xFF) == 1) {
            if (v & 1 << 16) {
                pci_w32(p, off, v | 1 << 24);
                for (int i = 0; i < 100 && (pci_r32(p, off) & 1 << 16); i++) sleep_ms(10);
                if (pci_r32(p, off) & 1 << 16) {
                    klog("%s: the firmware did not let go of the controller; taking it anyway", name);
                    pci_w32(p, off, (pci_r32(p, off) | 1 << 24) & ~(1u << 16));
                }
            }
            pci_w32(p, off + 4, 0);                                     /* none of its events goes to the firmware any more */
        }
        off = (v >> 8) & 0xFF;
    }
}
static void head_init(volatile qh_t *h, u32 next, u32 info1, u32 info2, u32 token) {
    h->next = next; h->info1 = info1; h->info2 = info2; h->qnext = END; h->qalt = END; h->token = token;
}
void ehci_init(struct pcidev *p) {
    static int count; bool io;
    u64 bar = pci_bar(p, 0, &io), size = pci_bar_size(p, 0);
    if (io || !bar || size < 0x100) { klog("ehci: %02x:%02x.%d has no usable register window", p->bus, p->dev, p->fn); return; }
    pci_enable(p);
    pci_w16(p, 4, pci_r16(p, 4) | 0x400);                              /* its interrupt line stays quiet: nothing here would answer it */
    ehci_t *x = kzalloc(sizeof *x);
    ksnprintf(x->name, sizeof x->name, "ehci%d", count++);
    volatile u8 *cap = phys_map(bar, size);
    u32 base = r32(cap, 0), hcs = r32(cap, 4), hcc = r32(cap, 8), caplen = base & 0xFF;
    int nports = hcs & 15;
    if (base == 0xFFFFFFFF || caplen < 0x0C || !nports || caplen + R_PORTSC + 4 * nports > size) { klog("%s: its registers make no sense", x->name); return; }
    x->op = cap + caplen;
    take_from_firmware(p, x->name, hcc);

    w32(x->op, R_CMD, r32(x->op, R_CMD) & ~1u);
    wait_for(x->op, R_STS, 1 << 12, 1 << 12, 100);
    w32(x->op, R_CMD, r32(x->op, R_CMD) | 2);
    if (!wait_for(x->op, R_CMD, 2, 0, 500)) { klog("%s: the controller does not come out of its reset", x->name); return; }

    /* the frame list never holds an empty entry, which some AMD controllers answer by reading memory that is not theirs:
       every frame leads to a queue head, every eighth one to both */
    volatile qh_t *h = usb_dma(3 * sizeof(qh_t)); u32 hp = (u32)virt_to_phys((void *)h), *frames = usb_dma(4096);
    x->async = (chain_t){ .head = &h[0], .async = true }; x->per8 = (chain_t){ .head = &h[1] }; x->per1 = (chain_t){ .head = &h[2] };
    head_init(&h[0], QH_PTR(hp), 1 << 15, 1u << 30, TD_HALTED);        /* the ring of control endpoints closes on its head, which never has work */
    head_init(&h[1], QH_PTR(hp + 2 * (u32)sizeof(qh_t)), 2 << 12, 1u << 30 | 1, 0);
    head_init(&h[2], END, 2 << 12, 1u << 30 | 1, 0);
    for (int i = 0; i < 1024; i++) frames[i] = QH_PTR(hp + (i % 8 ? 2 : 1) * (u32)sizeof(qh_t));
    if (hcc & 1) w32(x->op, R_SEGMENT, 0);                              /* it can address more than 4 GiB: everything here lies below */
    w32(x->op, R_INTR, 0);
    w32(x->op, R_FRAMELIST, (u32)virt_to_phys(frames));
    w32(x->op, R_ASYNCLIST, hp);
    w32(x->op, R_CMD, (r32(x->op, R_CMD) & ~0xCEu) | 0x31);            /* run, both schedules on, 1024 frames */
    if (!wait_for(x->op, R_STS, 1 << 12, 0, 100)) { klog("%s: the controller does not start", x->name); return; }
    w32(x->op, R_CONFIGFLAG, 1);                                        /* every port comes to this controller rather than to its companions */
    sleep_ms(5);

    x->hc = (usb_hc_t){ .name = x->name, .priv = x, .nports = nports, .port_state = eport_state, .port_reset = eport_reset,
        .dev_open = edev_open, .dev_addressed = edev_addressed, .dev_close = edev_close, .control = econtrol,
        .pipe_open = epipe_open, .pipe_poll = epipe_poll, .bulk = ebulk };
    if (hcs & 1 << 4) for (int q = 1; q <= nports; q++) *portsc(x, q) = (*portsc(x, q) & ~PORT_RWC) | 1 << 12;      /* power */
    klog("%s: %02x:%02x.%d EHCI %x.%02x, %d ports, %d companion controller%s", x->name, p->bus, p->dev, p->fn,
         base >> 24, (base >> 16) & 0xFF, nports, (hcs >> 12) & 15, ((hcs >> 12) & 15) == 1 ? "" : "s");
    usb_register(&x->hc);
}
