/* Host test for the USB HID arithmetic in kernel/usbhid.h: keyboard report differences and mouse report descriptors, and for the
   EHCI queue head words in kernel/usb.h.
   The descriptors below were written by hand for this test; they are not captured from any device.
   Build: gcc -O1 -g -fsanitize=address,undefined -Wall -Wextra -Ikernel tools/usbtest.c -o build/usbtest */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "usb.h"

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
static u64 seed = 88172645463325252ULL;
static u32 rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return (u32)(seed >> 16); }

/* ---- keyboard ---- */
static struct { u16 sc; bool down; } ev[64]; static int nev;
static void rec(u16 sc, bool down, void *ctx) { (void)ctx; if (nev < ARRAY_LEN(ev)) { ev[nev].sc = sc; ev[nev].down = down; } nev++; }
static bool diff(const u8 *was, const u8 *now) { nev = 0; return hid_kbd_diff(was, now, rec, NULL); }
static void kbd_tests(void) {
    u8 none[8] = { 0 }, a[8] = { 0, 0, 0x04 }, sab[8] = { 0x02, 0, 0x04, 0x05 }, sb[8] = { 0x02, 0, 0x05 }, roll[8] = { 0, 0, 1, 1, 1, 1, 1, 1 };
    u8 right[8] = { 0, 0, 0x4F }, rctl[8] = { 0x10, 0 };
    CHECK(diff(none, none) && nev == 0, "no change gave %d events", nev);
    CHECK(diff(none, a) && nev == 1 && ev[0].sc == 0x1E && ev[0].down, "pressing A: %d events, first %x", nev, ev[0].sc);
    CHECK(diff(a, sab) && nev == 2 && ev[0].sc == 0x2A && ev[0].down && ev[1].sc == 0x30 && ev[1].down, "shift then B: %d events", nev);
    CHECK(diff(sab, sb) && nev == 1 && ev[0].sc == 0x1E && !ev[0].down, "releasing A while B is held: %d events", nev);
    CHECK(diff(sb, none) && nev == 2 && ev[0].sc == 0x30 && !ev[0].down && ev[1].sc == 0x2A && !ev[1].down, "releasing all: key before modifier, got %d events", nev);
    CHECK(!diff(sab, roll) && nev == 0, "a rollover report must change nothing, gave %d events", nev);
    CHECK(diff(none, right) && nev == 1 && ev[0].sc == (HID_E0 | 0x4D), "right arrow gave %x", ev[0].sc);
    CHECK(diff(none, rctl) && nev == 1 && ev[0].sc == (HID_E0 | 0x1D), "right ctrl gave %x", ev[0].sc);
    for (int u = 0x04; u <= 0x38; u++) CHECK(hid_usage_sc((u8)u), "usage %02x (a main-block key) has no scancode", u);
    CHECK(!hid_usage_sc(0) && !hid_usage_sc(1) && !hid_usage_sc(0xFF), "reserved usages must have no scancode");
    /* any sequence of reports leaves exactly the reported keys held. 0x32 is left out: it shares a scancode with 0x31 */
    bool held[0x200] = { false }; u8 was[8] = { 0 };
    for (int it = 0; it < 200000; it++) {
        u8 now[8] = { (u8)rnd(), 0 }; int n = rnd() % 7;
        for (int i = 0; i < n; i++) {
            u8 u; bool dup;
            do { u = (u8)(4 + rnd() % 0x62); dup = u == 0x32; for (int k = 0; k < i; k++) dup |= now[2 + k] == u; } while (dup);
            now[2 + i] = u;
        }
        if (!diff(was, now)) { CHECK(false, "random report %d was taken for a rollover", it); break; }
        bool consistent = nev <= ARRAY_LEN(ev);
        for (int i = 0; i < nev && consistent; i++) { consistent = held[ev[i].sc] != ev[i].down; held[ev[i].sc] = ev[i].down; }
        bool want[0x200] = { false };
        for (int b = 0; b < 8; b++) if (now[0] & (1 << b)) want[hid_mod_sc(b)] = true;
        for (int i = 2; i < 8; i++) if (now[i] && hid_usage_sc(now[i])) want[hid_usage_sc(now[i])] = true;
        if (!consistent || memcmp(held, want, sizeof held)) { CHECK(false, "report %d: the keys held do not match the report", it); break; }
        memcpy(was, now, 8);
    }
    checks++;
}

/* ---- mouse ---- */
static const u8 plain[] = {                       /* 3 buttons, 5 bits of padding, then X, Y and wheel as signed bytes */
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
    0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x09, 0x38,
    0x15, 0x81, 0x25, 0x7F, 0x75, 0x08, 0x95, 0x03, 0x81, 0x06, 0xC0, 0xC0 };
static const u8 ids[] = {                         /* report 1: a 16 bit consumer control; report 2: 5 buttons, 12 bit X and Y, 8 bit wheel */
    0x05, 0x0C, 0x09, 0x01, 0xA1, 0x01, 0x85, 0x01, 0x19, 0x00, 0x2A, 0x3C, 0x02, 0x15, 0x00, 0x26, 0x3C, 0x02, 0x95, 0x01,
    0x75, 0x10, 0x81, 0x00, 0xC0,
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x85, 0x02, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x05, 0x15, 0x00,
    0x25, 0x01, 0x95, 0x05, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x03, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31,
    0x16, 0x01, 0xF8, 0x26, 0xFF, 0x07, 0x75, 0x0C, 0x95, 0x02, 0x81, 0x06, 0x09, 0x38, 0x15, 0x81, 0x25, 0x7F, 0x75, 0x08,
    0x95, 0x01, 0x81, 0x06, 0xC0, 0xC0 };
static const u8 tablet[] = {                      /* the same shape as `plain`, but X and Y are absolute 16 bit positions */
    0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01, 0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03, 0x15, 0x00, 0x25, 0x01,
    0x95, 0x03, 0x75, 0x01, 0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01, 0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x00,
    0x26, 0xFF, 0x7F, 0x75, 0x10, 0x95, 0x02, 0x81, 0x02, 0xC0, 0xC0 };
static bool parse_exact(const u8 *d, int len, hid_mouse_t *m) {       /* from a block of exactly len bytes, so that reading past it is caught */
    u8 *p = malloc(len ? (size_t)len : 1); memcpy(p, d, (size_t)len);
    bool ok = hid_mouse_parse(p, len, m); free(p); return ok;
}
static bool decode_exact(const hid_mouse_t *m, const u8 *r, int len, int *dx, int *dy, int *b, int *w) {
    u8 *p = malloc(len ? (size_t)len : 1); memcpy(p, r, (size_t)len);
    bool ok = hid_mouse_decode(m, p, len, dx, dy, b, w); free(p); return ok;
}
static void mouse_tests(void) {
    hid_mouse_t m; int dx, dy, b, w;
    CHECK(parse_exact(plain, sizeof plain, &m), "the plain wheel mouse does not parse");
    CHECK(m.id == 0 && m.btn == 0 && m.nbtn == 3 && m.x == 8 && m.xs == 8 && m.y == 16 && m.ys == 8 && m.wheel == 24 && m.ws == 8 && m.bits == 32,
          "plain layout: id %d btn %d+%d x %d+%d y %d+%d wheel %d+%d bits %d", m.id, m.btn, m.nbtn, m.x, m.xs, m.y, m.ys, m.wheel, m.ws, m.bits);
    u8 r1[] = { 0x05, 0xFE, 0x03, 0xFF };
    CHECK(decode_exact(&m, r1, 4, &dx, &dy, &b, &w) && dx == -2 && dy == 3 && b == 5 && w == -1, "plain report: %d %d %d %d", dx, dy, b, w);
    CHECK(!decode_exact(&m, r1, 3, &dx, &dy, &b, &w), "a report one byte short must be refused");

    CHECK(parse_exact(ids, sizeof ids, &m), "the mouse with report IDs does not parse");
    CHECK(m.id == 2 && m.btn == 8 && m.nbtn == 5 && m.x == 16 && m.xs == 12 && m.y == 28 && m.ys == 12 && m.wheel == 40 && m.ws == 8 && m.bits == 48,
          "ID layout: id %d btn %d+%d x %d+%d y %d+%d wheel %d+%d bits %d", m.id, m.btn, m.nbtn, m.x, m.xs, m.y, m.ys, m.wheel, m.ws, m.bits);
    u8 r2[] = { 0x02, 0x02, 0x9C, 0xCF, 0x12, 0x02 };                 /* right button, x -100, y 300, wheel 2 */
    CHECK(decode_exact(&m, r2, 6, &dx, &dy, &b, &w) && dx == -100 && dy == 300 && b == 2 && w == 2, "ID report: %d %d %d %d", dx, dy, b, w);
    u8 r3[] = { 0x01, 0x02, 0x9C, 0xCF, 0x12, 0x02 };
    CHECK(!decode_exact(&m, r3, 6, &dx, &dy, &b, &w), "a report with another ID must be refused");
    for (int x = -2048; x <= 2047; x++) {                              /* every 12 bit value survives the round trip, with y its mirror */
        int y = -x - 1; u8 r[6] = { 2, 0, (u8)x, (u8)(((x >> 8) & 0xF) | ((y & 0xF) << 4)), (u8)(y >> 4), 0 };
        if (!decode_exact(&m, r, 6, &dx, &dy, &b, &w) || dx != x || dy != y || b || w) { CHECK(false, "12 bit %d,%d decoded as %d,%d", x, y, dx, dy); break; }
    }
    checks++;

    CHECK(!parse_exact(tablet, sizeof tablet, &m), "an absolute pointer must not be taken for a mouse");
    m = HID_MOUSE_BOOT; u8 r4[] = { 0x01, 0x05, 0xFB };
    CHECK(decode_exact(&m, r4, 3, &dx, &dy, &b, &w) && dx == 5 && dy == -5 && b == 1 && w == 0, "boot report: %d %d %d %d", dx, dy, b, w);

    /* damaged descriptors: every truncation, then random damage and pure noise. Nothing may be read outside the descriptor or the
       report, which the sanitizers watch for; whatever layout comes out must lie inside the report length it states */
    const u8 *src[] = { plain, ids, tablet }; int slen[] = { sizeof plain, sizeof ids, sizeof tablet };
    for (int s = 0; s < 3; s++) for (int n = 0; n <= slen[s]; n++) parse_exact(src[s], n, &m);
    int accepted = 0;
    for (int it = 0; it < 300000; it++) {
        u8 d[160]; int n;
        if (it % 3) { int s = rnd() % 3; n = slen[s]; memcpy(d, src[s], (size_t)n); for (int k = 1 + rnd() % 4; k > 0; k--) d[rnd() % n] = (u8)rnd(); }
        else { n = 1 + rnd() % 160; for (int k = 0; k < n; k++) d[k] = (u8)rnd(); }
        if (!parse_exact(d, n, &m)) continue;
        accepted++;
        bool inside = m.xs && m.ys && m.x + m.xs <= m.bits && m.y + m.ys <= m.bits && (!m.ws || m.wheel + m.ws <= m.bits) && (!m.nbtn || m.btn + m.nbtn <= m.bits);
        if (!inside) { CHECK(false, "damaged descriptor %d gave a layout outside its own report", it); break; }
        u8 r[8192]; int len = (m.bits + 7) / 8;
        for (int k = 0; k < len; k++) r[k] = (u8)rnd();
        if (m.id) r[0] = m.id;
        if (!decode_exact(&m, r, len, &dx, &dy, &b, &w)) { CHECK(false, "damaged descriptor %d: a full-length report was refused", it); break; }
        decode_exact(&m, r, len - 1, &dx, &dy, &b, &w);
    }
    CHECK(accepted > 1000, "only %d damaged descriptors were accepted, so the report decoding was hardly exercised", accepted);
}

/* ---- EHCI queue head ---- */
/* The expected words are put together by hand from the field positions in the EHCI specification's tables 3-19 and 3-20, as read
   on 8 Dec 2026 in NuttX's include/nuttx/usb/ehci.h and in AMD's UG585 (Zynq 7000), "QH DWords 1 and 2". This is the only check
   there is of what a slower device behind a high speed hub is described as: no emulator at hand has such a hub */
static void ehci_tests(void) {
    CHECK(ehci_qh_info1(5, 1, USB_HIGH, 8, false) == 0x00082105, "high speed interrupt endpoint: %08x", ehci_qh_info1(5, 1, USB_HIGH, 8, false));
    CHECK(ehci_qh_info1(0, 0, USB_HIGH, 64, true) == 0x40406000, "high speed control endpoint: %08x", ehci_qh_info1(0, 0, USB_HIGH, 64, true));
    CHECK(ehci_qh_info1(3, 0, USB_FULL, 8, true) == 0x08084003, "full speed control endpoint: %08x", ehci_qh_info1(3, 0, USB_FULL, 8, true));
    CHECK(ehci_qh_info1(3, 0, USB_LOW, 8, true) == 0x08085003, "low speed control endpoint: %08x", ehci_qh_info1(3, 0, USB_LOW, 8, true));
    CHECK(ehci_qh_info1(7, 1, USB_LOW, 8, false) == 0x00081107, "low speed interrupt endpoint: %08x", ehci_qh_info1(7, 1, USB_LOW, 8, false));
    CHECK(ehci_qh_info2(USB_HIGH, 9, 3, false) == 0x40000000, "high speed, hub given but not used: %08x", ehci_qh_info2(USB_HIGH, 9, 3, false));
    CHECK(ehci_qh_info2(USB_HIGH, 0, 0, true) == 0x40000001, "high speed interrupt: %08x", ehci_qh_info2(USB_HIGH, 0, 0, true));
    CHECK(ehci_qh_info2(USB_FULL, 2, 3, false) == 0x41820000, "full speed control behind hub 2 port 3: %08x", ehci_qh_info2(USB_FULL, 2, 3, false));
    CHECK(ehci_qh_info2(USB_LOW, 2, 3, true) == 0x41821C01, "low speed interrupt behind hub 2 port 3: %08x", ehci_qh_info2(USB_LOW, 2, 3, true));
    CHECK(ehci_qh_info2(USB_FULL, 127, 127, false) == 0x7FFF0000, "largest hub address and port: %08x", ehci_qh_info2(USB_FULL, 127, 127, false));
    for (int it = 0; it < 100000; it++) {                               /* no field reaches into its neighbour */
        int addr = rnd() % 128, ep = rnd() % 16, mps = 1 + rnd() % 1024, hub = rnd() % 128, port = rnd() % 128;
        int speed = (int[]){ USB_FULL, USB_LOW, USB_HIGH }[rnd() % 3]; bool control = rnd() & 1, intr = rnd() & 1;
        u32 a = ehci_qh_info1(addr, ep, speed, mps, control), b = ehci_qh_info2(speed, hub, port, intr);
        bool ok = (int)(a & 0x7F) == addr && !(a & 0x80) && (int)((a >> 8) & 15) == ep && (int)((a >> 16) & 0x7FF) == mps && !(a & 0x8000)
            && ((a >> 12) & 3) == (speed == USB_HIGH ? 2u : speed == USB_LOW ? 1u : 0u) && ((a >> 14) & 1) == control
            && ((a >> 27) & 1) == (control && speed != USB_HIGH) && (b >> 30) == 1
            && (int)((b >> 16) & 0x7F) == (speed == USB_HIGH ? 0 : hub) && (int)((b >> 23) & 0x7F) == (speed == USB_HIGH ? 0 : port)
            && (b & 0xFF) == (intr ? 1u : 0u) && ((b >> 8) & 0xFF) == (intr && speed != USB_HIGH ? 0x1Cu : 0u);
        if (!ok) { CHECK(false, "queue head words %08x %08x do not say addr %d ep %d speed %d mps %d hub %d port %d", a, b, addr, ep, speed, mps, hub, port); break; }
    }
    /* a high speed endpoint states its period as a power of two of 125 us, plus one; a slower one in milliseconds */
    CHECK(ehci_slow(USB_HIGH, 7) && !ehci_slow(USB_HIGH, 6) && !ehci_slow(USB_HIGH, 1), "high speed: 8 ms and up is slow");
    CHECK(ehci_slow(USB_FULL, 8) && ehci_slow(USB_LOW, 10) && !ehci_slow(USB_LOW, 7) && !ehci_slow(USB_FULL, 1), "full and low speed: 8 ms and up is slow");
}

int main(void) {
    kbd_tests();
    mouse_tests();
    ehci_tests();
    printf("usbtest: %d checks, %d failed\n", checks, fails);
    return fails ? 1 : 0;
}
