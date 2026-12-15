/* KamenOS - USB HID: what a keyboard or mouse report means, kept apart from the hardware so that tools/usbtest.c can run it */
#pragma once
#include "k.h"

/* ---- keyboards: a HID usage (Keyboard/Keypad page) as the set 1 scancode the PS/2 path already understands; bit 8: E0 prefix ---- */
#define HID_E0 0x100
static inline u16 hid_usage_sc(u8 u) {
    static const u16 t[] = {
        [0x04] = 0x1E, 0x30, 0x2E, 0x20, 0x12, 0x21, 0x22, 0x23, 0x17, 0x24, 0x25, 0x26, 0x32, 0x31, 0x18, 0x19,      /* a..p */
        [0x14] = 0x10, 0x13, 0x1F, 0x14, 0x16, 0x2F, 0x11, 0x2D, 0x15, 0x2C,                                          /* q..z */
        [0x1E] = 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B,                                          /* 1..0 */
        [0x28] = 0x1C, 0x01, 0x0E, 0x0F, 0x39, 0x0C, 0x0D, 0x1A, 0x1B, 0x2B, 0x2B, 0x27, 0x28, 0x29, 0x33, 0x34, 0x35, 0x3A,
        [0x3A] = 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40, 0x41, 0x42, 0x43, 0x44, 0x57, 0x58,                              /* F1..F12 */
        [0x47] = 0x46,                                                                                                /* scroll lock */
        [0x49] = HID_E0 | 0x52, HID_E0 | 0x47, HID_E0 | 0x49, HID_E0 | 0x53, HID_E0 | 0x4F, HID_E0 | 0x51,            /* ins home pgup del end pgdn */
        [0x4F] = HID_E0 | 0x4D, HID_E0 | 0x4B, HID_E0 | 0x50, HID_E0 | 0x48,                                          /* right left down up */
        [0x53] = 0x45, HID_E0 | 0x35, 0x37, 0x4A, 0x4E, HID_E0 | 0x1C, 0x4F, 0x50, 0x51, 0x4B, 0x4C, 0x4D, 0x47, 0x48, 0x49, 0x52, 0x53,
        [0x64] = 0x56, HID_E0 | 0x5D };
    return u < ARRAY_LEN(t) ? t[u] : 0;
}
static inline u16 hid_mod_sc(int bit) {          /* bit of the modifier byte: left ctrl, shift, alt, gui, then the right ones */
    static const u16 t[8] = { 0x1D, 0x2A, 0x38, HID_E0 | 0x5B, HID_E0 | 0x1D, 0x36, HID_E0 | 0x38, HID_E0 | 0x5C };
    return t[bit & 7];
}
static inline bool hid_kbd_has(const u8 *r, u8 usage) { for (int i = 2; i < 8; i++) if (r[i] == usage) return true; return false; }
/* what changed between two boot keyboard reports (8 bytes: modifiers, reserved, six keys held): releases first, then presses.
   Returns false and reports nothing for a rollover report (more keys held than it can list), which says nothing about any key */
typedef void (*hid_key_fn)(u16 sc, bool down, void *ctx);
static inline bool hid_kbd_diff(const u8 *was, const u8 *now, hid_key_fn emit, void *ctx) {
    for (int i = 2; i < 8; i++) if (now[i] >= 1 && now[i] <= 3) return false;
    for (int i = 2; i < 8; i++) if (was[i] && !hid_kbd_has(now, was[i]) && hid_usage_sc(was[i])) emit(hid_usage_sc(was[i]), false, ctx);
    for (int b = 0; b < 8; b++) if ((was[0] & ~now[0]) & (1 << b)) emit(hid_mod_sc(b), false, ctx);
    for (int b = 0; b < 8; b++) if ((now[0] & ~was[0]) & (1 << b)) emit(hid_mod_sc(b), true, ctx);
    for (int i = 2; i < 8; i++) if (now[i] && !hid_kbd_has(was, now[i]) && hid_usage_sc(now[i])) emit(hid_usage_sc(now[i]), true, ctx);
    return true;
}

/* ---- mice: where the buttons, the two axes and the wheel sit in the reports, as the device's report descriptor lays them out.
   Offsets are in bits from the start of the report, the report ID byte included when the device uses IDs ---- */
typedef struct { bool ok; u8 id, nbtn, xs, ys, ws; u16 btn, x, y, wheel, bits; } hid_mouse_t;
#define HID_MOUSE_BOOT ((hid_mouse_t){ .ok = true, .nbtn = 3, .btn = 0, .x = 8, .xs = 8, .y = 16, .ys = 8, .bits = 24 })   /* the fixed boot protocol report */

static inline i32 hid_field(const u8 *p, u32 off, u32 n, bool sign) {     /* n <= 32 bits at bit offset off; the caller has checked the bounds */
    u64 v = 0;
    for (u32 i = 0; i < (off % 8 + n + 7) / 8; i++) v |= (u64)p[off / 8 + i] << (8 * i);
    v = (v >> (off % 8)) & (n >= 32 ? 0xFFFFFFFFu : (1u << n) - 1);
    if (sign && n < 32 && (v >> (n - 1))) v |= ~0ULL << n;
    return (i32)v;
}
/* finds the first report that carries relative X and Y. Only relative pointers count: a tablet or touch screen reports positions */
static inline bool hid_mouse_parse(const u8 *d, int len, hid_mouse_t *out) {
    struct glob { u32 page, size, count; u8 id; } g = { 0 }, stack[4];
    int sp = 0, nu = 0, ncand = 0;
    u32 usage[16], umin = 0, umax = 0; bool range = false;
    hid_mouse_t cand[8]; u32 bits[8];
    for (int i = 0; i < len;) {
        u8 pre = d[i++];
        if (pre == 0xFE) { if (i >= len) return false; i += 2 + d[i]; continue; }       /* long item: nothing in it is needed */
        int n = pre & 3; if (n == 3) n = 4;
        if (i + n > len) return false;
        u32 v = 0; for (int k = 0; k < n; k++) v |= (u32)d[i + k] << (8 * k);
        i += n;
        int type = (pre >> 2) & 3, tag = pre >> 4;
        if (type == 1) {                                                                 /* global */
            if (tag == 0) g.page = v; else if (tag == 7) g.size = v; else if (tag == 8) g.id = (u8)v; else if (tag == 9) g.count = v;
            else if (tag == 10) { if (sp >= ARRAY_LEN(stack)) return false; stack[sp++] = g; }
            else if (tag == 11) { if (!sp) return false; g = stack[--sp]; }
        } else if (type == 2) {                                                          /* local; a four byte usage carries its own page */
            u32 full = n == 4 ? v : (g.page << 16) | v;
            if (tag == 0) { if (nu < ARRAY_LEN(usage)) usage[nu++] = full; }
            else if (tag == 1) { umin = full; range = true; } else if (tag == 2) umax = full;
        } else if (type == 0) {                                                          /* main */
            if (tag == 8 && g.size && g.count) {                                         /* input */
                if ((u64)g.size * g.count > 4096) return false;
                int c = 0;
                while (c < ncand && cand[c].id != g.id) c++;
                if (c == ncand) {
                    if (ncand >= ARRAY_LEN(cand)) return false;
                    cand[c] = (hid_mouse_t){ .id = g.id }; bits[c] = g.id ? 8 : 0; ncand++;
                }
                for (u32 f = 0; f < g.count && f < 32 && !(v & 1); f++) {                /* bit 0: constant, i.e. padding */
                    u32 u = nu ? usage[MIN((int)f, nu - 1)] : range ? MIN(umin + f, umax) : 0, off = bits[c] + f * g.size;
                    bool rel = (v & 6) == 6;                                             /* a variable, relative */
                    if (u == 0x90001 && g.size == 1 && (v & 2) && !cand[c].nbtn) { cand[c].btn = (u16)off; cand[c].nbtn = (u8)MIN(g.count - f, 8u); }
                    else if (u == 0x10030 && rel && g.size <= 32 && !cand[c].xs) { cand[c].x = (u16)off; cand[c].xs = (u8)g.size; }
                    else if (u == 0x10031 && rel && g.size <= 32 && !cand[c].ys) { cand[c].y = (u16)off; cand[c].ys = (u8)g.size; }
                    else if (u == 0x10038 && rel && g.size <= 32 && !cand[c].ws) { cand[c].wheel = (u16)off; cand[c].ws = (u8)g.size; }
                }
                bits[c] += g.size * g.count;
                if (bits[c] > 0xFFFF) return false;
                cand[c].bits = (u16)bits[c];
            }
            nu = 0; range = false; umin = umax = 0;                                      /* local items end with every main item */
        }
    }
    for (int c = 0; c < ncand; c++) if (cand[c].xs && cand[c].ys) { *out = cand[c]; out->ok = true; return true; }
    return false;
}
/* one report as movement, buttons (bit 0 left, 1 right, 2 middle) and wheel; false when the report is another one or too short */
static inline bool hid_mouse_decode(const hid_mouse_t *m, const u8 *r, int len, int *dx, int *dy, int *btn, int *wheel) {
    if (!m->ok || len * 8 < m->bits || (m->id && r[0] != m->id)) return false;
    *dx = hid_field(r, m->x, m->xs, true); *dy = hid_field(r, m->y, m->ys, true);
    *btn = m->nbtn ? hid_field(r, m->btn, m->nbtn, false) & 7 : 0;
    *wheel = m->ws ? hid_field(r, m->wheel, m->ws, true) : 0;
    return true;
}
