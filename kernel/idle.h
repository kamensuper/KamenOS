/* KamenOS - idle: the arithmetic of sleeping until something is due, kept apart from the hardware so that tools/apptest.c can run it */
#pragma once
#include "k.h"

#define WAKE_NEVER UINT64_MAX                    /* a deadline that does not exist; deadlines are moments on the time_ms() clock */

/* ---- PIT channel 0 in mode 0 (one shot): it interrupts count + 1 input clocks after the count is written ---- */
#define PIT_HZ 1193182
#define PIT_MAX_COUNT 65535                      /* just under 55 ms: a longer sleep is taken in several steps */
static inline u32 pit_count(u64 us) {            /* the count that interrupts no earlier than `us` from now, or as late as the counter can */
    u64 n = us > 1000000 ? PIT_MAX_COUNT : (us * PIT_HZ + 999999) / 1000000;
    return (u32)CLAMP(n, 1, PIT_MAX_COUNT);      /* never 0: the counter takes that for 65536 */
}

/* ---- the panel clock: when it next shows something else. `epoch` is the wall-clock second that goes with now_ms ---- */
static inline u64 clock_next_ms(u64 now_ms, u64 epoch, bool seconds) {
    return (now_ms / 1000 + (seconds ? 1 : 60 - epoch % 60)) * 1000;
}

/* ---- do a device's interrupts arrive? Input that had to be found by polling says they may not; devices: 0 keyboard, 1 pointer ---- */
#define IRQ_MISS_LIMIT 8                         /* this many finds in a row without one interrupt in between: stop relying on them */
typedef struct { u8 missed[2]; } irq_health_t;
static inline void irq_health_irq(irq_health_t *h, int dev) { h->missed[dev] = 0; }
static inline void irq_health_polled(irq_health_t *h, int dev) { if (h->missed[dev] < IRQ_MISS_LIMIT) h->missed[dev]++; }
static inline bool irq_health_ok(const irq_health_t *h) { return h->missed[0] < IRQ_MISS_LIMIT && h->missed[1] < IRQ_MISS_LIMIT; }

/* ---- what a timer tick changed in a window: the smallest rectangle that holds every pixel in which two pictures of w by h differ.
   A blinking caret is a few pixels, and drawing the whole window to the screen for it twice a second is what an open editor costs ---- */
static inline bool px_row_same(const u32 *a, const u32 *b, int w) {      /* two pixels at a time: this runs over the whole window on every tick */
    int i = 0;
    for (; i + 2 <= w; i += 2) { u64 p, q; __builtin_memcpy(&p, a + i, 8); __builtin_memcpy(&q, b + i, 8); if (p != q) return false; }
    return i == w || a[i] == b[i];
}
static inline bool px_diff(const u32 *a, const u32 *b, int w, int h, int *x, int *y, int *dw, int *dh) {
    int y0 = 0, y1 = h - 1, x0 = w, x1 = -1;
    while (y0 < h && px_row_same(a + (size_t)y0 * w, b + (size_t)y0 * w, w)) y0++;
    if (y0 >= h) return false;
    while (px_row_same(a + (size_t)y1 * w, b + (size_t)y1 * w, w)) y1--;          /* stops at y0 at the latest: that row differs */
    for (int r = y0; r <= y1; r++) {
        const u32 *p = a + (size_t)r * w, *q = b + (size_t)r * w;
        for (int c = 0; c < x0; c++) if (p[c] != q[c]) { x0 = c; break; }
        for (int c = w - 1; c > x1; c--) if (p[c] != q[c]) { x1 = c; break; }
    }
    *x = x0; *y = y0; *dw = x1 - x0 + 1; *dh = y1 - y0 + 1;
    return true;
}

/* ---- a blinking text caret: lit for BLINK_MS from the moment t0 at which it was last moved, then hidden for as long, and so on ---- */
#define BLINK_MS 500
static inline bool caret_lit(u64 now_ms, u64 t0) { return now_ms < t0 || (now_ms - t0) / BLINK_MS % 2 == 0; }
static inline u64 caret_next_ms(u64 now_ms, u64 t0) { return now_ms < t0 ? t0 + BLINK_MS : t0 + ((now_ms - t0) / BLINK_MS + 1) * BLINK_MS; }   /* when it next changes */

