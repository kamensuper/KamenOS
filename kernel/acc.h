/* KamenOS - accessories: what the Calculator, Mines, Image Viewer and System Monitor work out, kept apart from what they draw
   so that tools/apptest.c can run it on the host. calc.c and mines.c need nothing from the kernel but k.h. */
#pragma once
#include "k.h"

/* ---- calc.c: decimal numbers ---- */
typedef struct { i64 m; int e; } dec_t;          /* m * 10^e; m is zero or has exactly 16 digits */
dec_t dec_add(dec_t a, dec_t b);
dec_t dec_neg(dec_t a);
dec_t dec_mul(dec_t a, dec_t b);
dec_t dec_div(dec_t a, dec_t b);                 /* b must not be zero */
dec_t dec_sqrt(dec_t a);                         /* a must not be negative */
bool dec_parse(const char *s, dec_t *out);       /* "-12.5", "1,5", "3e-7"; false when s is not one number or is too large */
void dec_format(dec_t v, char *out);             /* at most CALC_DIGITS significant digits; out holds 32 bytes */

/* ---- calc.c: the calculator ---- */
#define CALC_DIGITS 12                           /* digits that can be typed and that are shown */
#define CALC_MAX_EXP 99                          /* results from 1e-99 to 9.99e99 */
enum { CALC_OK, CALC_DIV0, CALC_DOMAIN, CALC_OVERFLOW };
/* keys: '0'..'9' '.' '+' '-' '*' '/' '=' '%' and these */
enum { CK_NEG = 256, CK_SQRT, CK_SQR, CK_INV, CK_BACK, CK_CE, CK_CLEAR, CK_MC, CK_MR, CK_MADD, CK_MSUB };
typedef struct {
    dec_t acc, cur, last, mem;                   /* left operand; the number on the display; the right operand "=" repeats; the memory */
    int op, last_op, err;                        /* the operation waiting for its right operand; the one "=" repeats */
    bool fresh;                                  /* the display changed since the operation was chosen, so the next one uses it */
    char entry[20];                              /* the number as it is being typed; empty while a result is shown */
    char text[32], expr[72];
} calc_t;
void calc_init(calc_t *c);
void calc_key(calc_t *c, int key);
bool calc_paste(calc_t *c, const char *text);    /* false: text is not a number the calculator can hold */
const char *calc_text(calc_t *c);                /* the display: the number, or what went wrong */
const char *calc_expr(const calc_t *c);          /* the line above it: "12 + 7 =" */
bool calc_has_mem(const calc_t *c);
int calc_key_of(u16 key, u8 mods);               /* the calculator key a keyboard key stands for, 0 when it is none */

/* ---- mines.c ---- */
#define MINES_MAX_W 30
#define MINES_MAX_H 24
enum { MC_COUNT = 0x0F, MC_MINE = 0x10, MC_OPEN = 0x20, MC_FLAG = 0x40 };    /* MC_COUNT: mines around a cell that has none itself */
enum { MS_READY, MS_PLAYING, MS_WON, MS_LOST };
typedef struct {
    int w, h, mines, flags, opened, state;
    int boom;                                    /* the mine that was stepped on, -1 until then */
    u8 cell[MINES_MAX_W * MINES_MAX_H];
} mines_t;
void mines_new(mines_t *g, int w, int h, int mines);                  /* sizes and the mine count are clamped to what can be played */
bool mines_reveal(mines_t *g, int x, int y, u32 (*rnd)(void));        /* the mines are laid on the first move, never on or next to it */
bool mines_flag(mines_t *g, int x, int y);
bool mines_chord(mines_t *g, int x, int y);                           /* on an open number with that many flags around it: open the rest */
/* each returns whether the board changed */

/* ---- Image Viewer: zoom in thousandths, one axis at a time ---- */
static inline int view_fit_zoom(int iw, int ih, int vw, int vh) {     /* the whole picture visible, never enlarged */
    i64 z = MIN((i64)vw * 1000 / MAX(iw, 1), (i64)vh * 1000 / MAX(ih, 1));
    return (int)CLAMP(z, 1, 1000);
}
static inline int view_scaled(int n, int zoom) { i64 s = (i64)n * zoom / 1000; return (int)MAX(s, 1); }
static inline int view_place(int scaled, int view, int *pan) {        /* where the picture starts inside the view; keeps the pan in range */
    if (scaled <= view) { *pan = 0; return (view - scaled) / 2; }
    *pan = CLAMP(*pan, 0, scaled - view);
    return -*pan;
}
static inline int view_zoom_step(int zoom, int dir) {                 /* the next round zoom level above (dir > 0) or below */
    static const int steps[] = { 50, 100, 250, 333, 500, 667, 1000, 1500, 2000, 3000, 4000, 8000 };
    if (dir > 0) { for (int i = 0; i < ARRAY_LEN(steps); i++) if (steps[i] > zoom) return steps[i]; }
    else for (int i = ARRAY_LEN(steps) - 1; i >= 0; i--) if (steps[i] < zoom) return steps[i];
    return zoom;
}
static inline int view_anchor_pan(int at, int anchor, int zoom, int to) {    /* the pan at zoom `to` that keeps what is under `anchor` there; at: where the picture starts now */
    return (int)((i64)(anchor - at) * to / MAX(zoom, 1)) - anchor;
}

/* ---- System Monitor ---- */
static inline int busy_percent(u64 idle, u64 total) {                 /* share of a time span that was not spent halted */
    if (total >> 56) { idle >>= 8; total >>= 8; }                     /* keeps the multiplication below inside 64 bits */
    if (!total || idle >= total) return 0;
    return (int)(((total - idle) * 100 + total / 2) / total);
}
