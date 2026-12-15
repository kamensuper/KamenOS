/* KamenOS - Mines engine: the board and its rules. Nothing here draws or keeps time. */
#include "acc.h"

static int around(const mines_t *g, int i, int out[8]) {
    int x = i % g->w, y = i / g->w, n = 0;
    for (int dy = -1; dy <= 1; dy++) for (int dx = -1; dx <= 1; dx++)
        if ((dx || dy) && x + dx >= 0 && x + dx < g->w && y + dy >= 0 && y + dy < g->h) out[n++] = (y + dy) * g->w + x + dx;
    return n;
}
static bool inside(const mines_t *g, int x, int y) { return x >= 0 && y >= 0 && x < g->w && y < g->h; }

void mines_new(mines_t *g, int w, int h, int mines) {
    memset(g, 0, sizeof *g);
    g->w = CLAMP(w, 4, MINES_MAX_W); g->h = CLAMP(h, 4, MINES_MAX_H);
    g->mines = CLAMP(mines, 1, g->w * g->h - 9);                   /* leaves room for a first move with no mine on it or beside it */
    g->boom = -1;
}
static void place(mines_t *g, int sx, int sy, u32 (*rnd)(void)) {
    u16 pool[MINES_MAX_W * MINES_MAX_H]; int n = 0, nb[8];
    for (int i = 0; i < g->w * g->h; i++) {
        int dx = i % g->w - sx, dy = i / g->w - sy;
        if (dx < -1 || dx > 1 || dy < -1 || dy > 1) pool[n++] = (u16)i;
    }
    for (int k = 0; k < g->mines; k++) {                           /* the first `mines` entries of a shuffle */
        int j = k + (int)(rnd() % (u32)(n - k)); u16 t = pool[k];
        pool[k] = pool[j]; pool[j] = t;
        g->cell[pool[k]] |= MC_MINE;
    }
    for (int i = 0; i < g->w * g->h; i++) {
        int c = 0;
        if (g->cell[i] & MC_MINE) continue;
        for (int k = around(g, i, nb) - 1; k >= 0; k--) c += (g->cell[nb[k]] & MC_MINE) != 0;
        g->cell[i] |= (u8)c;
    }
}
static void reveal(mines_t *g, int start) {                        /* a cell and, through cells with no mine around them, the whole empty area */
    u16 todo[MINES_MAX_W * MINES_MAX_H]; int n = 0, nb[8];
    g->cell[start] |= MC_OPEN; g->opened++; todo[n++] = (u16)start;
    while (n) {
        int i = todo[--n];
        if (g->cell[i] & MC_COUNT) continue;
        for (int k = around(g, i, nb) - 1; k >= 0; k--)
            if (!(g->cell[nb[k]] & (MC_OPEN | MC_FLAG))) { g->cell[nb[k]] |= MC_OPEN; g->opened++; todo[n++] = (u16)nb[k]; }
    }
}
static void step_on(mines_t *g, int i) {                           /* i is closed and not flagged */
    int cells = g->w * g->h;
    if (g->cell[i] & MC_MINE) {
        g->state = MS_LOST; g->boom = i;
        for (int k = 0; k < cells; k++) if ((g->cell[k] & (MC_MINE | MC_FLAG)) == MC_MINE) g->cell[k] |= MC_OPEN;     /* show where the others were */
        return;
    }
    reveal(g, i);
    if (g->opened < cells - g->mines) return;
    g->state = MS_WON; g->flags = g->mines;                        /* every cell still closed is a mine: mark them all */
    for (int k = 0; k < cells; k++) if (g->cell[k] & MC_MINE) g->cell[k] |= MC_FLAG;
}
bool mines_reveal(mines_t *g, int x, int y, u32 (*rnd)(void)) {
    int i = y * g->w + x;
    if (g->state > MS_PLAYING || !inside(g, x, y) || (g->cell[i] & (MC_OPEN | MC_FLAG))) return false;
    if (g->state == MS_READY) { place(g, x, y, rnd); g->state = MS_PLAYING; }
    step_on(g, i);
    return true;
}
bool mines_flag(mines_t *g, int x, int y) {
    int i = y * g->w + x;
    if (g->state > MS_PLAYING || !inside(g, x, y) || (g->cell[i] & MC_OPEN)) return false;
    g->cell[i] ^= MC_FLAG; g->flags += (g->cell[i] & MC_FLAG) ? 1 : -1;
    return true;
}
bool mines_chord(mines_t *g, int x, int y) {
    int i = y * g->w + x, nb[8], n, flags = 0; bool changed = false;
    if (g->state != MS_PLAYING || !inside(g, x, y) || !(g->cell[i] & MC_OPEN) || !(g->cell[i] & MC_COUNT)) return false;
    n = around(g, i, nb);
    for (int k = 0; k < n; k++) flags += (g->cell[nb[k]] & MC_FLAG) != 0;
    if (flags != (g->cell[i] & MC_COUNT)) return false;
    for (int k = 0; k < n && g->state == MS_PLAYING; k++)
        if (!(g->cell[nb[k]] & (MC_OPEN | MC_FLAG))) { step_on(g, nb[k]); changed = true; }
    return changed;
}
