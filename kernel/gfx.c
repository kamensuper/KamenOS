/* KamenOS - 2D graphics implementation */
#include "gfx.h"
#include <limine.h>

surf_t screen;
static u8 *fb_mem; static int fb_pitch, fb_bpp, fb_rs, fb_gs, fb_bs, fb_rm, fb_gm, fb_bm; static bool fb_direct;
static int flt_bright = 100, flt_night, flt_gray; static u8 flt_r[256], flt_g[256], flt_b[256]; static bool flt_on;

rect_t rect_isect(rect_t a, rect_t b) {
    int x0 = MAX(a.x, b.x), y0 = MAX(a.y, b.y), x1 = MIN(a.x + a.w, b.x + b.w), y1 = MIN(a.y + a.h, b.y + b.h);
    return x1 > x0 && y1 > y0 ? R(x0, y0, x1 - x0, y1 - y0) : R(0, 0, 0, 0);
}
rect_t rect_union(rect_t a, rect_t b) {
    if (rect_empty(a)) return b;
    if (rect_empty(b)) return a;
    int x0 = MIN(a.x, b.x), y0 = MIN(a.y, b.y), x1 = MAX(a.x + a.w, b.x + b.w), y1 = MAX(a.y + a.h, b.y + b.h);
    return R(x0, y0, x1 - x0, y1 - y0);
}
static inline u32 blend(u32 d, u32 s, u32 a) {                 /* a = 0..255 */
    u32 rb = ((s & 0xFF00FF) * a + (d & 0xFF00FF) * (255 - a) + 0x800080); rb = ((rb + ((rb >> 8) & 0xFF00FF)) >> 8) & 0xFF00FF;
    u32 g = ((s & 0x00FF00) * a + (d & 0x00FF00) * (255 - a) + 0x008000); g = ((g + ((g >> 8) & 0x00FF00)) >> 8) & 0x00FF00;
    return 0xFF000000u | rb | g;
}
u32 col_mix(u32 a, u32 b, int t) { return blend(a, b, (u32)CLAMP(t, 0, 255)); }
u32 col_light(u32 c, int amt) { return amt >= 0 ? blend(c, 0xFFFFFF, (u32)MIN(amt, 255)) : blend(c, 0, (u32)MIN(-amt, 255)); }
int col_luma(u32 c) { return (int)(((c >> 16) & 255) * 77 + ((c >> 8) & 255) * 150 + (c & 255) * 29) >> 8; }
u32 col_hsv(int h, int s, int v) {
    h = ((h % 360) + 360) % 360;
    int region = h / 60, rem = (h % 60) * 255 / 60;
    int p = v * (255 - s) / 255, q = v * (255 - s * rem / 255) / 255, t = v * (255 - s * (255 - rem) / 255) / 255;
    switch (region) {
    case 0: return RGB(v, t, p); case 1: return RGB(q, v, p); case 2: return RGB(p, v, t);
    case 3: return RGB(p, q, v); case 4: return RGB(t, p, v); default: return RGB(v, p, q);
    }
}
void col_to_hsv(u32 c, int *h, int *s, int *v) {
    int r = (c >> 16) & 255, g = (c >> 8) & 255, b = c & 255, mx = MAX(r, MAX(g, b)), mn = MIN(r, MIN(g, b)), d = mx - mn;
    *v = mx; *s = mx ? d * 255 / mx : 0;
    if (!d) *h = 0;
    else if (mx == r) *h = ((g - b) * 60 / d + 360) % 360;
    else if (mx == g) *h = (b - r) * 60 / d + 120;
    else *h = (r - g) * 60 / d + 240;
}
static u32 isqrt(u32 v) { u32 r = 0, b = 1u << 30; while (b > v) b >>= 2; while (b) { if (v >= r + b) { v -= r + b; r = (r >> 1) + b; } else r >>= 1; b >>= 2; } return r; }

/* ---- surfaces ---- */
surf_t *surf_new(int w, int h) {
    w = MAX(w, 1); h = MAX(h, 1);
    surf_t *s = kmalloc_try(sizeof *s + (size_t)w * h * 4);
    if (!s) return NULL;
    s->px = (u32 *)(s + 1); s->w = w; s->h = h; s->clip = R(0, 0, w, h);
    return s;
}
void surf_free(surf_t *s) { kfree(s); }
void surf_clip(surf_t *s, rect_t r) { s->clip = rect_isect(r, R(0, 0, s->w, s->h)); }
void surf_unclip(surf_t *s) { s->clip = R(0, 0, s->w, s->h); }

/* ---- framebuffer ---- */
static void build_filters(void) {
    flt_on = flt_bright < 100 || flt_night > 0;
    for (int i = 0; i < 256; i++) {
        int v = i * flt_bright / 100;
        flt_r[i] = (u8)v; flt_g[i] = (u8)(v * (100 - flt_night * 22 / 100) / 100); flt_b[i] = (u8)(v * (100 - flt_night * 55 / 100) / 100);
    }
}
void gfx_set_filters(int brightness, int night, int gray) {
    flt_bright = CLAMP(brightness, 20, 100); flt_night = CLAMP(night, 0, 100); flt_gray = gray;
    build_filters();
}
void gfx_init(struct limine_framebuffer *fb) {
    fb_mem = fb->address; fb_pitch = (int)fb->pitch; fb_bpp = fb->bpp;
    fb_rs = fb->red_mask_shift; fb_gs = fb->green_mask_shift; fb_bs = fb->blue_mask_shift;
    fb_rm = fb->red_mask_size; fb_gm = fb->green_mask_size; fb_bm = fb->blue_mask_size;
    fb_direct = fb_bpp == 32 && fb_rs == 16 && fb_gs == 8 && fb_bs == 0 && fb_rm == 8 && fb_gm == 8 && fb_bm == 8;
    screen.w = (int)fb->width; screen.h = (int)fb->height;
    screen.px = kmalloc((size_t)screen.w * screen.h * 4);
    screen.clip = R(0, 0, screen.w, screen.h);
    memset32(screen.px, 0xFF000000, (size_t)screen.w * screen.h);
    build_filters();
}
void gfx_present(rect_t r) {
    r = rect_isect(r, R(0, 0, screen.w, screen.h));
    if (rect_empty(r) || !fb_mem) return;
    bool plain = fb_direct && !flt_on && !flt_gray;
    int bytes = fb_bpp / 8;
    for (int y = r.y; y < r.y + r.h; y++) {
        u32 *src = screen.px + (size_t)y * screen.w + r.x;
        u8 *dst = fb_mem + (size_t)y * fb_pitch + (size_t)r.x * bytes;
        if (plain) { memcpy(dst, src, (size_t)r.w * 4); continue; }
        for (int x = 0; x < r.w; x++) {
            u32 c = src[x]; u32 rr = (c >> 16) & 255, gg = (c >> 8) & 255, bb = c & 255;
            if (flt_gray) rr = gg = bb = (rr * 77 + gg * 150 + bb * 29) >> 8;
            if (flt_on) { rr = flt_r[rr]; gg = flt_g[gg]; bb = flt_b[bb]; }
            u32 v = ((rr >> (8 - fb_rm)) << fb_rs) | ((gg >> (8 - fb_gm)) << fb_gs) | ((bb >> (8 - fb_bm)) << fb_bs);
            if (bytes == 4) *(u32 *)(dst + x * 4) = v;
            else if (bytes == 3) { dst[x * 3] = (u8)v; dst[x * 3 + 1] = (u8)(v >> 8); dst[x * 3 + 2] = (u8)(v >> 16); }
            else *(u16 *)(dst + x * 2) = (u16)v;
        }
    }
}

/* ---- primitives ---- */
void gfx_fill(surf_t *s, rect_t r, u32 c) {
    r = rect_isect(r, s->clip);
    for (int y = r.y; y < r.y + r.h; y++) memset32(s->px + (size_t)y * s->w + r.x, c | 0xFF000000u, (size_t)r.w);
}
void gfx_fill_a(surf_t *s, rect_t r, u32 c, int alpha) {
    if (alpha >= 255) { gfx_fill(s, r, c); return; }
    if (alpha <= 0) return;
    r = rect_isect(r, s->clip);
    for (int y = r.y; y < r.y + r.h; y++) { u32 *p = s->px + (size_t)y * s->w + r.x; for (int x = 0; x < r.w; x++) p[x] = blend(p[x], c, (u32)alpha); }
}
void gfx_vgrad(surf_t *s, rect_t r, u32 top, u32 bot) {
    if (top == bot) { gfx_fill(s, r, top); return; }
    rect_t c = rect_isect(r, s->clip);
    for (int y = c.y; y < c.y + c.h; y++) memset32(s->px + (size_t)y * s->w + c.x, blend(top, bot, (u32)((y - r.y) * 255 / MAX(r.h - 1, 1))), (size_t)c.w);
}
void gfx_hgrad(surf_t *s, rect_t r, u32 left, u32 right) {
    rect_t c = rect_isect(r, s->clip);
    if (rect_empty(c)) return;
    for (int x = c.x; x < c.x + c.w; x++) {
        u32 v = blend(left, right, (u32)((x - r.x) * 255 / MAX(r.w - 1, 1)));
        u32 *p = s->px + (size_t)c.y * s->w + x;
        for (int y = 0; y < c.h; y++, p += s->w) *p = v;
    }
}
void gfx_frame(surf_t *s, rect_t r, u32 c) {
    gfx_fill(s, R(r.x, r.y, r.w, 1), c); gfx_fill(s, R(r.x, r.y + r.h - 1, r.w, 1), c);
    gfx_fill(s, R(r.x, r.y + 1, 1, r.h - 2), c); gfx_fill(s, R(r.x + r.w - 1, r.y + 1, 1, r.h - 2), c);
}
void gfx_bevel(surf_t *s, rect_t r, u32 light, u32 dark) {
    gfx_fill(s, R(r.x, r.y, r.w, 1), light); gfx_fill(s, R(r.x, r.y + 1, 1, r.h - 1), light);
    gfx_fill(s, R(r.x + 1, r.y + r.h - 1, r.w - 1, 1), dark); gfx_fill(s, R(r.x + r.w - 1, r.y + 1, 1, r.h - 1), dark);
}
static inline void plot(surf_t *s, int x, int y, u32 c, int a) {
    if (!rect_has(s->clip, x, y)) return;
    u32 *p = s->px + (size_t)y * s->w + x;
    *p = a >= 255 ? (c | 0xFF000000u) : blend(*p, c, (u32)a);
}
void gfx_line(surf_t *s, int x0, int y0, int x1, int y1, u32 c) {
    int dx = x1 > x0 ? x1 - x0 : x0 - x1, dy = y1 > y0 ? y1 - y0 : y0 - y1, sx = x0 < x1 ? 1 : -1, sy = y0 < y1 ? 1 : -1, err = dx - dy;
    for (int guard = 0; guard < 8192; guard++) {
        plot(s, x0, y0, c, 255);
        if (x0 == x1 && y0 == y1) break;
        int e2 = err * 2;
        if (e2 > -dy) { err -= dy; x0 += sx; }
        if (e2 < dx) { err += dx; y0 += sy; }
    }
}
/* coverage (0..255) of pixel (x,y) inside a w*h rounded rectangle of radius r */
static int rr_cov(int x, int y, int w, int h, int r) {
    int cx, cy;
    if (x < r) cx = r - x; else if (x >= w - r) cx = x - (w - r) + 1; else return 255;
    if (y < r) cy = r - y; else if (y >= h - r) cy = y - (h - r) + 1; else return 255;
    int dx = cx * 16 - 8, dy = cy * 16 - 8;
    int d = (int)isqrt((u32)(dx * dx + dy * dy));
    return CLAMP((r * 16 + 8 - d) * 255 / 16, 0, 255);
}
void gfx_rrect_a(surf_t *s, rect_t r, int radius, u32 c, int alpha) {
    radius = CLAMP(radius, 0, MIN(r.w, r.h) / 2);
    rect_t cl = rect_isect(r, s->clip);
    for (int y = cl.y; y < cl.y + cl.h; y++) {
        int ry = y - r.y; bool corner_row = ry < radius || ry >= r.h - radius;
        u32 *p = s->px + (size_t)y * s->w;
        for (int x = cl.x; x < cl.x + cl.w; x++) {
            int a = alpha;
            if (corner_row) { int rx = x - r.x; if (rx < radius || rx >= r.w - radius) a = rr_cov(rx, ry, r.w, r.h, radius) * alpha / 255; }
            if (a >= 255) p[x] = c | 0xFF000000u; else if (a > 0) p[x] = blend(p[x], c, (u32)a);
        }
    }
}
void gfx_rrect(surf_t *s, rect_t r, int radius, u32 top, u32 bot) {
    radius = CLAMP(radius, 0, MIN(r.w, r.h) / 2);
    rect_t cl = rect_isect(r, s->clip);
    for (int y = cl.y; y < cl.y + cl.h; y++) {
        int ry = y - r.y; bool corner_row = ry < radius || ry >= r.h - radius;
        u32 c = top == bot ? (top | 0xFF000000u) : blend(top, bot, (u32)(ry * 255 / MAX(r.h - 1, 1)));
        u32 *p = s->px + (size_t)y * s->w;
        if (!corner_row) { memset32(p + cl.x, c, (size_t)cl.w); continue; }
        for (int x = cl.x; x < cl.x + cl.w; x++) {
            int rx = x - r.x, a = (rx < radius || rx >= r.w - radius) ? rr_cov(rx, ry, r.w, r.h, radius) : 255;
            if (a >= 255) p[x] = c; else if (a > 0) p[x] = blend(p[x], c, (u32)a);
        }
    }
}
void gfx_rframe(surf_t *s, rect_t r, int radius, u32 c) {
    radius = CLAMP(radius, 0, MIN(r.w, r.h) / 2);
    if (radius <= 1) { gfx_frame(s, r, c); return; }
    rect_t cl = rect_isect(r, s->clip);
    int ir = MAX(radius - 1, 0);
    for (int y = cl.y; y < cl.y + cl.h; y++) {
        int ry = y - r.y; bool edge_row = ry < radius || ry >= r.h - radius;
        u32 *p = s->px + (size_t)y * s->w;
        if (!edge_row) { plot(s, r.x, y, c, 255); plot(s, r.x + r.w - 1, y, c, 255); continue; }
        for (int x = cl.x; x < cl.x + cl.w; x++) {
            int rx = x - r.x;
            int outer = rr_cov(rx, ry, r.w, r.h, radius), inner = 0;
            if (rx >= 1 && ry >= 1 && rx < r.w - 1 && ry < r.h - 1) inner = rr_cov(rx - 1, ry - 1, r.w - 2, r.h - 2, ir);
            int a = outer - inner;
            if (a > 0) p[x] = blend(p[x], c, (u32)MIN(a, 255));
        }
    }
}
void gfx_shadow(surf_t *s, rect_t r, int size, int strength) {
    if (size <= 0 || strength <= 0) return;
    rect_t o = R(r.x - size, r.y - size / 2, r.w + size * 2, r.h + size + size / 2);
    rect_t cl = rect_isect(o, s->clip);
    for (int y = cl.y; y < cl.y + cl.h; y++) {
        u32 *p = s->px + (size_t)y * s->w;
        int dy = y < r.y + size / 2 ? r.y + size / 2 - y : y >= r.y + r.h ? y - (r.y + r.h) + 1 : 0;
        for (int x = cl.x; x < cl.x + cl.w; x++) {
            if (x >= r.x && x < r.x + r.w && y >= r.y && y < r.y + r.h) { x = r.x + r.w - 1; continue; }
            int dx = x < r.x ? r.x - x : x >= r.x + r.w ? x - (r.x + r.w) + 1 : 0;
            int d = dx && dy ? (int)isqrt((u32)(dx * dx + dy * dy)) : dx + dy;
            if (d >= size) continue;
            int t = size - d; int a = strength * t * t / (size * size);
            if (a > 0) p[x] = blend(p[x], 0, (u32)MIN(a, 255));
        }
    }
}
void gfx_blit(surf_t *d, int dx, int dy, surf_t *src, rect_t sr) {
    rect_t s2 = rect_isect(sr, R(0, 0, src->w, src->h));
    dx += s2.x - sr.x; dy += s2.y - sr.y;
    rect_t dr = rect_isect(R(dx, dy, s2.w, s2.h), d->clip);
    if (rect_empty(dr)) return;
    int sx = s2.x + dr.x - dx, sy = s2.y + dr.y - dy;
    for (int y = 0; y < dr.h; y++) memcpy(d->px + (size_t)(dr.y + y) * d->w + dr.x, src->px + (size_t)(sy + y) * src->w + sx, (size_t)dr.w * 4);
}
void gfx_blit_a(surf_t *d, int dx, int dy, surf_t *src, rect_t sr, int alpha) {
    rect_t s2 = rect_isect(sr, R(0, 0, src->w, src->h));
    dx += s2.x - sr.x; dy += s2.y - sr.y;
    rect_t dr = rect_isect(R(dx, dy, s2.w, s2.h), d->clip);
    if (rect_empty(dr)) return;
    int sx = s2.x + dr.x - dx, sy = s2.y + dr.y - dy;
    for (int y = 0; y < dr.h; y++) {
        u32 *dp = d->px + (size_t)(dr.y + y) * d->w + dr.x, *sp = src->px + (size_t)(sy + y) * src->w + sx;
        for (int x = 0; x < dr.w; x++) {
            u32 a = (sp[x] >> 24) * (u32)alpha / 255;
            if (a >= 255) dp[x] = sp[x]; else if (a) dp[x] = blend(dp[x], sp[x], a);
        }
    }
}
void gfx_scale(surf_t *d, rect_t dr, surf_t *src, rect_t sr) {
    rect_t cl = rect_isect(dr, d->clip);
    if (rect_empty(cl) || sr.w <= 0 || sr.h <= 0) return;
    i64 fx = ((i64)sr.w << 16) / dr.w, fy = ((i64)sr.h << 16) / dr.h;
    for (int y = cl.y; y < cl.y + cl.h; y++) {
        i64 v = (y - dr.y) * fy + fy / 2 - 32768; if (v < 0) v = 0;
        int y0 = sr.y + (int)(v >> 16), y1 = MIN(y0 + 1, sr.y + sr.h - 1); u32 wy = (u32)(v >> 8) & 255;
        u32 *r0 = src->px + (size_t)y0 * src->w, *r1 = src->px + (size_t)y1 * src->w, *dp = d->px + (size_t)y * d->w;
        for (int x = cl.x; x < cl.x + cl.w; x++) {
            i64 u = (x - dr.x) * fx + fx / 2 - 32768; if (u < 0) u = 0;
            int x0 = sr.x + (int)(u >> 16), x1 = MIN(x0 + 1, sr.x + sr.w - 1); u32 wx = (u32)(u >> 8) & 255;
            dp[x] = blend(blend(r0[x0], r0[x1], wx), blend(r1[x0], r1[x1], wx), wy);
        }
    }
}

/* ---- icons: 64x64 RGBA masters, area-averaged to the requested size and cached ---- */
extern const u8 icons_bin[];
static struct { int icon, size; surf_t *s; } icache[160]; static int icache_n;
static surf_t *icon_get(int icon, int size) {
    for (int i = 0; i < icache_n; i++) if (icache[i].icon == icon && icache[i].size == size) return icache[i].s;
    u32 n = *(const u32 *)(icons_bin + 4), N = *(const u32 *)(icons_bin + 8);
    if ((u32)icon >= n) icon = IC_FILE;
    const u8 *src = icons_bin + 12 + (size_t)icon * N * N * 4;
    surf_t *s = surf_new(size, size);
    if (!s) return NULL;
    for (int y = 0; y < size; y++) for (int x = 0; x < size; x++) {
        int x0 = x * (int)N / size, x1 = MAX((x + 1) * (int)N / size, x0 + 1), y0 = y * (int)N / size, y1 = MAX((y + 1) * (int)N / size, y0 + 1);
        u32 r = 0, g = 0, b = 0, a = 0, cnt = 0;
        if (size > (int)N) { x1 = x0 + 1; y1 = y0 + 1; }
        for (int yy = y0; yy < y1; yy++) for (int xx = x0; xx < x1; xx++) {
            const u8 *p = src + ((size_t)yy * N + xx) * 4;
            r += p[0] * p[3]; g += p[1] * p[3]; b += p[2] * p[3]; a += p[3]; cnt++;
        }
        s->px[y * size + x] = a ? ((a / cnt) << 24) | ((r / a) << 16) | ((g / a) << 8) | (b / a) : 0;
    }
    if (icache_n == ARRAY_LEN(icache)) { surf_free(icache[0].s); memmove(icache, icache + 1, sizeof icache - sizeof icache[0]); icache_n--; }
    icache[icache_n].icon = icon; icache[icache_n].size = size; icache[icache_n++].s = s;
    return s;
}
void gfx_icon_dim(surf_t *s, int x, int y, int size, int icon, int alpha) { surf_t *i = icon_get(icon, size); if (i) gfx_blit_a(s, x, y, i, R(0, 0, size, size), alpha); }
void gfx_icon(surf_t *s, int x, int y, int size, int icon) { gfx_icon_dim(s, x, y, size, icon, 255); }

/* ---- cursors ---- */
static const char *cur_art[CUR_COUNT][20] = {
    { "X", "XX", "X.X", "X..X", "X...X", "X....X", "X.....X", "X......X", "X.......X", "X........X", "X.....XXXXX", "X..X..X", "X.X X..X", "XX  X..X", "X    X..X", "     X..X", "      XX", 0 },
    { "XXX XXX", "X..X..X", "XXX.XXX", "  X.X", "  X.X", "  X.X", "  X.X", "  X.X", "  X.X", "  X.X", "  X.X", "  X.X", "  X.X", "XXX.XXX", "X..X..X", "XXX XXX", 0 },
    { "    XX      XX", "   X.X      X.X", "  X..X      X..X", " X...XXXXXXXX...X", "X................X", " X...XXXXXXXX...X", "  X..X      X..X", "   X.X      X.X", "    XX      XX", 0 },
    { "    X", "   X.X", "  X...X", " X.....X", "XXXX.XXXX", "   X.X", "   X.X", "   X.X", "   X.X", "   X.X", "   X.X", "XXXX.XXXX", " X.....X", "  X...X", "   X.X", "    X", 0 },
    { "XXXXXXX", "X.....X", "X....X", "X...X", "X....X", "X.X...X", "XX X...X   XX", "    X...X X.X", "     X...X..X", "      X.....X", "       X....X", "      X.....X", "     XXXXXXXX", 0 },
    { "      XXXXXXX", "      X.....X", "       X....X", "        X...X", "       X....X", "      X...X.X", "XX   X...X XX", "X.X X...X", "X..X...X", "X.....X", "X....X", "X.....X", "XXXXXXXX", 0 },
    { "        X", "       X.X", "      X...X", "     XXX.XXX", "   X   X.X   X", "  XX   X.X   XX", " X.XXXXX.XXXXX.X", "X...............X", " X.XXXXX.XXXXX.X", "  XX   X.X   XX", "   X   X.X   X", "     XXX.XXX", "      X...X", "       X.X", "        X", 0 },
    { "     XX", "    X..X", "    X..X", "    X..X", "    X..XXX", "    X..X..XXX", "XXX X..X..X..XX", "X..XX..X..X..X.X", "X...X........X.X", " X..X..........X", " X.............X", "  X............X", "  X...........X", "   X..........X", "   X.........X", "    XXXXXXXXXX", 0 } };
static const u8 cur_hot[CUR_COUNT][2] = { { 0, 0 }, { 3, 8 }, { 9, 4 }, { 4, 8 }, { 6, 6 }, { 6, 6 }, { 8, 7 }, { 5, 0 } };
void gfx_cursor_box(int type, int scale, int *hx, int *hy, int *w, int *h) {
    int rows = 0, cols = 0;
    for (; cur_art[type][rows]; rows++) cols = MAX(cols, (int)strlen(cur_art[type][rows]));
    *hx = cur_hot[type][0] * scale; *hy = cur_hot[type][1] * scale; *w = cols * scale; *h = rows * scale;
}
void gfx_cursor(surf_t *s, int x, int y, int type, int scale, bool dark) {
    u32 edge = dark ? 0xFFFFFFFF : 0xFF000000, body = dark ? 0xFF1C1C1C : 0xFFFFFFFF;
    x -= cur_hot[type][0] * scale; y -= cur_hot[type][1] * scale;
    for (int r = 0; cur_art[type][r]; r++) for (int c = 0; cur_art[type][r][c]; c++) {
        char ch = cur_art[type][r][c];
        if (ch != ' ') gfx_fill(s, R(x + c * scale, y + r * scale, scale, scale), ch == 'X' ? edge : body);
    }
}
void gfx_check(surf_t *s, int x, int y, int size, u32 c) {
    int a = size / 4, m = size * 2 / 5;
    for (int t = 0; t < MAX(2, size / 6); t++) { gfx_line(s, x + a - 1, y + size / 2 + t, x + m, y + size - a + t - 1, c); gfx_line(s, x + m, y + size - a + t - 1, x + size - a + 1, y + a + t - 1, c); }
}
void gfx_arrow(surf_t *s, int cx, int cy, int size, int dir, u32 c) {
    for (int i = 0; i < size; i++) {
        int half = i;
        switch (dir) {
        case 0: gfx_fill(s, R(cx - half, cy - size / 2 + i, half * 2 + 1, 1), c); break;
        case 2: gfx_fill(s, R(cx - half, cy + size / 2 - i, half * 2 + 1, 1), c); break;
        case 3: gfx_fill(s, R(cx - size / 2 + i, cy - half, 1, half * 2 + 1), c); break;
        default: gfx_fill(s, R(cx + size / 2 - i, cy - half, 1, half * 2 + 1), c); break;
        }
    }
}

/* ---- fonts: pre-rendered 8-bit coverage atlases (Latin-1, Cyrillic, symbols) ---- */
#define NGLYPH 361
struct font { u8 face, bold, size, h, asc; const u8 *widths; const u8 *offs; const u8 *data; };
extern const u8 fonts_bin[];
static struct font fonts[80]; static int nfonts;
static const u16 extra_cp[] = { 0x2013, 0x2014, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2026, 0x2190, 0x2191, 0x2192, 0x2193, 0x25B2, 0x25B6, 0x25BC, 0x25C0,
    0x2713, 0x2715, 0x2302, 0x2605, 0x263A, 0x2500, 0x2502, 0x250C, 0x2510, 0x2514, 0x2518, 0x251C, 0x2524, 0x252C, 0x2534, 0x253C,
    0x2588, 0x2591, 0x2592, 0x2593, 0x20AC, 0x25CF, 0x25CB, 0x2261, 0x221A };
_Static_assert(320 + ARRAY_LEN(extra_cp) == NGLYPH, "the glyph table and tools/mkfont.py disagree");
static void fonts_load(void) {
    const u8 *p = fonts_bin + 8; u32 n = *(const u32 *)(fonts_bin + 4);
    for (u32 i = 0; i < n && nfonts < ARRAY_LEN(fonts); i++) {
        struct font *f = &fonts[nfonts++];
        f->face = p[0]; f->bold = p[1]; f->size = p[2]; f->h = p[3]; f->asc = p[4];
        f->widths = p + 8; f->offs = p + 8 + NGLYPH;
        u32 len; memcpy(&len, p + 8 + NGLYPH + NGLYPH * 4, 4);
        f->data = p + 8 + NGLYPH + NGLYPH * 4 + 4;
        p = f->data + len;
    }
}
font_t *font_get(int face, bool bold, int size) {
    if (!nfonts) fonts_load();
    struct font *best = &fonts[0]; int bd = 1 << 30;
    for (int i = 0; i < nfonts; i++) {
        int d = (fonts[i].face != face) * 10000 + (fonts[i].bold != bold) * 1000 + (fonts[i].size > size ? (fonts[i].size - size) * 3 : size - fonts[i].size);
        if (d < bd) { bd = d; best = &fonts[i]; }
    }
    return best;
}
int font_h(font_t *f) { return f->h; }
int font_asc(font_t *f) { return f->asc; }
static int glyph_idx(int cp) {
    if (cp >= 32 && cp < 256) return cp - 32;
    if (cp >= 0x400 && cp < 0x460) return 224 + cp - 0x400;
    for (int i = 0; i < ARRAY_LEN(extra_cp); i++) if (extra_cp[i] == cp) return 320 + i;
    return cp == '\t' ? 0 : '?' - 32;
}
int font_slots(void) { return NGLYPH; }
int font_codepoint(int index) {
    if (index<=0 || index>NGLYPH) return 0;
    int i=index-1;
    /* mkfont.py intentionally stores blanks for C1 and DEL. */
    if (i<224) return i>=95 && i<128 ? 0 : i+32;
    if (i<320) return 0x400+i-224;
    return extra_cp[i-320];
}
int font_index(int codepoint) {
    int index=1+glyph_idx(codepoint);
    return codepoint>0 && font_codepoint(index)==codepoint ? index : 0;
}
void font_attributes(font_t *f,int *face,int *weight,int *pixels) {
    *face=f->face; *weight=f->bold?700:400; *pixels=f->size;
}
const u8 *font_raster(font_t *f,int index,int *width) {
    if (!font_codepoint(index)) return NULL;
    int i=index-1;
    u32 off; memcpy(&off,f->offs+i*4,4);
    *width=f->widths[i];
    return f->data+off;
}
int gfx_glyph(surf_t *s, int x, int y, int cp, font_t *f, u32 c) {
    int gi = glyph_idx(cp), w = f->widths[gi];
    if (cp == ' ' || cp == '\t') return w;
    rect_t r = rect_isect(R(x, y, w, f->h), s->clip);
    if (rect_empty(r)) return w;
    u32 off; memcpy(&off, f->offs + gi * 4, 4);
    const u8 *g = f->data + off;
    for (int yy = r.y; yy < r.y + r.h; yy++) {
        const u8 *row = g + (yy - y) * w; u32 *p = s->px + (size_t)yy * s->w;
        for (int xx = r.x; xx < r.x + r.w; xx++) { u32 a = row[xx - x]; if (a) p[xx] = a == 255 ? (c | 0xFF000000u) : blend(p[xx], c, a); }
    }
    return w;
}
int text_wn(font_t *f, const char *s, int bytes) {
    int w = 0; const char *e = s + bytes;
    while (s < e && *s) w += f->widths[glyph_idx(utf8_dec(&s))];
    return w;
}
int text_w(font_t *f, const char *s) { return text_wn(f, s, 1 << 30); }
int text_fit(font_t *f, const char *s, int max_w) {
    const char *p = s; int w = 0;
    while (*p) { const char *q = p; w += f->widths[glyph_idx(utf8_dec(&q))]; if (w > max_w) break; p = q; }
    return (int)(p - s);
}
int gfx_textn(surf_t *s, int x, int y, const char *str, int bytes, font_t *f, u32 c) {
    int x0 = x; const char *e = str + bytes;
    while (str < e && *str) { int cp = utf8_dec(&str); if (x < s->clip.x + s->clip.w) x += gfx_glyph(s, x, y, cp, f, c); else break; }
    return x - x0;
}
int gfx_text(surf_t *s, int x, int y, const char *str, font_t *f, u32 c) { return gfx_textn(s, x, y, str, 1 << 30, f, c); }
void gfx_text_in(surf_t *s, rect_t r, const char *str, font_t *f, u32 c, int align) {
    int w = text_w(f, str), y = r.y + (r.h - f->h) / 2;
    rect_t save = s->clip; s->clip = rect_isect(save, r);
    if (w <= r.w) gfx_text(s, align < 0 ? r.x : align > 0 ? r.x + r.w - w : r.x + (r.w - w) / 2, y, str, f, c);
    else {
        int ew = text_w(f, "\xE2\x80\xA6"), n = text_fit(f, str, r.w - ew);
        int x = r.x + gfx_textn(s, r.x, y, str, n, f, c);
        gfx_text(s, x, y, "\xE2\x80\xA6", f, c);
    }
    s->clip = save;
}

/* ---- BMP images (uncompressed 24/32 bit) ---- */
surf_t *bmp_decode(const u8 *d, u32 len) {
    if (len < 54 || d[0] != 'B' || d[1] != 'M') return NULL;
    u32 off = *(const u32 *)(d + 10); int w = *(const i32 *)(d + 18), h = *(const i32 *)(d + 22); int bpp = *(const u16 *)(d + 28); u32 comp = *(const u32 *)(d + 30);
    bool flip = h > 0; if (h < 0) h = -h;
    if (w <= 0 || h <= 0 || w > 8192 || h > 8192 || (bpp != 24 && bpp != 32) || (comp != 0 && comp != 3)) return NULL;
    u32 stride = ((u32)w * (bpp / 8) + 3) & ~3u;
    if ((u64)off + (u64)stride * h > len) return NULL;
    surf_t *s = surf_new(w, h);
    if (!s) return NULL;
    for (int y = 0; y < h; y++) {
        const u8 *row = d + off + (size_t)(flip ? h - 1 - y : y) * stride; u32 *o = s->px + (size_t)y * w;
        if (bpp == 24) for (int x = 0; x < w; x++) o[x] = RGB(row[x * 3 + 2], row[x * 3 + 1], row[x * 3]);
        else for (int x = 0; x < w; x++) o[x] = RGB(row[x * 4 + 2], row[x * 4 + 1], row[x * 4]);
    }
    return s;
}
u8 *bmp_encode(surf_t *s, u32 *len) {
    u32 stride = ((u32)s->w * 3 + 3) & ~3u; *len = 54 + stride * s->h;
    u8 *d = kmalloc_try(*len);
    if (!d) return NULL;
    memset(d, 0, 54);
    d[0] = 'B'; d[1] = 'M'; memcpy(d + 2, len, 4); d[10] = 54; d[14] = 40;
    memcpy(d + 18, &s->w, 4); memcpy(d + 22, &s->h, 4); d[26] = 1; d[28] = 24;
    for (int y = 0; y < s->h; y++) {
        u8 *row = d + 54 + (size_t)(s->h - 1 - y) * stride; u32 *p = s->px + (size_t)y * s->w;
        memset(row, 0, stride);
        for (int x = 0; x < s->w; x++) { row[x * 3] = (u8)p[x]; row[x * 3 + 1] = (u8)(p[x] >> 8); row[x * 3 + 2] = (u8)(p[x] >> 16); }
    }
    return d;
}

/* ---- panic screen: drawn straight to the display ---- */
void gfx_panic(const char *msg) {
    if (!screen.px) return;
    surf_unclip(&screen);
    gfx_fill(&screen, R(0, 0, screen.w, screen.h), RGB(40, 24, 22));
    font_t *big = font_get(FACE_SANS, true, 24), *f = font_get(FACE_MONO, false, 14);
    gfx_text(&screen, 48, 48, "KamenOS stopped", big, 0xFFFFFF);
    gfx_text(&screen, 48, 92, "The kernel hit an error it cannot recover from. Hold the power button to restart.", font_get(FACE_SANS, false, 14), RGB(226, 214, 204));
    int y = 136; const char *p = msg;
    while (*p && y < screen.h - 40) { int n = text_fit(f, p, screen.w - 96); if (!n) break; gfx_textn(&screen, 48, y, p, n, f, RGB(255, 220, 150)); p += n; y += font_h(f) + 2; }
    y += 16;
    const char *e = klog_buf + klog_len; int lines = 0;                 /* the last few log lines help when reporting */
    while (e > klog_buf && lines < 14) { e--; if (e[-1] == '\n' || e - 1 == klog_buf) lines++; }
    for (const char *l = e; *l && y < screen.h - 20;) {
        const char *nl = strchr(l, '\n'); int n = nl ? (int)(nl - l) : (int)strlen(l);
        gfx_textn(&screen, 48, y, l, MIN(n, text_fit(f, l, screen.w - 96)), f, RGB(170, 184, 214));
        y += font_h(f) + 1; l += n + (nl ? 1 : 0);
    }
    flt_on = false; flt_gray = 0;
    gfx_present(R(0, 0, screen.w, screen.h));
}
