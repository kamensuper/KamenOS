/* KamenOS - accessories: the Calculator, Mines, Image Viewer and System Monitor windows.
   What they work out lives in calc.c, mines.c and acc.h, where tools/apptest.c can run it; this file draws it and passes the input on. */
#include "desk.h"
#include "acc.h"

static u32 c_dim(void) { return col_mix(cfg.win_bg, cfg.win_fg, 150); }
static u32 c_line(void) { return col_mix(cfg.win_bg, cfg.win_fg, 96); }
/* popup menus answer after the frame that opened them: the window is found again by its number, it may be gone by then */
static win_t *win_by_id(int id, win_fn frame) {
    for (int i = 0; i < wm_count(); i++) { win_t *w = wm_get(i); if (w->id == id && w->frame == frame && wm_valid(w)) return w; }
    return NULL;
}
/* a button that is only a dim label while it has nothing to act on */
static bool button_if(ui_t *u, rect_t r, const char *label, bool enabled) {
    if (enabled) return ui_button(u, r, label);
    ui_label_c(u, r, label, 0, c_dim(), u->f);
    return false;
}

/* ---- Calculator ---- */
#define CM 10                            /* margin */
#define CD_H 64                          /* display */
#define CB_W 58
#define CB_H 36
#define CB_GAP 6
#define CMEM_H 26                        /* the memory row is lower than the others */
#define CALC_W (2 * CM + 4 * CB_W + 3 * CB_GAP)
#define CALC_H (CM + CD_H + 8 + CMEM_H + 6 * (CB_GAP + CB_H) + CM)
static const struct { const char *label; int key; } calc_keys[7][4] = {
    { { "MC", CK_MC }, { "MR", CK_MR }, { "M+", CK_MADD }, { "M\xE2\x80\x93", CK_MSUB } },
    { { "%", '%' }, { "CE", CK_CE }, { "C", CK_CLEAR }, { "\xE2\x86\x90", CK_BACK } },
    { { "1/x", CK_INV }, { "x\xC2\xB2", CK_SQR }, { "\xE2\x88\x9A", CK_SQRT }, { "\xC3\xB7", '/' } },
    { { "7", '7' }, { "8", '8' }, { "9", '9' }, { "\xC3\x97", '*' } },
    { { "4", '4' }, { "5", '5' }, { "6", '6' }, { "\xE2\x80\x93", '-' } },
    { { "1", '1' }, { "2", '2' }, { "3", '3' }, { "+", '+' } },
    { { "\xC2\xB1", CK_NEG }, { "0", '0' }, { ".", '.' }, { "=", '=' } },
};
static void calc_frame(win_t *w, ui_t *u);
static void calc_copy(calc_t *c) { const char *t = calc_text(c); if (!c->err) clip_set(t, (int)strlen(t)); }
static void calc_paste_clip(calc_t *c) { if (!calc_paste(c, clip_get(NULL))) notify("The clipboard does not hold a number the calculator can use"); }
static const mitem_t calc_menu[] = { { "Copy", -1, 1 }, { "Paste", -1, 2 } };
static void calc_menu_cb(int id, void *ctx) {
    win_t *w = win_by_id((int)(intptr_t)ctx, calc_frame);
    if (!w) return;
    if (id == 1) calc_copy(w->data); else calc_paste_clip(w->data);
    w->redraw = true;
}
static void calc_display(ui_t *u, rect_t r, calc_t *c) {
    static const u8 sizes[] = { 24, 20, 18, 16, 14, 12, 10 };
    const char *t = calc_text(c); font_t *f = u->f; rect_t in = R(r.x + 8, r.y, r.w - 16, r.h);
    ui_sunken(u, r, cfg.base_bg);
    for (int i = 0; i < ARRAY_LEN(sizes); i++) { f = font_get(cfg.font_face, false, sizes[i]); if (text_w(f, t) <= in.w) break; }   /* the largest size at which it fits */
    if (calc_has_mem(c)) gfx_text(u->s, in.x, r.y + 5, "M", u->fb, cfg.accent);
    gfx_text_in(u->s, R(in.x + 18, r.y + 3, in.w - 18, 20), calc_expr(c), u->f, col_mix(cfg.base_bg, cfg.base_fg, 150), 1);
    gfx_text_in(u->s, R(in.x, r.y + 24, in.w, r.h - 28), t, f, cfg.base_fg, 1);
}
static void calc_frame(win_t *w, ui_t *u) {
    calc_t *c = w->data; rect_t disp = R(CM, CM, u->W - 2 * CM, CD_H); int key = 0, y = CM + CD_H + 8;
    font_t *keep = u->f, *big = font_get(cfg.font_face, false, 16), *digit = font_get(cfg.font_face, true, 16);
    if (ui_key(u, 'c', MOD_CTRL)) calc_copy(c);
    else if (ui_key(u, 'v', MOD_CTRL)) calc_paste_clip(c);
    else if (ui_key(u, 'w', MOD_CTRL)) { win_close(w); return; }
    else if (u->ev.type == EV_KEY && !u->used && (key = calc_key_of(u->ev.key, u->ev.mods))) u->used = true;
    if (ui_clicked(u, disp, 2)) menu_popup(mouse_x, mouse_y, calc_menu, ARRAY_LEN(calc_menu), calc_menu_cb, (void *)(intptr_t)w->id);
    for (int r = 0; r < 7; r++) {
        int h = r ? CB_H : CMEM_H;
        for (int k = 0; k < 4; k++) {
            int ck = calc_keys[r][k].key; rect_t b = R(CM + k * (CB_W + CB_GAP), y, CB_W, h);
            u->f = !r ? keep : ck >= '0' && ck <= '9' ? digit : big;
            if (ui_button(u, b, calc_keys[r][k].label)) key = ck;
            if (ck == '=') gfx_rrect_a(u->s, b, cfg.widget_radius, cfg.accent, 70);
        }
        y += h + CB_GAP;
    }
    u->f = keep;
    if (key) calc_key(c, key);
    calc_display(u, disp, c);
}
static void calc_closed(win_t *w) { kfree(w->data); }
void calc_open(const char *arg) {
    calc_t *c = kzalloc(sizeof *c);
    win_t *w = win_create("Calculator", IC_CALC, CALC_W, CALC_H, calc_frame, c);
    if (!w) { kfree(c); return; }
    calc_init(c); w->flags |= WF_FIXED; w->on_close = calc_closed;
}

/* ---- Mines ---- */
#define MM 10                            /* margin */
#define MTOP (MM + 30 + 8)               /* counters and the new game button */
#define MBOT (8 + 26 + MM)               /* difficulty and the result */
#define MCELL 26                         /* the largest a square gets */
static const struct { int w, h, mines; } mlevels[] = { { 9, 9, 10 }, { 16, 16, 40 }, { 30, 16, 99 } };
static const char *const mlevel_names[] = { "Beginner", "Intermediate", "Expert" };
typedef struct {
    mines_t g; int level;
    bool down;                           /* the left button went down on the board: the square under it looks pressed and opens on release */
    bool kb; int kx, ky;                 /* the keyboard cursor, shown once a key has asked for it */
    u64 t0, t1;                          /* when the first square was opened and when the game ended */
} mgame_t;
static int mines_cell(int w, int h, const mines_t *g) { return CLAMP(MIN((w - 2 * MM) / g->w, (h - MTOP - MBOT) / g->h), 4, MCELL); }
static void mines_restart(mgame_t *m) {
    mines_new(&m->g, mlevels[m->level].w, mlevels[m->level].h, mlevels[m->level].mines);
    m->down = false; m->kx = m->g.w / 2; m->ky = m->g.h / 2; m->t0 = m->t1 = 0;
}
/* the window is as large as the board; the squares shrink when the screen is too small for it */
static void mines_size(win_t *w, mgame_t *m) {
    rect_t wa = wm_workarea(); int b = cfg.border_w, t = cfg.title_h, cell = mines_cell(wa.w - 2 * b, wa.h - t - 2 * b, &m->g);
    int cw = m->g.w * cell + 2 * MM, ch = m->g.h * cell + MTOP + MBOT;
    int x = CLAMP(w->r.x, wa.x + b, MAX(wa.x + b, wa.x + wa.w - b - cw)), y = CLAMP(w->r.y, wa.y + t + b, MAX(wa.y + t + b, wa.y + wa.h - b - ch));
    win_set_rect(w, R(x, y, cw, ch));
}
/* what a left click does: open a closed square, or the squares around a number that has all its flags */
static void mines_step(mgame_t *m, int x, int y) {
    if (m->g.cell[y * m->g.w + x] & MC_OPEN) mines_chord(&m->g, x, y); else mines_reveal(&m->g, x, y, krand);
}
static int mines_secs(const mgame_t *m) {
    u64 ms = m->g.state == MS_READY ? 0 : (m->g.state == MS_PLAYING ? time_ms() : m->t1) - m->t0;
    return (int)MIN(ms / 1000, 999);
}
static void mines_mouse(mgame_t *m, ui_t *u, int px, int py) {     /* px, py: the square under the pointer, -1 when there is none */
    bool on = px >= 0;
    if (u->ev.type == EV_DOWN && on) {
        u->used = true; m->kb = false;
        if (u->ev.btn == 1) m->down = true; else if (u->ev.btn == 2) mines_flag(&m->g, px, py); else mines_chord(&m->g, px, py);
    } else if (u->ev.type == EV_UP && u->ev.btn == 1 && m->down) {
        m->down = false;
        if (on) mines_step(m, px, py);
    }
}
static void mines_key(mgame_t *m, ui_t *u) {
    bool shown = m->kb; int dx = 0, dy = 0;
    if (u->ev.mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) return;
    switch (u->ev.key) {
    case K_LEFT: dx = -1; break;  case K_RIGHT: dx = 1; break;  case K_UP: dy = -1; break;  case K_DOWN: dy = 1; break;
    case ' ': case '\n': if (shown) mines_step(m, m->kx, m->ky); break;
    case 'f': case 'F': if (shown) mines_flag(&m->g, m->kx, m->ky); break;
    default: return;
    }
    u->used = true; m->kb = true;                                  /* the first key only shows where the cursor is */
    if (shown) { m->kx = CLAMP(m->kx + dx, 0, m->g.w - 1); m->ky = CLAMP(m->ky + dy, 0, m->g.h - 1); }
}
static u32 mines_digit_col(int n) {
    static const u32 col[8] = { RGB(30, 90, 200), RGB(30, 140, 50), RGB(210, 40, 40), RGB(80, 30, 160), RGB(140, 30, 30), RGB(20, 130, 140), RGB(40, 40, 40), RGB(120, 120, 120) };
    return col_luma(cfg.base_bg) < 110 ? col_light(col[n - 1], 120) : col[n - 1];
}
static void draw_mine(surf_t *s, rect_t r, u32 c) {
    int cx = r.x + r.w / 2, cy = r.y + r.h / 2, rad = MAX(r.w / 4, 2), arm = rad + MAX(r.w / 10, 1), d = arm * 7 / 10, glint = MAX(rad / 3, 1);
    gfx_fill(s, R(cx - arm, cy, 2 * arm + 1, 1), c); gfx_fill(s, R(cx, cy - arm, 1, 2 * arm + 1), c);
    gfx_line(s, cx - d, cy - d, cx + d, cy + d, c); gfx_line(s, cx - d, cy + d, cx + d, cy - d, c);
    gfx_rrect(s, R(cx - rad, cy - rad, 2 * rad + 1, 2 * rad + 1), rad, c, c);
    gfx_fill(s, R(cx - rad / 2, cy - rad / 2, glint, glint), 0xFFFFFFFFu);
}
static void draw_flag(surf_t *s, rect_t r, u32 pole) {
    int h = r.h / 2, fw = MAX(r.w / 3, 3), fh = MAX(h * 6 / 10, 3), x = r.x + r.w / 2 + fw / 4, top = r.y + (r.h - h) / 2 - 1;
    for (int i = 0; i < fw; i++) { int hh = MAX((fw - i) * fh / fw, 1); gfx_fill(s, R(x - i - 1, top + (fh - hh) / 2, 1, hh), RGB(220, 50, 40)); }
    gfx_fill(s, R(x, top, 2, h), pole);
    gfx_fill(s, R(x - fw / 2 - 1, top + h, fw + 4, 2), pole);
}
static void mines_draw_cell(surf_t *s, rect_t r, const mines_t *g, int i, bool pressed, bool hot, font_t *f) {
    u8 c = g->cell[i]; char d[2] = { (char)('0' + (c & MC_COUNT)), 0 }; u32 grid = col_mix(cfg.base_bg, cfg.base_fg, 44), red = RGB(226, 70, 58);
    if ((c & MC_OPEN) || (pressed && !(c & MC_FLAG))) {
        gfx_fill(s, r, i == g->boom ? red : cfg.base_bg);
        gfx_fill(s, R(r.x, r.y, r.w, 1), grid); gfx_fill(s, R(r.x, r.y, 1, r.h), grid);
        if (!(c & MC_OPEN)) return;
        if (c & MC_MINE) draw_mine(s, r, i == g->boom ? 0xFF000000u : cfg.base_fg);
        else if (c & MC_COUNT) gfx_text_in(s, r, d, f, mines_digit_col(c & MC_COUNT), 0);
        return;
    }
    gfx_fill(s, r, col_light(cfg.win_bg, hot ? 30 : 10));
    gfx_bevel(s, r, col_light(cfg.win_bg, 80), col_light(cfg.win_bg, -70));
    if (!(c & MC_FLAG)) return;
    draw_flag(s, r, cfg.win_fg);
    if (g->state != MS_LOST || (c & MC_MINE)) return;
    for (int k = 0; k < 2; k++) {                                  /* a flag that was wrong */
        gfx_line(s, r.x + 4 + k, r.y + 4, r.x + r.w - 6 + k, r.y + r.h - 5, red); gfx_line(s, r.x + 4 + k, r.y + r.h - 5, r.x + r.w - 6 + k, r.y + 4, red);
    }
}
static void mines_counter(ui_t *u, rect_t r, int n) {
    char b[16];
    ksnprintf(b, sizeof b, "%d", n);
    ui_sunken(u, r, cfg.base_bg);
    gfx_text_in(u->s, r, b, font_get(FACE_MONO, true, 18), cfg.base_fg, 0);
}
static void mines_frame(win_t *w, ui_t *u) {
    mgame_t *m = w->data; mines_t *g = &m->g; int W = u->W, H = u->H; char buf[40]; font_t *keep = u->f;
    if (ui_combo(u, R(MM, H - MM - 26, 112, 26), mlevel_names, ARRAY_LEN(mlevel_names), &m->level)) { mines_restart(m); mines_size(w, m); }
    int cell = mines_cell(W, H, g), bx = (W - g->w * cell) / 2, by = MTOP + (H - MTOP - MBOT - g->h * cell) / 2, before = g->state;
    rect_t board = R(bx, by, g->w * cell, g->h * cell); bool on = rect_has(board, u->mx, u->my);
    int px = on ? (u->mx - bx) / cell : -1, py = on ? (u->my - by) / cell : -1;

    if (!(mouse_b & 1) && u->ev.type != EV_UP) m->down = false;     /* the release went elsewhere, to a menu for instance */
    if (ui_key(u, K_F2, 0)) mines_restart(m);
    else if (ui_key(u, 'w', MOD_CTRL)) { win_close(w); return; }
    else if (!u->used) { if (u->ev.type == EV_KEY) mines_key(m, u); else mines_mouse(m, u, px, py); }
    if (before == MS_READY && g->state != MS_READY) m->t0 = time_ms();
    if (before <= MS_PLAYING && g->state > MS_PLAYING) m->t1 = time_ms();
    w->tick_ms = g->state == MS_PLAYING ? 250 : 0;                  /* only a running clock needs redrawing */

    mines_counter(u, R(MM, MM, 58, 30), g->mines - g->flags);
    mines_counter(u, R(W - MM - 58, MM, 58, 30), mines_secs(m));
    u->f = font_get(FACE_SANS, false, 20);
    if (ui_button(u, R((W - 36) / 2, MM, 36, 30), g->state == MS_WON ? "\xE2\x98\x85" : g->state == MS_LOST ? "\xE2\x9C\x95" : "\xE2\x98\xBA")) mines_restart(m);
    u->f = keep;

    bool live = g->state <= MS_PLAYING; font_t *f = font_get(FACE_SANS, true, CLAMP(cell * 5 / 8, 10, 20));
    for (int i = 0; i < g->w * g->h; i++) {
        int x = i % g->w, y = i / g->w; bool here = live && x == px && y == py;
        mines_draw_cell(u->s, R(bx + x * cell, by + y * cell, cell, cell), g, i, here && m->down, here && u->hover && !m->down, f);
    }
    gfx_frame(u->s, rect_grow(board, 1), c_line());
    if (m->kb && live) { rect_t k = R(bx + m->kx * cell, by + m->ky * cell, cell, cell); gfx_frame(u->s, k, cfg.accent); gfx_frame(u->s, rect_grow(k, -1), cfg.accent); }
    if (g->state == MS_WON) ksnprintf(buf, sizeof buf, "Won in %d s", mines_secs(m)); else strlcpy(buf, g->state == MS_LOST ? "You hit a mine" : "", sizeof buf);
    ui_label_c(u, R(MM + 120, H - MM - 26, W - 2 * MM - 120, 26), buf, 1, cfg.win_fg, u->f);
}
static void mines_closed(win_t *w) { kfree(w->data); }
void mines_open(const char *arg) {
    mgame_t *m = kzalloc(sizeof *m);
    win_t *w = win_create("Mines", IC_GAME, 9 * MCELL + 2 * MM, 9 * MCELL + MTOP + MBOT, mines_frame, m);
    if (!w) { kfree(m); return; }
    w->flags |= WF_FIXED; w->on_close = mines_closed;
    mines_restart(m); mines_size(w, m);
}

/* ---- Image Viewer ---- */
#define IV_TB 36                         /* toolbar */
#define IV_ST 22                         /* status line */
enum { IV_NONE, IV_OPEN, IV_CLOSE, IV_PREV, IV_NEXT, IV_FIRST, IV_LAST, IV_IN, IV_OUT, IV_FIT, IV_ONE, IV_WALL };
typedef struct { int gen, zoom, panx, pany; u32 bg; } iv_key_t;
typedef struct {
    win_t *w; char path[256]; surf_t *img; u32 bytes;
    int zoom, panx, pany; bool fit;                  /* zoom in thousandths; fit: it follows the size of the window */
    bool drag; int dmx, dmy, dpx, dpy;               /* moving the picture with the mouse: where the pointer and the picture were */
    int idx, count;                                  /* its place among the pictures of its folder, -1 when it is not there any more */
    int gen; surf_t *cache; iv_key_t shown;          /* the view as it was last drawn: scaling a picture again on every pointer move is slow */
} iv_t;
static void iv_frame(win_t *w, ui_t *u);
static u32 iv_bg(void) { return col_light(cfg.win_bg, -40); }
static bool is_picture(const dent_t *e) { return e->type == FFS_T_FILE && !strcasecmp(path_ext(e->name), "bmp"); }
/* the pictures in the folder of the one that is open, in the order the file manager lists them; kfree *out */
static int iv_siblings(const iv_t *v, dent_t **out, int *self) {
    char dir[256]; int n, k = 0;
    vfs_norm(dir, sizeof dir, v->path, "..");
    *self = -1;
    if ((n = dir_load(dir, out)) < 0) return 0;
    for (int i = 0; i < n; i++) {
        if (!is_picture(&(*out)[i])) continue;
        if (!strcmp((*out)[i].name, path_base(v->path))) *self = k;
        (*out)[k++] = (*out)[i];
    }
    return k;
}
static bool iv_load(iv_t *v, const char *path) {
    u32 len = 0; char msg[400]; dent_t *e; u8 *d = vfs_read_all(path, &len); bool read = d != NULL; surf_t *img = read ? bmp_decode(d, len) : NULL;
    if (read) kfree(d);
    if (!img) {
        ksnprintf(msg, sizeof msg, read ? "\"%s\" cannot be shown. The Image Viewer shows uncompressed 24- and 32-bit BMP pictures, as long as there is enough free memory for them."
                                        : "\"%s\" could not be read. It may have been moved or deleted, or it is too large.", path_base(path));
        dlg_message(v->w, "Image Viewer", msg, IC_WARN);
        return false;
    }
    surf_free(v->img);
    v->img = img; v->bytes = len; v->gen++; v->fit = true; v->panx = v->pany = 0; v->drag = false;
    strlcpy(v->path, path, sizeof v->path);
    v->count = iv_siblings(v, &e, &v->idx); kfree(e);
    ksnprintf(msg, sizeof msg, "%s - Image Viewer", path_base(path));
    win_set_title(v->w, msg);
    return true;
}
static void iv_step(iv_t *v, int by) {                             /* by: pictures forward or back; more than there are goes to the last or first */
    dent_t *e; char dir[256], p[330]; int self, n = iv_siblings(v, &e, &self), to = CLAMP(self + by, 0, n - 1);
    if (n > 0 && to != self) {
        vfs_norm(dir, sizeof dir, v->path, "..");
        ksnprintf(p, sizeof p, "%s/%s", strcmp(dir, "/") ? dir : "", e[to].name);
        iv_load(v, p);
    }
    kfree(e);
}
static void iv_refit(iv_t *v, rect_t view) { if (v->img && v->fit) v->zoom = view_fit_zoom(v->img->w, v->img->h, view.w, view.h); }
static void iv_zoom(iv_t *v, int z, rect_t view, int ax, int ay) {  /* what is under (ax, ay) of the view stays there */
    int ox = view_place(view_scaled(v->img->w, v->zoom), view.w, &v->panx), oy = view_place(view_scaled(v->img->h, v->zoom), view.h, &v->pany);
    v->panx = view_anchor_pan(ox, ax, v->zoom, z); v->pany = view_anchor_pan(oy, ay, v->zoom, z);
    v->zoom = z; v->fit = false;
}
static void iv_wallpaper(iv_t *v) {
    if (strlen(v->path) >= sizeof cfg.wallpaper) {
        dlg_message(v->w, "Image Viewer", "The path of this picture is too long to be kept as the desktop background. Move the picture to a folder with a shorter path first.", IC_WARN);
        return;
    }
    strlcpy(cfg.wallpaper, v->path, sizeof cfg.wallpaper);
    if (cfg.wall_mode == 4) cfg.wall_mode = 0;                     /* "No picture" would hide it */
    wm_wallpaper_reload();
    notify(cfg_save() ? "The background changed, but the settings could not be saved" : "This picture is now the desktop background");
    set_refresh();
}
static void iv_open_cb(void *ctx, const char *path) { iv_load(ctx, path); }
static bool iv_can(const iv_t *v, int act) {
    if (act == IV_OPEN || act == IV_CLOSE) return true;
    if (!v->img) return false;
    switch (act) {
    case IV_PREV: case IV_FIRST: return v->idx > 0;
    case IV_NEXT: case IV_LAST: return v->idx < v->count - 1;
    case IV_IN: return view_zoom_step(v->zoom, 1) != v->zoom;
    case IV_OUT: return view_zoom_step(v->zoom, -1) != v->zoom;
    case IV_FIT: return !v->fit;
    case IV_ONE: return v->zoom != 1000;
    }
    return true;
}
static void iv_do(iv_t *v, int act, rect_t view, int ax, int ay) {
    char dir[256];
    if (!iv_can(v, act)) return;
    switch (act) {
    case IV_OPEN:
        if (v->path[0]) vfs_norm(dir, sizeof dir, v->path, ".."); else strlcpy(dir, "/home/Pictures", sizeof dir);
        dlg_file(v->w, "Open Picture", false, dir, "", iv_open_cb, v);
        break;
    case IV_CLOSE: win_close(v->w); break;
    case IV_PREV: iv_step(v, -1); break;
    case IV_NEXT: iv_step(v, 1); break;
    case IV_FIRST: iv_step(v, -(1 << 20)); break;
    case IV_LAST: iv_step(v, 1 << 20); break;
    case IV_IN: iv_zoom(v, view_zoom_step(v->zoom, 1), view, ax, ay); break;
    case IV_OUT: iv_zoom(v, view_zoom_step(v->zoom, -1), view, ax, ay); break;
    case IV_ONE: iv_zoom(v, 1000, view, ax, ay); break;
    case IV_FIT: v->fit = true; break;
    case IV_WALL: iv_wallpaper(v); break;
    }
}
static void iv_paint(surf_t *s, rect_t view, iv_t *v) {
    surf_t *img = v->img; int sw = view_scaled(img->w, v->zoom), sh = view_scaled(img->h, v->zoom);
    int ox = view.x + view_place(sw, view.w, &v->panx), oy = view.y + view_place(sh, view.h, &v->pany);
    rect_t save = s->clip; s->clip = rect_isect(save, view);
    gfx_fill(s, view, iv_bg());
    if (v->zoom == 1000) gfx_blit(s, ox, oy, img, R(0, 0, img->w, img->h)); else gfx_scale(s, R(ox, oy, sw, sh), img, R(0, 0, img->w, img->h));
    s->clip = save;
}
static void iv_show(ui_t *u, rect_t view, iv_t *v) {
    if (rect_empty(view)) return;
    view_place(view_scaled(v->img->w, v->zoom), view.w, &v->panx); view_place(view_scaled(v->img->h, v->zoom), view.h, &v->pany);
    iv_key_t now = { v->gen, v->zoom, v->panx, v->pany, iv_bg() };
    if (v->cache && (v->cache->w != view.w || v->cache->h != view.h)) { surf_free(v->cache); v->cache = NULL; }
    if (!v->cache) { v->cache = surf_new(view.w, view.h); v->shown.gen = -1; }
    if (!v->cache) { iv_paint(u->s, view, v); return; }             /* no memory to keep the view: scale it every time */
    if (memcmp(&now, &v->shown, sizeof now)) { iv_paint(v->cache, R(0, 0, view.w, view.h), v); v->shown = now; }
    gfx_blit(u->s, view.x, view.y, v->cache, R(0, 0, view.w, view.h));
}
static int iv_key(ui_t *u) {
    static const struct { u16 key; u8 mods; u8 act; } keys[] = { { 'o', MOD_CTRL, IV_OPEN }, { 'w', MOD_CTRL, IV_CLOSE }, { '+', 0, IV_IN }, { '=', 0, IV_IN }, { '-', 0, IV_OUT },
        { 'f', 0, IV_FIT }, { '0', 0, IV_FIT }, { '1', 0, IV_ONE }, { K_PGUP, 0, IV_PREV }, { '\b', 0, IV_PREV }, { K_PGDN, 0, IV_NEXT }, { ' ', 0, IV_NEXT },
        { K_HOME, 0, IV_FIRST }, { K_END, 0, IV_LAST } };
    for (int i = 0; i < ARRAY_LEN(keys); i++) if (ui_key(u, keys[i].key, keys[i].mods)) return keys[i].act;
    return IV_NONE;
}
static void iv_frame(win_t *w, ui_t *u) {
    static const struct { const char *label; u8 act, gap; } tools[] = { { "Open\xE2\x80\xA6", IV_OPEN, 8 }, { "\xE2\x86\x90", IV_PREV, 0 }, { "\xE2\x86\x92", IV_NEXT, 8 },
        { "\xE2\x80\x93", IV_OUT, 0 }, { "+", IV_IN, 0 }, { "Fit", IV_FIT, 0 }, { "1:1", IV_ONE, 8 }, { "Set as Background", IV_WALL, 0 } };
    iv_t *v = w->data; int W = u->W, H = u->H, x = 6, step = 48; char buf[200], sz[32];
    rect_t view = R(0, IV_TB, W, H - IV_TB - IV_ST); bool over = v->img && rect_has(view, u->mx, u->my);
    int ax = view.w / 2, ay = view.h / 2;                          /* what a zoom holds still: the middle, or the pointer when the mouse asked for it */
    iv_refit(v, view);
    int act = iv_key(u);
    if (ui_key(u, K_LEFT, 0)) v->panx -= step; else if (ui_key(u, K_RIGHT, 0)) v->panx += step;
    else if (ui_key(u, K_UP, 0)) v->pany -= step; else if (ui_key(u, K_DOWN, 0)) v->pany += step;
    for (int i = 0; i < ARRAY_LEN(tools); i++) {
        rect_t b = R(x, 5, MAX(text_w(u->f, tools[i].label) + 18, 30), 26);
        if (button_if(u, b, tools[i].label, iv_can(v, tools[i].act))) act = tools[i].act;
        x += b.w + 4 + tools[i].gap;
    }
    if (over && !u->used && u->ev.type == EV_WHEEL) { u->used = true; act = u->ev.wheel < 0 ? IV_IN : IV_OUT; ax = u->mx - view.x; ay = u->my - view.y; }
    if (over && !u->used && u->ev.type == EV_DOWN && u->ev.btn == 1) {
        u->used = true;
        if (u->ev.clicks == 2) { act = v->fit ? IV_ONE : IV_FIT; ax = u->mx - view.x; ay = u->my - view.y; }
        else { v->drag = true; v->dmx = u->mx; v->dmy = u->my; v->dpx = v->panx; v->dpy = v->pany; }
    }
    if (v->drag && !(mouse_b & 1)) v->drag = false;
    if (v->drag) { v->panx = v->dpx - (u->mx - v->dmx); v->pany = v->dpy - (u->my - v->dmy); }
    if (act) iv_do(v, act, view, ax, ay);
    iv_refit(v, view);

    gfx_fill(u->s, R(0, IV_TB - 1, W, 1), c_line());
    gfx_fill(u->s, R(0, H - IV_ST, W, 1), c_line());
    if (!v->img) {
        gfx_fill(u->s, view, iv_bg());
        ui_label_c(u, view, "No picture is open. Choose Open\xE2\x80\xA6 or press Ctrl+O.", 0, cfg.win_fg, u->f);
        return;
    }
    iv_show(u, view, v);
    if (over && (view_scaled(v->img->w, v->zoom) > view.w || view_scaled(v->img->h, v->zoom) > view.h)) u->cursor = CUR_MOVE;
    fmt_size(sz, sizeof sz, v->bytes);
    ksnprintf(buf, sizeof buf, "%s   %d \xC3\x97 %d   %s", path_base(v->path), v->img->w, v->img->h, sz);
    ui_label_c(u, R(8, H - IV_ST + 1, W - 196, IV_ST - 1), buf, -1, c_dim(), u->f);
    if (v->idx >= 0) ksnprintf(buf, sizeof buf, "%d%%   %d of %d", MAX((v->zoom + 5) / 10, 1), v->idx + 1, v->count);
    else ksnprintf(buf, sizeof buf, "%d%%", MAX((v->zoom + 5) / 10, 1));
    ui_label_c(u, R(W - 180, H - IV_ST + 1, 172, IV_ST - 1), buf, 1, c_dim(), u->f);
}
static void iv_closed(win_t *w) { iv_t *v = w->data; surf_free(v->img); surf_free(v->cache); kfree(v); }
static win_t *iv_window_for(const char *path) {
    for (int i = 0; i < wm_count(); i++) {
        win_t *w = wm_get(i);
        if (w->frame == iv_frame && wm_valid(w) && !strcmp(((iv_t *)w->data)->path, path)) return w;
    }
    return NULL;
}
void iv_open(const char *arg) {
    char p[256] = ""; win_t *o;
    if (arg && *arg) {
        vfs_norm(p, sizeof p, "/home/Pictures", arg);
        if ((o = iv_window_for(p))) { wm_activate(o); return; }     /* one window per picture */
    }
    iv_t *v = kzalloc(sizeof *v);
    win_t *w = win_create("Image Viewer", IC_IMAGE, 760, 540, iv_frame, v);
    if (!w) { kfree(v); return; }
    v->w = w; v->zoom = 1000; v->fit = true; v->idx = -1; w->on_close = iv_closed; w->min_w = 480; w->min_h = 240;
    if (p[0]) iv_load(v, p);
}

/* ---- System Monitor ---- */
#define SM_HIST 120                      /* samples kept, one a second */
typedef struct {
    int tab; u8 cpu[SM_HIST], mem[SM_HIST]; int n;                 /* percentages, the newest last */
    u64 idle0, tsc0;                                               /* the counters when the last sample was taken */
    int sel_id, scroll, dsel, dscroll;                             /* the selected window is remembered by its number: the list changes under it */
} mon_t;
static win_t *mon_win;
static void mon_sample(mon_t *m) {
    u64 idle = idle_tsc, tsc = rdtsc();
    if (m->n == SM_HIST) { memmove(m->cpu, m->cpu + 1, SM_HIST - 1); memmove(m->mem, m->mem + 1, SM_HIST - 1); m->n--; }
    m->cpu[m->n] = (u8)busy_percent(idle - m->idle0, tsc - m->tsc0);
    m->mem[m->n] = (u8)(mm_used_bytes * 100 / MAX(mm_heap_bytes, 1));
    m->n++; m->idle0 = idle; m->tsc0 = tsc;
}
/* SM_HIST samples across the width, the newest at the right edge */
static void mon_graph(ui_t *u, rect_t r, const u8 *v, int n, u32 col) {
    rect_t in = rect_grow(r, -1); int prev = -1;
    ui_sunken(u, r, cfg.base_bg);
    for (int k = 1; k < 4; k++) gfx_fill(u->s, R(in.x, in.y + in.h * k / 4, in.w, 1), col_mix(cfg.base_bg, cfg.base_fg, 28));
    for (int x = 0; x < in.w && n > 0; x++) {
        i64 pos = (i64)x * (SM_HIST - 1) * 256 / MAX(in.w - 1, 1) - (i64)(SM_HIST - n) * 256;     /* in samples from the oldest, times 256 */
        if (pos < 0) continue;
        int i = (int)(pos >> 8), f = (int)(pos & 255), val = (v[i] * (256 - f) + v[MIN(i + 1, n - 1)] * f) >> 8;
        int y = in.y + in.h - 1 - MIN(val, 100) * (in.h - 1) / 100, from = prev < 0 ? y : MIN(y, prev), to = prev < 0 ? y : MAX(y, prev);
        gfx_fill_a(u->s, R(in.x + x, y, 1, in.y + in.h - y), col, 70);
        gfx_fill(u->s, R(in.x + x, MAX(from - 1, in.y), 1, to - from + 2), col);
        prev = y;
    }
}
static void mon_heading(ui_t *u, rect_t r, const char *title, const char *value) {
    ui_label_c(u, r, title, -1, cfg.win_fg, u->fb);
    ui_label_c(u, r, value, 1, c_dim(), u->f);
}
static void mon_resources(ui_t *u, rect_t b, mon_t *m) {
    char t[96], s1[32], s2[32]; u64 tot, av; int y = b.y, vols = 0;
    for (int i = 0; i < nmounts; i++) vols += mounts[i].fs != NULL;
    int gh = MAX((b.h - 4 * 22 - vols * 24 - 30) / 2, 36);         /* the graphs share what the text leaves */
    ksnprintf(t, sizeof t, "%d%% busy", m->n ? m->cpu[m->n - 1] : 0);
    mon_heading(u, R(b.x, y, b.w, 22), "Processor", m->n ? t : "measuring\xE2\x80\xA6"); y += 22;
    mon_graph(u, R(b.x, y, b.w, gh), m->cpu, m->n, cfg.accent); y += gh + 10;
    fmt_size(s1, sizeof s1, mm_used_bytes); fmt_size(s2, sizeof s2, mm_heap_bytes);
    ksnprintf(t, sizeof t, "%s of %s in use", s1, s2);
    mon_heading(u, R(b.x, y, b.w, 22), "Memory", t); y += 22;
    mon_graph(u, R(b.x, y, b.w, gh), m->mem, m->n, col_hsv(145, 170, 170)); y += gh + 10;
    mon_heading(u, R(b.x, y, b.w, 22), "Storage", storage_status()); y += 22;
    for (int i = 0; i < nmounts; i++) {
        if (!mounts[i].fs || vfs_statfs(mounts[i].prefix, &tot, &av)) continue;
        fmt_size(s1, sizeof s1, av); fmt_size(s2, sizeof s2, tot);
        ksnprintf(t, sizeof t, "%s free of %s", s1, s2);
        ui_label(u, R(b.x, y, 70, 20), mounts[i].prefix, -1);
        ui_progress(u, R(b.x + 74, y + 3, b.w - 74 - 200, 14), tot - av, tot, cfg.accent);
        ui_label_c(u, R(b.x + b.w - 192, y, 192, 20), t, 1, c_dim(), u->f);
        y += 24;
    }
    fmt_duration(s1, sizeof s1, time_ms() / 1000);
    ksnprintf(t, sizeof t, "Running for %s", s1);
    ui_label_c(u, R(b.x, y + 10, b.w, 22), t, -1, c_dim(), u->f);
}
/* the windows a person would count, oldest first so that the list holds still when one of them comes forward */
static int mon_wins(win_t **out, int cap) {
    int n = 0;
    for (int i = 0; i < wm_count() && n < cap; i++) {
        win_t *w = wm_get(i); int k = n;
        if (!wm_valid(w) || w->parent || (w->flags & WF_NODECOR)) continue;
        for (; k > 0 && out[k - 1]->id > w->id; k--) out[k] = out[k - 1];
        out[k] = w; n++;
    }
    return n;
}
static const char *mon_win_row(void *ctx, int i, int *icon) {
    static char b[200]; char where[24]; win_t *w = ((win_t **)ctx)[i];
    *icon = w->icon;
    if (w->minimized) strlcpy(where, "Minimized", sizeof where);
    else if (w->flags & WF_ALLWS) strlcpy(where, "All workspaces", sizeof where);
    else ksnprintf(where, sizeof where, "Workspace %d", w->ws + 1);
    ksnprintf(b, sizeof b, "%s\t%s\t%d \xC3\x97 %d", w->title, where, w->r.w, w->r.h);
    return b;
}
static void mon_windows(ui_t *u, rect_t b, mon_t *m) {
    win_t *v[64]; char t[48]; int n = mon_wins(v, ARRAY_LEN(v)), sel = -1, by = b.y + b.h - 26;
    for (int i = 0; i < n; i++) if (v[i]->id == m->sel_id) sel = i;
    bool go = ui_list(u, R(b.x, b.y, b.w, b.h - 36), n, mon_win_row, v, &sel, &m->scroll) == 2;
    win_t *cur = sel >= 0 && sel < n ? v[sel] : NULL;
    m->sel_id = cur ? cur->id : 0;
    ksnprintf(t, sizeof t, "%d window%s", n, n == 1 ? "" : "s");
    ui_label_c(u, R(b.x, by, 160, 26), t, -1, c_dim(), u->f);
    if (button_if(u, R(b.x + b.w - 232, by, 112, 26), "Switch To", cur != NULL)) go = true;
    bool end = button_if(u, R(b.x + b.w - 112, by, 112, 26), "Close Window", cur != NULL);
    if (cur && go) wm_activate(cur); else if (cur && end) wm_request_close(cur);
}
static const char *mon_dev_row(void *ctx, int i, int *icon) {
    static char b[200]; struct pcidev *d = &pci_devs[i];
    ksnprintf(b, sizeof b, "%s %s\t%02x:%02x.%d\t%04x:%04x", pci_vendor_name(d->vendor), pci_class_name(d->cls, d->sub), d->bus, d->dev, d->fn, d->vendor, d->device);
    return b;
}
static void mon_row(ui_t *u, rect_t b, int *y, const char *key, const char *val) {
    ui_label_c(u, R(b.x, *y, 100, 20), key, -1, c_dim(), u->f);
    ui_label(u, R(b.x + 104, *y, b.w - 104, 20), val, -1);
    *y += 22;
}
static void mon_hardware(ui_t *u, rect_t b, mon_t *m) {
    char t[160]; int y = b.y;
    mon_row(u, b, &y, "Processor", cpu_brand[0] ? cpu_brand : cpu_vendor);
    ksnprintf(t, sizeof t, "%lu MHz", tsc_hz / 1000000);
    mon_row(u, b, &y, "Speed", t);
    fmt_size(t, sizeof t, mm_ram_bytes);
    mon_row(u, b, &y, "Memory", t);
    ksnprintf(t, sizeof t, "%d \xC3\x97 %d", screen.w, screen.h);
    mon_row(u, b, &y, "Display", t);
    mon_row(u, b, &y, "Firmware", firmware_name);
    ksnprintf(t, sizeof t, "Devices on the PCI bus (%d)", pci_ndevs);
    ui_label_c(u, R(b.x, y + 6, b.w, 22), t, -1, cfg.win_fg, u->fb); y += 30;
    ui_list(u, R(b.x, y, b.w, b.y + b.h - y), pci_ndevs, mon_dev_row, NULL, &m->dsel, &m->dscroll);
}
static void mon_frame(win_t *w, ui_t *u) {
    static const char *const tabs[] = { "Resources", "Windows", "Hardware" };
    mon_t *m = w->data; rect_t body = R(12, 46, u->W - 24, u->H - 58);
    if (u->ev.type == EV_TICK) mon_sample(m);
    if (ui_key(u, 'w', MOD_CTRL)) { win_close(w); return; }
    ui_tabs(u, R(0, 6, u->W, 28), tabs, ARRAY_LEN(tabs), &m->tab);
    if (m->tab == 0) mon_resources(u, body, m); else if (m->tab == 1) mon_windows(u, body, m); else mon_hardware(u, body, m);
}
static void mon_closed(win_t *w) { kfree(w->data); if (mon_win == w) mon_win = NULL; }
void mon_open(const char *arg) {
    if (mon_win && wm_valid(mon_win)) {
        if (arg && !strcmp(arg, "storage")) { ((mon_t *)mon_win->data)->tab = 0; mon_win->redraw = true; }
        wm_activate(mon_win); return;
    }
    mon_t *m = kzalloc(sizeof *m);
    win_t *w = win_create("System Monitor", IC_MONITOR, 580, 470, mon_frame, m);
    if (!w) { kfree(m); return; }
    m->dsel = -1; m->idle0 = idle_tsc; m->tsc0 = rdtsc();
    w->on_close = mon_closed; w->min_w = 480; w->min_h = 380; w->tick_ms = 1000; w->next_tick = time_ms() + 1000; mon_win = w;
}
