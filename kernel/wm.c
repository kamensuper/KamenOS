/* KamenOS - window manager and compositor: stacking, decorations, input routing, damage-driven redraw */
#include "desk.h"
#include "idle.h"

#define MAXWIN 48
#define GRIP 4                                   /* resize zone outside the visible frame */
enum { P_NONE, P_CLIENT, P_TITLE, P_EDGE, P_BTN };
enum { DR_NONE, DR_MOVE, DR_RESIZE };

static win_t *wins[MAXWIN], *order[MAXWIN]; static int nwin;      /* wins: bottom to top; order: creation order for the task list */
static win_t *focus, *grab, *hover_w, *in_frame, *defer_w; static rect_t defer_r;
int wm_ws, mouse_x, mouse_y, mouse_b;
static rect_t dmg[12]; static int ndmg;
static surf_t *wall;
static int cur_type = CUR_ARROW, next_id = 1, grab_btn;
static struct { int mode, edge, ox, oy; win_t *w; rect_t start; } drag;
static win_t *hot_w; static int hot_b = -1; static bool hot_down;
static bool mouse_keys, super_clean; static int mk_btn, mk_dx, mk_dy, acc_x, acc_y;
static u64 last_click; static int last_cx, last_cy;

static inline int iabs(int v) { return v < 0 ? -v : v; }
static int bw(win_t *w) { return (w->flags & WF_NODECOR) || w->maximized ? 0 : cfg.border_w; }
static int th(win_t *w) { return (w->flags & WF_NODECOR) ? 0 : cfg.title_h; }
static bool visible(win_t *w) { return !w->minimized && (w->ws == wm_ws || (w->flags & WF_ALLWS)); }
static bool on_ws(win_t *w) { return w->ws == wm_ws || (w->flags & WF_ALLWS); }
static bool resizable(win_t *w) { return !(w->flags & (WF_FIXED | WF_DIALOG | WF_NODECOR)) && !w->maximized; }
static bool over_panel(void) { return mouse_y < panel_h(0) || mouse_y >= screen.h - panel_h(1); }
rect_t win_outer(win_t *w) { int b = bw(w), t = th(w); return R(w->r.x - b, w->r.y - t - b, w->r.w + 2 * b, w->r.h + t + 2 * b); }
rect_t wm_workarea(void) { int t = panel_h(0), b = panel_h(1); return R(0, t, screen.w, screen.h - t - b); }
surf_t *wm_wall(void) { return wall; }
int wm_count(void) { return nwin; }
win_t *wm_get(int i) { return i >= 0 && i < nwin ? order[i] : NULL; }
win_t *wm_focus(void) { return focus; }
bool wm_valid(win_t *w) { for (int i = 0; i < nwin; i++) if (wins[i] == w) return !w->closing; return false; }

/* ---- damage ---- */
void wm_damage(rect_t r) {
    r = rect_isect(r, R(0, 0, screen.w, screen.h));
    if (rect_empty(r)) return;
    for (int i = 0; i < ndmg; i++) {
        if (rect_in(r, dmg[i])) return;
        if (!rect_empty(rect_isect(r, dmg[i]))) { r = rect_union(r, dmg[i]); dmg[i] = dmg[--ndmg]; i = -1; }   /* absorb, then rescan: the list stays disjoint */
    }
    if (ndmg == ARRAY_LEN(dmg)) { for (int i = 0; i < ndmg; i++) r = rect_union(r, dmg[i]); ndmg = 0; }
    dmg[ndmg++] = r;
}
void wm_damage_all(void) { wm_damage(R(0, 0, screen.w, screen.h)); }
static void win_damage(win_t *w) { if (visible(w)) wm_damage(rect_grow(win_outer(w), cfg.shadow + cfg.radius + 2)); }
static rect_t caret_rect(win_t *w) { return R(w->r.x + w->blink_r.x, w->r.y + w->blink_r.y, w->blink_r.w, w->blink_r.h); }   /* on the screen; empty when the window has none */
static void title_damage(win_t *w) { rect_t o = win_outer(w); if (visible(w)) wm_damage(R(o.x, o.y, o.w, th(w) + bw(w))); }
static rect_t cursor_rect(void) { int hx, hy, w, h; gfx_cursor_box(cur_type, cfg.cursor_scale, &hx, &hy, &w, &h); return R(mouse_x - hx, mouse_y - hy, w, h); }
static void set_cursor(int type) { if (type == cur_type) return; wm_damage(cursor_rect()); cur_type = type; wm_damage(cursor_rect()); }

/* ---- title bar buttons ---- */
static int nbtn(win_t *w) { return (w->flags & WF_NODECOR) ? 0 : (w->flags & WF_DIALOG) ? 1 : (w->flags & WF_FIXED) ? 2 : 3; }
static int btn_kind(win_t *w, int k) { return k == 0 ? 0 : (k == 1 && !(w->flags & WF_FIXED)) ? 1 : 2; }   /* 0 close, 1 maximise, 2 minimise */
static int btn_size(void) { return cfg.title_h - 2 * (cfg.btn_style == 0 ? MIN(5, cfg.title_h / 5) : 3); }
static rect_t btn_rect(win_t *w, int k) {
    rect_t o = win_outer(w); int b = bw(w), sz = btn_size(), gap = cfg.btn_style == 0 ? 5 : 2, y = o.y + b + (cfg.title_h - sz) / 2;
    if (cfg.btn_left) return R(o.x + b + 5 + k * (sz + gap), y, sz, sz);
    return R(o.x + o.w - b - 5 - (k + 1) * sz - k * gap, y, sz, sz);
}
static void draw_btn(win_t *w, int k, bool act) {
    rect_t r = btn_rect(w, k); int kind = btn_kind(w, k); bool hot = hot_w == w && hot_b == k, down = hot && hot_down;
    u32 fg = act ? cfg.title_fg : cfg.ititle_fg;
    switch (cfg.btn_style) {
    case 0: {
        static const u32 cols[3] = { 0xE0554D, 0x5FB878, 0xE6B450 };
        u32 c = act || hot ? cols[kind] : col_mix(cfg.ititle2, cfg.ititle_fg, 70);
        if (down) c = col_light(c, -50); else if (hot) c = col_light(c, 36);
        gfx_rrect(&screen, r, r.w / 2, col_light(c, 40), c);
        gfx_rframe(&screen, r, r.w / 2, col_light(c, -60));
        if (!hot) return;
        fg = col_light(c, -140); break;
    }
    case 1:
        if (hot) { gfx_fill(&screen, r, down ? col_light(kind ? cfg.accent : 0xD04040, -40) : kind ? cfg.accent : 0xD04040); fg = 0xFFFFFF; }
        break;
    case 2:
        if (hot) fg = down ? col_light(cfg.accent, -60) : cfg.accent;
        break;
    default:
        gfx_fill(&screen, r, cfg.win_bg);
        gfx_bevel(&screen, r, down ? col_light(cfg.win_bg, -110) : col_light(cfg.win_bg, 150), down ? col_light(cfg.win_bg, 150) : col_light(cfg.win_bg, -110));
        fg = cfg.win_fg; break;
    }
    int m = MAX(r.w * 3 / 10, 3); rect_t g = R(r.x + m, r.y + m, r.w - 2 * m, r.h - 2 * m); int x1 = g.x + g.w - 1, y1 = g.y + g.h - 1;
    if (kind == 0) {
        gfx_line(&screen, g.x, g.y, x1, y1, fg); gfx_line(&screen, g.x + 1, g.y, x1, y1 - 1, fg); gfx_line(&screen, g.x, g.y + 1, x1 - 1, y1, fg);
        gfx_line(&screen, x1, g.y, g.x, y1, fg); gfx_line(&screen, x1 - 1, g.y, g.x, y1 - 1, fg); gfx_line(&screen, x1, g.y + 1, g.x + 1, y1, fg);
    } else if (kind == 1) {
        if (w->maximized) { gfx_frame(&screen, R(g.x + 2, g.y, g.w - 2, g.h - 2), fg); gfx_fill(&screen, R(g.x, g.y + 2, g.w - 2, g.h - 2), fg); }
        else { gfx_frame(&screen, g, fg); gfx_fill(&screen, R(g.x, g.y, g.w, 2), fg); }
    } else gfx_fill(&screen, R(g.x, y1 - 1, g.w, 2), fg);
}

/* ---- compositing ---- */
static void draw_win(win_t *w) {
    rect_t o = win_outer(w), save = screen.clip; bool act = w == focus;
    if (rect_empty(rect_isect(save, rect_grow(o, cfg.shadow + cfg.radius + 2)))) return;
    if (!(w->flags & WF_NODECOR) && !rect_in(save, w->r)) {
        int b = bw(w), t = th(w), rt = w->maximized ? 0 : cfg.radius, rb = MIN(rt, b * 2), strip = MAX(b, rb);
        u32 t1 = act ? cfg.title1 : cfg.ititle1, t2 = act ? cfg.title2 : cfg.ititle2, fg = act ? cfg.title_fg : cfg.ititle_fg;
        if (cfg.shadow && !w->maximized) gfx_shadow(&screen, rect_grow(o, -(rt / 2)), cfg.shadow + rt / 2, act ? 120 : 70);
        rect_t top = R(o.x, o.y, o.w, t + b);
        if (b) {                                                   /* side and bottom bands; the bottom corners are rounded */
            gfx_fill(&screen, R(o.x, top.y + top.h, b, o.h - top.h - strip), t2);
            gfx_fill(&screen, R(o.x + o.w - b, top.y + top.h, b, o.h - top.h - strip), t2);
            screen.clip = rect_isect(save, R(o.x, o.y + o.h - strip, o.w, strip));
            gfx_rrect(&screen, o, rb, t2, t2);
            screen.clip = rect_isect(save, R(o.x, top.y + top.h, o.w, o.h - top.h));
            gfx_rframe(&screen, o, rb, cfg.border);
            if (b >= 2) gfx_frame(&screen, rect_grow(w->r, 1), col_mix(t2, cfg.border, 110));
        }
        screen.clip = rect_isect(save, top);
        gfx_rrect(&screen, R(o.x, o.y, o.w, top.h + rt + 1), rt, t1, t2);
        if (cfg.title_gloss) {
            screen.clip = rect_isect(save, R(o.x, o.y, o.w, top.h / 2));
            gfx_rrect_a(&screen, R(o.x, o.y, o.w, top.h + rt + 1), rt, 0xFFFFFF, 34);
            screen.clip = rect_isect(save, top);
        }
        if (b) gfx_rframe(&screen, o, rt, cfg.border);
        int nb = nbtn(w), span = nb ? nb * (btn_size() + 5) + 4 : 0;
        rect_t tr = R(o.x + b + 6 + (cfg.btn_left ? span : 0), o.y + b, o.w - 2 * b - 12 - span, t);
        if (tr.w > 40) { gfx_icon(&screen, tr.x, tr.y + (t - 16) / 2, 16, w->icon); tr.x += 22; tr.w -= 22; }
        if (tr.w > 8) gfx_text_in(&screen, tr, w->title, font_get(cfg.font_face, cfg.title_bold, cfg.font_size), fg, cfg.title_align - 1);
        for (int k = 0; k < nb; k++) draw_btn(w, k, act);
        screen.clip = save;
    }
    gfx_blit(&screen, w->r.x, w->r.y, w->surf, R(0, 0, w->r.w, w->r.h));
    if (w->blink_on) gfx_fill(&screen, rect_isect(caret_rect(w), w->r), w->blink_c);
}
void wm_compose(void) {
    rect_t list[ARRAY_LEN(dmg)]; int n = ndmg;
    if (!n) return;
    memcpy(list, dmg, sizeof list); ndmg = 0;
    for (int k = 0; k < n; k++) {
        rect_t d = list[k]; int start = -1;
        surf_clip(&screen, d);
        for (int i = nwin - 1; i >= 0; i--) if (visible(wins[i]) && rect_in(d, wins[i]->r)) { start = i; break; }   /* everything below is hidden */
        if (start < 0) { gfx_blit(&screen, d.x, d.y, wall, d); desktop_draw(); start = 0; }
        for (int i = start; i < nwin; i++) if (visible(wins[i])) draw_win(wins[i]);
        panel_draw(); menu_draw();
        if (!rect_empty(rect_isect(d, cursor_rect()))) gfx_cursor(&screen, mouse_x, mouse_y, cur_type, cfg.cursor_scale, cfg.cursor_dark);
        surf_unclip(&screen);
        gfx_present(d);
    }
}
void wm_wallpaper_reload(void) {
    if (!wall && !(wall = surf_new(screen.w, screen.h))) panic("not enough memory for the desktop background");
    int W = wall->w, H = wall->h; u32 len = 0;
    gfx_vgrad(wall, R(0, 0, W, H), cfg.desk1, cfg.desk2);
    u8 *d = cfg.wall_mode != 4 && cfg.wallpaper[0] ? vfs_read_all(cfg.wallpaper, &len) : NULL;
    surf_t *img = d ? bmp_decode(d, len) : NULL;
    if (d) kfree(d);
    if (img) {
        int sw = img->w, sh = img->h;
        switch (cfg.wall_mode) {
        case 0:                                                    /* zoom: cover the screen, cropping the excess */
            if ((i64)sw * H > (i64)sh * W) { int cw = MAX((int)((i64)sh * W / H), 1); gfx_scale(wall, R(0, 0, W, H), img, R((sw - cw) / 2, 0, cw, sh)); }
            else { int ch = MAX((int)((i64)sw * H / W), 1); gfx_scale(wall, R(0, 0, W, H), img, R(0, (sh - ch) / 2, sw, ch)); }
            break;
        case 1: gfx_scale(wall, R(0, 0, W, H), img, R(0, 0, sw, sh)); break;
        case 2: gfx_blit(wall, (W - sw) / 2, (H - sh) / 2, img, R(0, 0, sw, sh)); break;
        default: for (int y = 0; y < H; y += sh) for (int x = 0; x < W; x += sw) gfx_blit(wall, x, y, img, R(0, 0, sw, sh)); break;
        }
        surf_free(img);
    }
    wm_damage_all();
}

/* ---- stacking and focus ---- */
static void set_focus(win_t *w) {
    if (focus == w) return;
    if (focus && wm_valid(focus)) { win_damage(focus); focus->redraw = true; }
    focus = w;
    if (w) { win_damage(w); w->redraw = true; }
    panel_damage();
}
static void focus_top(void) {
    win_t *t = NULL;
    for (int i = nwin - 1; i >= 0 && !t; i--) if (visible(wins[i]) && !wins[i]->closing) t = wins[i];
    set_focus(t);
}
static void raise(win_t *w) {
    int i = 0;
    while (i < nwin && wins[i] != w) i++;
    if (i >= nwin - 1) return;
    memmove(wins + i, wins + i + 1, (size_t)(nwin - 1 - i) * sizeof wins[0]); wins[nwin - 1] = w;
    win_damage(w);
}
static win_t *dialog_of(win_t *w) {                                /* the open dialog that blocks w, or w itself */
    for (int guard = 0; guard < MAXWIN; guard++) {
        win_t *c = NULL;
        for (int i = 0; i < nwin && !c; i++) if (wins[i]->parent == w && !wins[i]->closing) c = wins[i];
        if (!c) break;
        w = c;
    }
    return w;
}
/* Take the pointer away from the window that holds it. The button release will never reach that window, so its pressed
   widget is let go here: otherwise a slider or scrollbar would keep following the pointer with no button held. */
static void grab_drop(void) {
    if (grab && wm_valid(grab)) { grab->active = 0; grab->redraw = true; }
    grab = NULL;
}
void wm_switch_ws(int n) {
    n = CLAMP(n, 0, cfg.workspaces - 1);
    if (n == wm_ws) return;
    wm_ws = n; grab_drop(); drag.mode = DR_NONE;
    focus_top(); wm_damage_all(); panel_damage();
}
void wm_activate(win_t *w) {
    if (!wm_valid(w)) return;
    w = dialog_of(w);
    if (!on_ws(w)) wm_switch_ws(w->ws);
    if (w->minimized) { w->minimized = false; w->redraw = true; }
    raise(w); set_focus(w); win_damage(w); panel_damage();
}
void wm_show_desktop(void) {
    bool any = false;
    for (int i = 0; i < nwin; i++) if (on_ws(wins[i]) && !wins[i]->minimized) any = true;
    for (int i = 0; i < nwin; i++) if (on_ws(wins[i])) { wins[i]->minimized = any; if (!any) wins[i]->redraw = true; }
    focus_top(); wm_damage_all(); panel_damage();
}
static void cycle(bool back) {
    if (!back) { for (int i = 0; i < nwin; i++) if (on_ws(wins[i]) && !wins[i]->closing) { wm_activate(wins[i]); return; } return; }
    for (int i = nwin - 1; i > 0; i--) if (on_ws(wins[i]) && !wins[i]->closing) {
        win_t *w = wins[i];
        win_damage(w); memmove(wins + 1, wins, (size_t)i * sizeof wins[0]); wins[0] = w;
        focus_top(); if (focus) wm_activate(focus);
        return;
    }
}

/* ---- window lifetime and geometry ---- */
win_t *win_create(const char *title, int icon, int cw, int ch, win_fn fn, void *data) {
    static int cascade;
    rect_t wa = wm_workarea(); int b = cfg.border_w, t = cfg.title_h;
    if (nwin == MAXWIN) { notify("Too many windows are open"); return NULL; }
    cw = CLAMP(cw, 80, MAX(wa.w - 2 * b, 80)); ch = CLAMP(ch, 40, MAX(wa.h - t - 2 * b, 40));
    win_t *w = kmalloc_try(sizeof *w); surf_t *s = surf_new(cw, ch);
    if (!w || !s) { if (w) kfree(w); if (s) surf_free(s); notify("Not enough memory to open a window"); return NULL; }
    memset(w, 0, sizeof *w);
    int x = wa.x + b + 40 + (cascade % 8) * 28, y = wa.y + t + b + 24 + (cascade % 8) * 28; cascade++;
    if (x + cw > wa.x + wa.w - b) x = MAX(wa.x + b, wa.x + wa.w - b - cw);
    if (y + ch > wa.y + wa.h - b) y = MAX(wa.y + t + b, wa.y + wa.h - b - ch);
    w->id = next_id++; w->icon = icon; w->ws = wm_ws; strlcpy(w->title, title, sizeof w->title);
    w->r = R(x, y, cw, ch); w->surf = s; w->frame = fn; w->data = data;
    w->min_w = MIN(cw, 200); w->min_h = MIN(ch, 120); w->redraw = true;
    gfx_fill(s, R(0, 0, cw, ch), cfg.win_bg);
    wins[nwin] = order[nwin] = w; nwin++;
    set_focus(w); win_damage(w); panel_damage();
    return w;
}
void win_close(win_t *w) { if (wm_valid(w)) w->closing = true; }
void wm_request_close(win_t *w) { if (wm_valid(w) && (!w->query_close || w->query_close(w))) win_close(w); }
static void reap(void) {
    for (int i = 0; i < nwin; i++) {
        win_t *w = wins[i];
        if (!w->closing) continue;
        for (int j = 0; j < nwin; j++) if (wins[j]->parent == w) { wins[j]->closing = true; wins[j]->parent = NULL; }   /* dialogs go with their owner */
        w->closing = false; win_damage(w); w->closing = true;
        if (w->on_close) w->on_close(w);
        int z = 0, o = 0;
        while (wins[z] != w) z++;
        while (order[o] != w) o++;
        memmove(wins + z, wins + z + 1, (size_t)(nwin - 1 - z) * sizeof wins[0]);
        memmove(order + o, order + o + 1, (size_t)(nwin - 1 - o) * sizeof order[0]);
        nwin--;
        menu_win_closed(w->id);
        if (grab == w) grab = NULL;
        if (hover_w == w) hover_w = NULL;
        if (defer_w == w) defer_w = NULL;
        if (hot_w == w) { hot_w = NULL; hot_b = -1; hot_down = false; }
        if (drag.w == w) { drag.mode = DR_NONE; drag.w = NULL; }
        bool had = focus == w;
        if (had) focus = NULL;
        surf_free(w->surf); surf_free(w->shown); kfree(w);
        if (had) focus_top();
        panel_damage();
        i = -1;
    }
}
void win_set_title(win_t *w, const char *title) {
    if (!strcmp(w->title, title)) return;
    strlcpy(w->title, title, sizeof w->title); title_damage(w); panel_damage();
}
void win_set_rect(win_t *w, rect_t c) {
    c.w = CLAMP(c.w, 40, MAX(screen.w, 40)); c.h = CLAMP(c.h, 20, MAX(screen.h, 20));
    if (in_frame == w && (c.w != w->r.w || c.h != w->r.h)) { defer_w = w; defer_r = c; return; }   /* its surface is in use right now */
    win_damage(w);
    if (c.w != w->r.w || c.h != w->r.h) {
        surf_t *s = surf_new(c.w, c.h);
        if (!s) return;
        gfx_fill(s, R(0, 0, c.w, c.h), cfg.win_bg);
        surf_free(w->surf); w->surf = s; w->redraw = true;
    }
    w->r = c; win_damage(w);
}
void win_center(win_t *w) {
    rect_t wa = wm_workarea(), a = w->parent && wm_valid(w->parent) && visible(w->parent) ? win_outer(w->parent) : wa;
    int b = bw(w), t = th(w), x = a.x + (a.w - w->r.w) / 2, y = a.y + (a.h - w->r.h) / 2 + t / 2;
    x = CLAMP(x, wa.x + b, MAX(wa.x + b, wa.x + wa.w - b - w->r.w));
    y = CLAMP(y, wa.y + t + b, MAX(wa.y + t + b, wa.y + wa.h - b - w->r.h));
    win_set_rect(w, R(x, y, w->r.w, w->r.h));
}
void win_maximize(win_t *w, bool on) {
    if (on == w->maximized || (w->flags & (WF_FIXED | WF_DIALOG | WF_NODECOR))) return;
    win_damage(w);
    if (on) {
        rect_t wa = wm_workarea();
        w->restore = w->r; w->maximized = true;
        win_set_rect(w, R(wa.x, wa.y + th(w), wa.w, wa.h - th(w)));
    } else { w->maximized = false; win_set_rect(w, w->restore); }
    panel_damage();
}
void win_minimize(win_t *w) {
    if (!wm_valid(w) || w->minimized || (w->flags & WF_DIALOG)) return;
    win_damage(w); w->minimized = true;
    if (focus == w) focus_top();
    if (grab == w) grab_drop();
    panel_damage();
}
void wm_relayout(void) {
    rect_t wa = wm_workarea(); int last = MAX(cfg.workspaces, 1) - 1; bool moved = wm_ws > last;
    if (moved) wm_ws = last;                                         /* fewer workspaces than before: nothing may be left on one that is gone. The grab and any drag stay: their window moves along with the view */
    for (int i = 0; i < nwin; i++) {
        win_t *w = wins[i]; rect_t r = w->r;
        if (w->ws > last) w->ws = last;
        if (w->maximized) r = R(wa.x, wa.y + th(w), wa.w, wa.h - th(w));
        else { r.y = MAX(r.y, wa.y + th(w) + bw(w)); r.x = CLAMP(r.x, 60 - r.w, screen.w - 60); r.y = MIN(r.y, MAX(wa.y + wa.h - 20, wa.y + th(w) + bw(w))); }
        win_set_rect(w, r); w->redraw = true;
    }
    wm_damage_all();
}
static void snap_half(win_t *w, bool right) {
    rect_t wa = wm_workarea(); int b = cfg.border_w, t = cfg.title_h;
    if (w->flags & (WF_FIXED | WF_DIALOG | WF_NODECOR)) return;
    if (w->maximized) win_maximize(w, false);
    win_set_rect(w, R(wa.x + (right ? wa.w / 2 : 0) + b, wa.y + t + b, wa.w / 2 - 2 * b, wa.h - t - 2 * b));
}

/* ---- event delivery ---- */
/* A tick usually changes a few pixels, a caret or a clock. The picture from before it is kept in w->shown, so that only those go to the screen. */
static bool tick_keep(win_t *w) {
    surf_t *s = w->surf;
    if (!visible(w)) return false;
    if (w->shown && (w->shown->w != s->w || w->shown->h != s->h)) { surf_free(w->shown); w->shown = NULL; }
    if (!w->shown && !(w->shown = surf_new(s->w, s->h))) return false;      /* no memory for it: the whole window is drawn, as for any other event */
    memcpy(w->shown->px, s->px, (size_t)s->w * s->h * 4);
    return true;
}
static rect_t tick_changed(win_t *w, surf_t *was) {
    int x, y, dw, dh; surf_t *s = w->surf, *k = w->shown;
    if (s != was || !k || k->w != s->w || k->h != s->h) return w->r;        /* the frame resized the window: nothing to compare with */
    return px_diff(k->px, s->px, s->w, s->h, &x, &y, &dw, &dh) ? R(w->r.x + x, w->r.y + y, dw, dh) : R(0, 0, 0, 0);
}
static void send(win_t *w, event_t *ev) {
    if (!wm_valid(w) || !w->frame) return;
    surf_t *was = w->surf; bool kept = ev->type == EV_TICK && tick_keep(w);
    rect_t caret = w->blink_r, caret_scr = caret_rect(w);
    for (int pass = 0; pass < 2; pass++) {
        ui_t u; event_t e = *ev;
        if (pass) { memset(&e, 0, sizeof e); e.type = EV_PAINT; }        /* show the state the event just changed */
        e.x = mouse_x - w->r.x; e.y = mouse_y - w->r.y;
        w->redraw = false; w->blink_r = R(0, 0, 0, 0);                   /* a frame that has a caret says so again */
        win_t *prev = in_frame; in_frame = w;
        ui_begin(&u, w, &e); w->frame(w, &u); ui_end(&u);
        in_frame = prev;
        if (!wm_valid(w)) return;
        if (defer_w == w) { defer_w = NULL; win_set_rect(w, defer_r); }
        if (ev->type == EV_PAINT || ev->type == EV_MOVE || ev->type == EV_TICK) break;
    }
    if (visible(w)) wm_damage(kept ? tick_changed(w, was) : w->r);
    if (memcmp(&caret, &w->blink_r, sizeof caret)) {                     /* a caret that moved is lit at once and blinks from now */
        w->blink_t0 = time_ms(); w->blink_on = true;
        if (visible(w)) { wm_damage(caret_scr); wm_damage(caret_rect(w)); }
    }
}
static win_t *win_at(int x, int y, int *part, int *arg) {
    *arg = 0;
    for (int i = nwin - 1; i >= 0; i--) {
        win_t *w = wins[i];
        if (!visible(w) || w->closing) continue;
        rect_t o = win_outer(w); bool rs = resizable(w);
        if (!rect_has(rs ? rect_grow(o, GRIP) : o, x, y)) continue;
        if (rect_has(w->r, x, y)) { *part = P_CLIENT; return w; }
        if (rs) {
            int b = MAX(bw(w), 1), c = 14, e = 0;
            if (x < o.x + b) e |= 1; else if (x >= o.x + o.w - b) e |= 2;
            if (y < o.y + b) e |= 4; else if (y >= o.y + o.h - b) e |= 8;
            if (e) {
                if ((e & 3) && y < o.y + c) e |= 4; else if ((e & 3) && y >= o.y + o.h - c) e |= 8;
                if ((e & 12) && x < o.x + c) e |= 1; else if ((e & 12) && x >= o.x + o.w - c) e |= 2;
                *part = P_EDGE; *arg = e; return w;
            }
        }
        for (int k = 0; k < nbtn(w); k++) if (rect_has(btn_rect(w, k), x, y)) { *part = P_BTN; *arg = k; return w; }
        *part = P_TITLE; return w;
    }
    *part = P_NONE; return NULL;
}
bool wm_mouse_in(win_t *w) {
    int part, arg;
    if (menu_active() || over_panel() || drag.mode) return false;
    return win_at(mouse_x, mouse_y, &part, &arg) == w && part == P_CLIENT;
}
void wm_cursor_for(win_t *w, int type) { if (!drag.mode && !menu_active() && (grab ? grab == w : wm_mouse_in(w))) set_cursor(type); }
static int edge_cursor(int e) { return e == 1 || e == 2 ? CUR_SIZE_H : e == 4 || e == 8 ? CUR_SIZE_V : e == 5 || e == 10 ? CUR_SIZE_D1 : CUR_SIZE_D2; }

static void drag_update(void) {
    win_t *w = drag.w; rect_t wa = wm_workarea(); int dx = mouse_x - drag.ox, dy = mouse_y - drag.oy;
    if (!wm_valid(w)) { drag.mode = DR_NONE; return; }
    if (drag.mode == DR_MOVE) {
        if (w->maximized) {                                        /* pulling a maximised window off the top restores it under the pointer */
            if (iabs(dx) + iabs(dy) < 12) return;
            int rel = (mouse_x - w->r.x) * 100 / MAX(w->r.w, 1); rect_t rs = w->restore;
            win_maximize(w, false);
            win_set_rect(w, R(mouse_x - rs.w * rel / 100, wa.y + th(w) + bw(w), rs.w, rs.h));
            drag.start = w->r; drag.ox = mouse_x; drag.oy = mouse_y;
            return;
        }
        rect_t r = drag.start;
        r.x = CLAMP(r.x + dx, 60 - r.w, screen.w - 60);
        r.y = CLAMP(r.y + dy, wa.y + th(w) + bw(w), MAX(wa.y + wa.h - 20, wa.y + th(w) + bw(w)));
        win_set_rect(w, r);
        return;
    }
    rect_t r = drag.start; int top = wa.y + th(w) + bw(w);
    if (drag.edge & 1) { int nw = MAX(r.w - dx, w->min_w); r.x += r.w - nw; r.w = nw; }
    if (drag.edge & 2) r.w = MAX(r.w + dx, w->min_w);
    if (drag.edge & 4) { int nh = MAX(r.h - dy, w->min_h), ny = r.y + r.h - nh; if (ny < top) { nh -= top - ny; ny = top; } r.y = ny; r.h = nh; }
    if (drag.edge & 8) r.h = MAX(r.h + dy, w->min_h);
    win_set_rect(w, r);
}
static void drag_end(void) {
    win_t *w = drag.w; int mode = drag.mode;
    drag.mode = DR_NONE; drag.w = NULL;
    if (mode != DR_MOVE || !cfg.snap || !wm_valid(w)) return;
    if (mouse_y <= wm_workarea().y) win_maximize(w, true);
    else if (mouse_x <= 0) snap_half(w, false);
    else if (mouse_x >= screen.w - 1) snap_half(w, true);
}
static void mouse_moved(void) {
    int part, arg;
    if (drag.mode) { drag_update(); return; }
    if (menu_active()) { set_cursor(CUR_ARROW); menu_mouse(EV_MOVE, 0); return; }
    if (grab) { event_t e = { .type = EV_MOVE }; send(grab, &e); return; }
    win_t *w = over_panel() ? NULL : win_at(mouse_x, mouse_y, &part, &arg);
    if (!w) part = P_NONE;
    if (!hot_down) {
        win_t *hw = part == P_BTN ? w : NULL; int hb = part == P_BTN ? arg : -1;
        if (hw != hot_w || hb != hot_b) { if (hot_w && wm_valid(hot_w)) title_damage(hot_w); hot_w = hw; hot_b = hb; if (hw) title_damage(hw); }
    }
    win_t *cw = part == P_CLIENT ? w : NULL;
    if (hover_w && hover_w != cw && wm_valid(hover_w)) hover_w->redraw = true;      /* drop its hover highlights */
    hover_w = cw;
    if (cw) {
        if (cfg.focus_follows && cw != focus && !mouse_b && dialog_of(cw) == cw) set_focus(cw);
        event_t e = { .type = EV_MOVE }; send(cw, &e);
        return;
    }
    set_cursor(part == P_EDGE ? edge_cursor(arg) : CUR_ARROW);
    if (over_panel()) panel_mouse(EV_MOVE, 0);
    else if (!w) desktop_mouse(EV_MOVE, 0, 0);
}
static void mouse_down(int btn) {
    int part, arg, clicks = 1; u64 now = time_ms();
    if (btn == 1) {
        if (last_click && now - last_click < (u64)cfg.dbl_ms && iabs(mouse_x - last_cx) < 6 && iabs(mouse_y - last_cy) < 6) { clicks = 2; last_click = 0; }
        else last_click = now;
        last_cx = mouse_x; last_cy = mouse_y;
    }
    if (drag.mode) return;
    if (menu_active()) { menu_mouse(EV_DOWN, btn); return; }
    if (grab) { event_t e = { .type = EV_DOWN, .btn = btn, .clicks = 1 }; send(grab, &e); return; }
    if (over_panel()) { panel_mouse(EV_DOWN, btn); return; }
    win_t *w = win_at(mouse_x, mouse_y, &part, &arg);
    if (!w) { desktop_mouse(EV_DOWN, btn, clicks); return; }
    if (dialog_of(w) != w) { wm_activate(w); return; }             /* blocked by its dialog: bring that forward instead */
    wm_activate(w);
    if (!wm_valid(w)) return;
    if (part == P_CLIENT && !(btn == 1 && (kbd_mods & MOD_ALT) && !(w->flags & WF_NODECOR))) {
        grab = w; grab_btn = btn;
        event_t e = { .type = EV_DOWN, .btn = btn, .clicks = clicks }; send(w, &e);
        return;
    }
    if (btn == 2 && part != P_CLIENT) { wm_window_menu(w, mouse_x, mouse_y); return; }
    if (btn != 1) return;
    if (part == P_BTN) { if (hot_w && hot_w != w && wm_valid(hot_w)) title_damage(hot_w); hot_w = w; hot_b = arg; hot_down = true; title_damage(w); return; }
    if (part == P_EDGE) { drag.mode = DR_RESIZE; drag.edge = arg; drag.ox = mouse_x; drag.oy = mouse_y; drag.w = w; drag.start = w->r; return; }
    if (part == P_TITLE && clicks == 2) { win_maximize(w, !w->maximized); return; }
    drag.mode = DR_MOVE; drag.edge = 0; drag.ox = mouse_x; drag.oy = mouse_y; drag.w = w; drag.start = w->r;
}
static void btn_action(win_t *w, int kind) { if (kind == 0) wm_request_close(w); else if (kind == 1) win_maximize(w, !w->maximized); else win_minimize(w); }
static void mouse_up(int btn) {
    int part, arg;
    if (drag.mode) { if (btn == 1) drag_end(); return; }
    if (hot_down && btn == 1) {
        win_t *w = hot_w; int k = hot_b;
        hot_down = false; hot_w = NULL; hot_b = -1;
        if (!wm_valid(w)) return;
        title_damage(w);
        if (!over_panel() && win_at(mouse_x, mouse_y, &part, &arg) == w && part == P_BTN && arg == k) btn_action(w, btn_kind(w, k));
        return;
    }
    if (grab) { win_t *g = grab; if (btn == grab_btn) grab = NULL; event_t e = { .type = EV_UP, .btn = btn }; send(g, &e); return; }
    if (menu_active()) { menu_mouse(EV_UP, btn); return; }
    if (over_panel()) { panel_mouse(EV_UP, btn); return; }
    desktop_mouse(EV_UP, btn, 0);
}
static void mouse_wheel(int amount) {
    int part, arg;
    if (drag.mode) return;
    if (menu_active()) { menu_mouse(EV_WHEEL, amount); return; }
    if (over_panel()) { panel_mouse(EV_WHEEL, amount); return; }
    win_t *w = grab ? grab : win_at(mouse_x, mouse_y, &part, &arg);
    if (w && (grab || part == P_CLIENT) && dialog_of(w) == w) { event_t e = { .type = EV_WHEEL, .wheel = amount }; send(w, &e); }
}
static void key_event(kev_t *k) {
    u16 c = k->code; u8 m = k->mods;
    if (c == K_SUPER) { if (k->down) super_clean = true; else if (super_clean) { super_clean = false; panel_menu(0); } return; }
    if (!k->down) {
        if (c == ' ') mk_btn &= ~1; else if (c == '/') mk_btn &= ~2;
        /* Native widgets are press-only. An opted-in focused client may
         * also consume releases; never redirect shell/menu keystrokes. */
        if (!menu_active() && !mouse_keys && focus && wm_valid(focus) &&
            (focus->flags & WF_KEYUP) && visible(focus)) {
            event_t e = { .type = EV_KEYUP, .key = c, .mods = m };
            send(focus, &e);
        }
        return;
    }
    super_clean = false;
    if (mouse_keys && !(m & (MOD_CTRL | MOD_ALT | MOD_SUPER))) {
        int step = (m & MOD_SHIFT) ? 1 : 12;
        switch (c) {
        case K_LEFT: mk_dx -= step; return;  case K_RIGHT: mk_dx += step; return;
        case K_UP: mk_dy -= step; return;    case K_DOWN: mk_dy += step; return;
        case ' ': mk_btn |= 1; return;       case '/': mk_btn |= 2; return;
        case 27: mouse_keys = false; mk_btn = 0; notify("Mouse keys are off"); return;
        }
    }
    if (menu_active()) { menu_key(c); return; }                    /* before the shortcuts: nothing may change underneath an open menu */
    if ((m & MOD_CTRL) && (m & MOD_ALT)) {
        switch (c) {
        case K_LEFT: wm_switch_ws((wm_ws + cfg.workspaces - 1) % cfg.workspaces); return;
        case K_RIGHT: wm_switch_ws((wm_ws + 1) % cfg.workspaces); return;
        case 't': app_launch(APP_TERM, NULL); return;
        case 'd': wm_show_desktop(); return;
        case 's': wm_screenshot(); return;
        case K_DEL: app_launch(APP_POWER, NULL); return;
        case 'm':
            mouse_keys = !mouse_keys; mk_btn = 0;
            notify(mouse_keys ? "Mouse keys are on: arrows move the pointer, Space clicks, / right-clicks, Esc leaves" : "Mouse keys are off");
            return;
        }
    } else if (m & MOD_ALT) {
        bool fw = focus && wm_valid(focus) && visible(focus);
        switch (c) {
        case '\t': cycle((m & MOD_SHIFT) != 0); return;
        case K_F1: panel_menu(0); return;
        case K_F2: app_launch(APP_RUN, NULL); return;
        case K_F4: if (fw) wm_request_close(focus); return;
        case K_F9: if (fw) win_minimize(focus); return;
        case K_F10: if (fw) win_maximize(focus, !focus->maximized); return;
        }
    } else if (m & MOD_SUPER) {
        bool fw = focus && wm_valid(focus) && visible(focus);
        switch (c) {
        case K_UP: if (fw) win_maximize(focus, true); return;
        case K_DOWN: if (fw) { if (focus->maximized) win_maximize(focus, false); else win_minimize(focus); } return;
        case K_LEFT: if (fw) snap_half(focus, false); return;
        case K_RIGHT: if (fw) snap_half(focus, true); return;
        case 'e': app_launch(APP_FILES, NULL); return;
        case 'r': app_launch(APP_RUN, NULL); return;
        case 'd': wm_show_desktop(); return;
        }
    }
    if (focus && wm_valid(focus) && visible(focus)) { event_t e = { .type = EV_KEY, .key = c, .mods = m }; send(focus, &e); }
}
void wm_input(void) {
    int dx, dy, fdx, fdy, b, wheel; kev_t k;
    mouse_get(&dx, &dy, &fdx, &fdy, &b, &wheel);
    for (int n = 0; n < 8 && kbd_get(&k); n++) {
        key_event(&k);
        if (k.down && k.code == '\n') break;  /* let the submitted command run before consuming typeahead */
    }
    if (mouse_keys) { if (iabs(mk_dx) + iabs(mk_dy) > 10) { fdx += mk_dx; fdy += mk_dy; } dx += mk_dx; dy += mk_dy; b |= mk_btn; }
    mk_dx = mk_dy = 0;
    if (cfg.left_handed) b = (b & 4) | ((b & 1) << 1) | ((b & 2) >> 1);
    if (cfg.wheel_reverse) wheel = -wheel;
    if (dx || dy) {
        if (!cfg.mouse_accel) fdx = fdy = 0;                          /* fast movement counts twice; the driver decides what was fast */
        acc_x += (dx + fdx) * cfg.mouse_speed; acc_y += (dy + fdy) * cfg.mouse_speed;
        int nx = CLAMP(mouse_x + acc_x / 10, 0, screen.w - 1), ny = CLAMP(mouse_y + acc_y / 10, 0, screen.h - 1);
        acc_x %= 10; acc_y %= 10;
        if (nx != mouse_x || ny != mouse_y) { wm_damage(cursor_rect()); mouse_x = nx; mouse_y = ny; wm_damage(cursor_rect()); mouse_moved(); }
    }
    for (int i = 0; i < 3; i++) if ((b ^ mouse_b) & (1 << i)) {
        mouse_b ^= 1 << i;
        if (mouse_b & (1 << i)) mouse_down(i + 1); else mouse_up(i + 1);
    }
    if (wheel) mouse_wheel(wheel);
}
void wm_tick(void) {
    reap();
    u64 now = time_ms();
    for (int i = 0; i < nwin; i++) {
        win_t *w = wins[i];
        if (w->closing) continue;
        if (!w->tick_ms && w->shown) { surf_free(w->shown); w->shown = NULL; }      /* a window that stopped ticking does not keep a second picture */
        if (w->tick_ms && now >= w->next_tick) { w->next_tick = now + w->tick_ms; event_t e = { .type = EV_TICK }; send(w, &e); }
        else if (w->redraw && !w->minimized) { event_t e = { .type = EV_PAINT }; send(w, &e); }
        if (!rect_empty(w->blink_r) && visible(w) && caret_lit(now, w->blink_t0) != w->blink_on) { w->blink_on = !w->blink_on; wm_damage(caret_rect(w)); }
    }
    panel_tick();
    reap();
}
/* When wm_tick next has work that no input brings; 0 for at once. Call it between wm_tick and wm_compose: a pass that left
   something to draw is followed by another straight away, because what it changed may concern a part that had already had its turn
   (a window closed by the last reap changes the task list). The desktop sleeps only after a pass in which nothing happened. */
u64 wm_next_wake(void) {
    u64 t = ndmg ? 0 : panel_next_wake(), now = time_ms();
    for (int i = 0; i < nwin && t; i++) {
        win_t *w = wins[i];
        if (w->closing || (w->redraw && !w->minimized && w->frame)) t = 0;   /* left over from this pass: a frame asked another window to repaint */
        else {
            if (w->tick_ms) t = MIN(t, w->next_tick);
            if (!rect_empty(w->blink_r) && visible(w)) t = caret_lit(now, w->blink_t0) != w->blink_on ? 0 : MIN(t, caret_next_ms(now, w->blink_t0));   /* 0: it changed since wm_tick looked */
        }
    }
    return t;
}
static bool wm_started;
bool wm_initialized(void) { return wm_started; }
void wm_init(void) {
    mouse_x = screen.w / 2; mouse_y = screen.h / 2;
    wm_wallpaper_reload();
    wm_started = true;
}

/* ---- window menu, screenshots ---- */
static mitem_t wmenu[8], wsub[6]; static char wsub_lbl[6][20]; static int wmenu_id;
static void wmenu_cb(int id, void *ctx) {
    win_t *w = NULL;
    for (int i = 0; i < nwin; i++) if (wins[i]->id == wmenu_id && !wins[i]->closing) w = wins[i];
    if (!w) return;
    if (id == 1) win_maximize(w, !w->maximized);
    else if (id == 2) win_minimize(w);
    else if (id == 3) { w->flags ^= WF_ALLWS; if (!(w->flags & WF_ALLWS)) w->ws = wm_ws; panel_damage(); }
    else if (id == 4) wm_request_close(w);
    else if (id >= 10 && id < 10 + cfg.workspaces && w->ws != id - 10) {
        win_damage(w); w->ws = id - 10; w->flags &= ~WF_ALLWS;
        if (focus == w) focus_top();
        wm_damage_all(); panel_damage();
    }
}
void wm_window_menu(win_t *w, int x, int y) {
    int n = 0; bool dlg = w->flags & WF_DIALOG, fixed = w->flags & (WF_FIXED | WF_DIALOG);
    wmenu_id = w->id;
    wmenu[n++] = (mitem_t){ w->maximized ? "Restore" : "Maximize", IC_WINDOW, 1, NULL, 0, fixed ? MI_DISABLED : 0 };
    wmenu[n++] = (mitem_t){ "Minimize", -1, 2, NULL, 0, dlg ? MI_DISABLED : 0 };
    for (int i = 0; i < cfg.workspaces; i++) {
        ksnprintf(wsub_lbl[i], sizeof wsub_lbl[i], "Workspace %d", i + 1);
        wsub[i] = (mitem_t){ wsub_lbl[i], -1, 10 + i, NULL, 0, w->ws == i && !(w->flags & WF_ALLWS) ? MI_CHECKED : 0 };
    }
    wmenu[n++] = (mitem_t){ "Move to", IC_DESKTOP, 0, wsub, cfg.workspaces, dlg ? MI_DISABLED : 0 };
    wmenu[n++] = (mitem_t){ "On all workspaces", -1, 3, NULL, 0, dlg ? MI_DISABLED : (w->flags & WF_ALLWS) ? MI_CHECKED : 0 };
    wmenu[n++] = (mitem_t){ NULL, -1, 0, NULL, 0, MI_SEP };
    wmenu[n++] = (mitem_t){ "Close", IC_DELETE, 4, NULL, 0, 0 };
    menu_popup(x, y, wmenu, n, wmenu_cb, NULL);
}
void wm_screenshot(void) {
    u32 len; char path[96], msg[160]; struct datetime t;
    u8 *d = bmp_encode(&screen, &len);
    if (!d) { notify("Not enough memory for a screenshot"); return; }
    epoch_to_date(clock_epoch(), &t);
    vfs_mkdir("/home"); vfs_mkdir("/home/Pictures");
    ksnprintf(path, sizeof path, "/home/Pictures/screenshot-%04d%02d%02d-%02d%02d%02d.bmp", t.year, t.mon, t.day, t.hour, t.min, t.sec);
    int r = vfs_write_all(path, d, len);
    kfree(d);
    if (r) ksnprintf(msg, sizeof msg, "Screenshot failed: %s", ffs_strerror(r)); else ksnprintf(msg, sizeof msg, "Screenshot saved as %s", path);
    notify(msg);
}
