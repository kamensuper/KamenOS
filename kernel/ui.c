/* KamenOS - immediate-mode widget toolkit, clipboard, directory listing helper and the common dialogs */
#include "desk.h"

static char *clip; static int clip_n;
void clip_set(const char *s, int len) {
    char *n = kmalloc_try((size_t)len + 1);
    if (!n) return;
    memcpy(n, s, (size_t)len); n[len] = 0;
    if (clip) kfree(clip);
    clip = n; clip_n = len;
}
const char *clip_get(int *len) { if (len) *len = clip_n; return clip ? clip : ""; }

font_t *ui_font(void) { return font_get(cfg.font_face, false, cfg.font_size); }
font_t *ui_bold(void) { return font_get(cfg.font_face, true, cfg.font_size); }
u32 ui_sel_fg(void) { return col_luma(cfg.accent) > 150 ? 0xFF000000u : 0xFFFFFFFFu; }
static u32 c_border(void) { return col_mix(cfg.win_bg, cfg.win_fg, 96); }
static u32 c_dim(void) { return col_mix(cfg.win_bg, cfg.win_fg, 140); }

/* widgets are identified by where they are, so focus survives other widgets appearing and disappearing */
static int wid(rect_t r) { u32 h = (u32)r.x * 73856093u ^ (u32)r.y * 19349663u ^ (u32)r.w * 83492791u ^ (u32)r.h * 2971215073u; return (int)((h & 0x7FFFFFFEu) | 1); }
static bool is_tab(ui_t *u) { return u->ev.type == EV_KEY && u->ev.key == '\t' && !(u->ev.mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)); }
static void take_focus(win_t *w, int id) { w->focus = id; w->caret = -1; w->tscroll = 0; }
bool ui_key(ui_t *u, u16 key, u8 mods) {
    if (u->ev.type != EV_KEY || u->ev.key != key || u->used || (u->ev.mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) != mods) return false;
    u->used = true; return true;
}

void ui_begin(ui_t *u, win_t *w, event_t *ev) {
    memset(u, 0, sizeof *u);
    u->w = w; u->s = w->surf; u->ev = *ev; u->mx = ev->x; u->my = ev->y; u->W = w->r.w; u->H = w->r.h; u->cursor = CUR_ARROW;
    u->f = ui_font(); u->fb = ui_bold();
    u->hover = w->active || wm_mouse_in(w);
    surf_unclip(u->s);
    gfx_fill(u->s, R(0, 0, u->W, u->H), cfg.win_bg);
}
void ui_end(ui_t *u) {
    win_t *w = u->w;
    if (u->ev.type == EV_UP && u->ev.btn == 1) w->active = 0;
    if (u->ev.type == EV_DOWN && u->ev.btn == 1 && !u->focus_claimed) w->focus = 0;
    if (is_tab(u) && !u->used && !u->tab_done && u->tab_first) {             /* nothing was focused, or the focus has to wrap around */
        if (u->ev.mods & MOD_SHIFT) take_focus(w, u->tab_last); else take_focus(w, u->tab_first);
    }
    surf_unclip(u->s);
    wm_cursor_for(w, u->cursor);
}
/* The caret is not drawn into the window's picture: the window manager shows and hides it, so a blink costs a few pixels and no frame. */
void ui_caret(ui_t *u, rect_t r, u32 c) { u->w->blink_r = rect_isect(r, u->s->clip); u->w->blink_c = c; }
/* called by every widget that can hold the keyboard focus, in drawing order */
static void focusable(ui_t *u, int id) {
    win_t *w = u->w;
    if (!u->tab_first) u->tab_first = id;
    if (is_tab(u) && !u->used && !u->tab_done) {
        if (u->ev.mods & MOD_SHIFT) { if (w->focus == id && u->tab_last) { take_focus(w, u->tab_last); u->tab_done = true; } }
        else if (u->tab_take) { take_focus(w, id); u->tab_take = false; u->tab_done = true; }
        else if (w->focus == id) u->tab_take = true;
    }
    u->tab_last = id;
}
static bool is_hot(ui_t *u, rect_t r, int id) { return rect_has(r, u->mx, u->my) && (u->w->active == id || (!u->w->active && u->hover)); }
/* press-and-release behaviour shared by the clickable widgets; returns true on a completed click */
static bool behave(ui_t *u, rect_t r, int id, bool *held) {
    win_t *w = u->w; bool in = rect_has(r, u->mx, u->my), click = false;
    if (u->ev.type == EV_DOWN && u->ev.btn == 1 && !u->used && in) { w->active = id; u->used = true; }
    if (u->ev.type == EV_UP && u->ev.btn == 1 && w->active == id) { u->used = true; click = in; }
    if (held) *held = w->active == id && in && !click;
    return click;
}
bool ui_clicked(ui_t *u, rect_t r, int btn) {
    if (u->ev.type != EV_DOWN || u->ev.btn != btn || u->used || !rect_has(r, u->mx, u->my)) return false;
    u->used = true; return true;
}

void ui_focus(win_t *w, rect_t r) { take_focus(w, wid(r)); }
bool ui_focused(win_t *w, rect_t r) { return w->focus == wid(r); }

/* ---- text ---- */
int text_wrap(surf_t *s, rect_t r, const char *t, u32 col, font_t *f) {
    int y = r.y, lh = font_h(f) + 2;
    while (*t) {
        const char *nl = strchr(t, '\n'); int avail = nl ? (int)(nl - t) : (int)strlen(t), n = MIN(text_fit(f, t, r.w), avail);
        if (n < avail) { int k = n; while (k > 0 && t[k] != ' ') k--; if (k > 0) n = k; else if (!n) n = utf8_next(t, 0); }
        if (s && n) gfx_textn(s, r.x, y, t, n, f, col);
        y += lh; t += n;
        if (*t == '\n') t++; else while (*t == ' ') t++;
    }
    return y - r.y;
}
int ui_wrap(ui_t *u, rect_t r, const char *text, u32 col, font_t *f) {
    rect_t save = u->s->clip; u->s->clip = rect_isect(save, r);
    int h = text_wrap(u->s, r, text, col, f);
    u->s->clip = save;
    return h;
}
void ui_label_c(ui_t *u, rect_t r, const char *text, int align, u32 col, font_t *f) { gfx_text_in(u->s, r, text, f, col, align); }
void ui_label(ui_t *u, rect_t r, const char *text, int align) { gfx_text_in(u->s, r, text, u->f, cfg.win_fg, align); }

/* ---- simple widgets ---- */
static void draw_face(ui_t *u, rect_t r, bool hot, bool held) {
    u32 bg = cfg.win_bg, top = col_light(bg, hot ? 46 : 26), bot = col_light(bg, hot ? -4 : -18);
    if (held) { top = col_light(bg, -36); bot = col_light(bg, -14); }
    gfx_rrect(u->s, r, cfg.widget_radius, top, bot);
    gfx_rframe(u->s, r, cfg.widget_radius, hot || held ? col_mix(c_border(), cfg.accent, 170) : c_border());
}
bool ui_button(ui_t *u, rect_t r, const char *text) {
    int id = wid(r); bool held, click = behave(u, r, id, &held);
    draw_face(u, r, is_hot(u, r, id), held);
    gfx_text_in(u->s, R(r.x + 4, r.y + (held ? 1 : 0), r.w - 8, r.h), text, u->f, cfg.win_fg, 0);
    return click;
}
bool ui_icon_button(ui_t *u, rect_t r, int icon, const char *text) {
    int id = wid(r); bool held, click = behave(u, r, id, &held), hot = is_hot(u, r, id);
    if (hot || held) draw_face(u, r, hot, held);
    if (!text || !*text) { gfx_icon(u->s, r.x + (r.w - 16) / 2, r.y + (r.h - 16) / 2 + (held ? 1 : 0), 16, icon); return click; }
    gfx_icon(u->s, r.x + 6, r.y + (r.h - 16) / 2 + (held ? 1 : 0), 16, icon);
    gfx_text_in(u->s, R(r.x + 26, r.y + (held ? 1 : 0), r.w - 30, r.h), text, u->f, cfg.win_fg, -1);
    return click;
}
bool ui_check(ui_t *u, rect_t r, const char *text, int *v) {
    int id = wid(r); bool held, click = behave(u, r, id, &held), hot = is_hot(u, r, id);
    rect_t b = R(r.x, r.y + (r.h - 16) / 2, 16, 16);
    if (click) *v = !*v;
    gfx_rrect(u->s, b, MIN(cfg.widget_radius, 3), *v ? cfg.accent : cfg.base_bg, *v ? cfg.accent : cfg.base_bg);
    gfx_rframe(u->s, b, MIN(cfg.widget_radius, 3), hot ? cfg.accent : c_border());
    if (*v) gfx_check(u->s, b.x + 1, b.y + 1, 14, ui_sel_fg());
    gfx_text_in(u->s, R(r.x + 23, r.y, r.w - 23, r.h), text, u->f, cfg.win_fg, -1);
    return click;
}
bool ui_radio(ui_t *u, rect_t r, const char *text, int *v, int val) {
    int id = wid(r); bool held, click = behave(u, r, id, &held), hot = is_hot(u, r, id);
    rect_t b = R(r.x, r.y + (r.h - 16) / 2, 16, 16);
    bool changed = click && *v != val;
    if (click) *v = val;
    gfx_rrect(u->s, b, 8, cfg.base_bg, cfg.base_bg);
    gfx_rframe(u->s, b, 8, hot ? cfg.accent : c_border());
    if (*v == val) gfx_rrect(u->s, R(b.x + 4, b.y + 4, 8, 8), 4, cfg.accent, cfg.accent);
    gfx_text_in(u->s, R(r.x + 23, r.y, r.w - 23, r.h), text, u->f, cfg.win_fg, -1);
    return changed;
}
bool ui_slider(ui_t *u, rect_t r, int *v, int lo, int hi) {
    win_t *w = u->w; int id = wid(r), old = *v, span = MAX(r.w - 12, 1), range = MAX(hi - lo, 1);
    behave(u, r, id, NULL);
    if (w->active == id && (u->ev.type == EV_MOVE || u->ev.type == EV_DOWN)) *v = lo + (CLAMP(u->mx - r.x - 6, 0, span) * range + span / 2) / span;
    *v = CLAMP(*v, lo, hi);
    int kx = r.x + (*v - lo) * span / range, cy = r.y + r.h / 2;
    gfx_rrect(u->s, R(r.x, cy - 2, r.w, 5), 2, col_light(cfg.win_bg, -40), col_light(cfg.win_bg, -22));
    gfx_rrect(u->s, R(r.x, cy - 2, kx - r.x + 6, 5), 2, cfg.accent, cfg.accent);
    rect_t k = R(kx, cy - 9, 12, 18);
    draw_face(u, k, is_hot(u, r, id) || w->active == id, false);
    return *v != old;
}
void ui_progress(ui_t *u, rect_t r, u64 v, u64 max, u32 col) {
    gfx_rrect(u->s, r, cfg.widget_radius, col_light(cfg.win_bg, -34), col_light(cfg.win_bg, -18));
    if (max && v) {
        int fw = (int)(MIN(v, max) * (u64)(r.w - 2) / max);
        if (fw > 0) gfx_rrect(u->s, R(r.x + 1, r.y + 1, MAX(fw, MIN(4, r.w - 2)), r.h - 2), MAX(cfg.widget_radius - 1, 0), col_light(col, 40), col);
    }
    gfx_rframe(u->s, r, cfg.widget_radius, c_border());
}
void ui_sunken(ui_t *u, rect_t r, u32 bg) { gfx_fill(u->s, r, bg); gfx_frame(u->s, r, c_border()); }
void ui_group(ui_t *u, rect_t r, const char *title) {
    int fh = font_h(u->fb), tw = text_w(u->fb, title);
    gfx_rframe(u->s, R(r.x, r.y + fh / 2, r.w, r.h - fh / 2), cfg.widget_radius, c_border());
    gfx_fill(u->s, R(r.x + 10, r.y, tw + 10, fh), cfg.win_bg);
    gfx_text(u->s, r.x + 15, r.y, title, u->fb, cfg.win_fg);
}
bool ui_tabs(ui_t *u, rect_t r, const char *const *names, int n, int *cur) {
    int x = r.x + 4; bool changed = false; u32 line = c_border();
    gfx_fill(u->s, R(r.x, r.y + r.h - 1, r.w, 1), line);
    for (int i = 0; i < n; i++) {
        int tw = text_w(u->f, names[i]) + 24; rect_t hit = R(x, r.y, tw, r.h);
        if (ui_clicked(u, hit, 1) && *cur != i) { *cur = i; changed = true; }
        bool on = i == *cur, hot = !on && u->hover && !u->w->active && rect_has(hit, u->mx, u->my);
        rect_t t = on ? R(x, r.y, tw, r.h) : R(x, r.y + 3, tw, r.h - 4);
        gfx_fill(u->s, t, on ? cfg.win_bg : col_light(cfg.win_bg, hot ? -8 : -24));
        gfx_fill(u->s, R(t.x, t.y, 1, t.h), line); gfx_fill(u->s, R(t.x + t.w - 1, t.y, 1, t.h), line);
        gfx_fill(u->s, R(t.x, t.y, t.w, on ? 2 : 1), on ? cfg.accent : line);
        gfx_text_in(u->s, R(t.x + 4, t.y + 1, t.w - 8, t.h - 1), names[i], on ? u->fb : u->f, on ? cfg.win_fg : c_dim(), 0);
        x += tw + 2;
    }
    return changed;
}
static int sb_grab;
bool ui_vscroll(ui_t *u, rect_t r, int *pos, int total, int page) {
    win_t *w = u->w; int id = wid(r), max = MAX(total - page, 0), old = *pos;
    *pos = CLAMP(*pos, 0, max);
    gfx_fill(u->s, r, col_light(cfg.win_bg, -18));
    if (max > 0 && r.h > 12) {
        int thumb = CLAMP((int)((i64)r.h * page / total), MIN(24, r.h), r.h), span = r.h - thumb;
        int ty = r.y + (int)((i64)*pos * span / max);
        if (u->ev.type == EV_DOWN && u->ev.btn == 1 && !u->used && rect_has(r, u->mx, u->my)) {
            u->used = true; w->active = id;
            sb_grab = u->my >= ty && u->my < ty + thumb ? u->my - ty : thumb / 2;      /* a click on the track brings the thumb under the pointer */
        }
        if (w->active == id && span > 0 && (u->ev.type == EV_MOVE || u->ev.type == EV_DOWN)) {
            *pos = (int)((i64)(CLAMP(u->my - sb_grab, r.y, r.y + span) - r.y) * max / span);
            ty = r.y + (int)((i64)*pos * span / max);
        }
        bool hot = w->active == id || is_hot(u, r, id);
        gfx_rrect(u->s, R(r.x + 2, ty + 1, r.w - 4, thumb - 2), MIN(cfg.widget_radius, (r.w - 4) / 2), hot ? cfg.accent : c_dim(), hot ? cfg.accent : c_dim());
    }
    return *pos != old;
}

/* ---- single-line text field ---- */
bool ui_text(ui_t *u, rect_t r, char *buf, int cap) {
    win_t *w = u->w; int id = wid(r), len = (int)strlen(buf); bool enter = false;
    rect_t in = R(r.x + 5, r.y + 2, r.w - 10, r.h - 4);
    focusable(u, id);
    if (is_hot(u, r, id)) u->cursor = CUR_IBEAM;
    if (u->ev.type == EV_DOWN && u->ev.btn == 1 && !u->used && rect_has(r, u->mx, u->my)) {
        u->used = true; u->focus_claimed = true;
        if (w->focus != id) take_focus(w, id);
        w->caret = text_fit(u->f, buf, MAX(u->mx - in.x + w->tscroll + 3, 0));
    }
    bool focused = w->focus == id;
    if (focused) {
        if (w->caret < 0 || w->caret > len) w->caret = len;
        if (u->ev.type == EV_KEY && !u->used) {
            u16 k = u->ev.key; bool ctrl = u->ev.mods & MOD_CTRL, alt = u->ev.mods & (MOD_ALT | MOD_SUPER); int c = w->caret;
            u->used = true;
            if (ctrl && k == 'v') {
                int pl; const char *p = clip_get(&pl);
                for (int i = 0; i < pl && p[i] != '\n' && p[i] != '\r'; i = utf8_next(p, i)) {
                    int n = utf8_next(p, i) - i;
                    if (len + n >= cap) break;
                    memmove(buf + c + n, buf + c, (size_t)(len - c + 1)); memcpy(buf + c, p + i, (size_t)n); c += n; len += n;
                }
            }
            else if (ctrl && k == 'c') clip_set(buf, len);
            else if (ctrl && k == 'x') { clip_set(buf, len); buf[0] = 0; len = c = 0; }
            else if (ctrl && k == 'u') { buf[0] = 0; len = c = 0; }
            else if (k == '\n') enter = true;
            else if (k == '\b') { if (c > 0) { int p = utf8_prev(buf, c); memmove(buf + p, buf + c, (size_t)(len - c + 1)); len -= c - p; c = p; } }
            else if (k == K_DEL) { if (c < len) { int n = utf8_next(buf, c); memmove(buf + c, buf + n, (size_t)(len - n + 1)); len -= n - c; } }
            else if (k == K_LEFT) c = utf8_prev(buf, c);
            else if (k == K_RIGHT) c = utf8_next(buf, c);
            else if (k == K_HOME) c = 0;
            else if (k == K_END) c = len;
            else if (k >= 32 && k < 0xE000 && k != 127 && !ctrl && !alt) {
                char enc[4]; int n = utf8_enc(enc, k);
                if (len + n < cap) { memmove(buf + c + n, buf + c, (size_t)(len - c + 1)); memcpy(buf + c, enc, (size_t)n); c += n; len += n; }
            }
            else u->used = false;                                  /* Tab, Esc, function keys and the like are left for others */
            w->caret = c;
        }
        int cx = text_wn(u->f, buf, w->caret);
        if (cx - w->tscroll > in.w - 2) w->tscroll = cx - in.w + 2;
        if (cx - w->tscroll < 0) w->tscroll = cx;
    }
    gfx_rrect(u->s, r, MIN(cfg.widget_radius, 3), cfg.base_bg, cfg.base_bg);
    gfx_rframe(u->s, r, MIN(cfg.widget_radius, 3), focused ? cfg.accent : c_border());
    rect_t save = u->s->clip; u->s->clip = rect_isect(save, in);
    int x = in.x - (focused ? w->tscroll : 0), y = r.y + (r.h - font_h(u->f)) / 2;
    gfx_text(u->s, x, y, buf, u->f, cfg.base_fg);
    if (focused) gfx_fill(u->s, R(x + text_wn(u->f, buf, w->caret), y, 1, font_h(u->f)), cfg.base_fg);
    u->s->clip = save;
    return enter;
}

/* ---- drop-down list: the choices are shown as a popup menu, the answer arrives on a later frame ---- */
static mitem_t combo_items[40];
static void combo_cb(int id, void *ctx) {
    for (int i = 0; i < wm_count(); i++) {
        win_t *w = wm_get(i);
        if (w->id == (int)(intptr_t)ctx) { w->combo_val = id; w->combo_set = true; w->redraw = true; }
    }
}
bool ui_combo(ui_t *u, rect_t r, const char *const *items, int n, int *v) {
    win_t *w = u->w; int id = wid(r); bool held, changed = false;
    if (w->combo_set && w->combo_id == id) {
        w->combo_set = false;
        if (w->combo_val >= 0 && w->combo_val < n && w->combo_val != *v) { *v = w->combo_val; changed = true; }
    }
    bool click = behave(u, r, id, &held);
    draw_face(u, r, is_hot(u, r, id), held);
    gfx_text_in(u->s, R(r.x + 8, r.y, r.w - 30, r.h), *v >= 0 && *v < n ? items[*v] : "", u->f, cfg.win_fg, -1);
    gfx_arrow(u->s, r.x + r.w - 13, r.y + r.h / 2, 5, 2, cfg.win_fg);
    if (click && n > 0) {
        n = MIN(n, ARRAY_LEN(combo_items));
        for (int i = 0; i < n; i++) combo_items[i] = (mitem_t){ items[i], -1, i, NULL, 0, i == *v ? MI_CHECKED : 0 };
        w->combo_id = id; w->combo_set = false;
        menu_popup(w->r.x + r.x, w->r.y + r.y + r.h, combo_items, n, combo_cb, (void *)(intptr_t)w->id);
    }
    return changed;
}
bool ui_color(ui_t *u, rect_t r, u32 *c, const char *title) {
    int id = wid(r); bool click = behave(u, r, id, NULL);
    gfx_rrect(u->s, r, MIN(cfg.widget_radius, 3), *c, *c);
    gfx_rframe(u->s, r, MIN(cfg.widget_radius, 3), is_hot(u, r, id) ? cfg.accent : c_border());
    if (click) dlg_color(u->w, title, c);
    return click;
}

/* ---- list with optional icons and tab-separated columns ---- */
int ui_list(ui_t *u, rect_t r, int n, list_fn get, void *ctx, int *sel, int *scroll) {
    win_t *w = u->w; int id = wid(r), rh = font_h(u->f) + 6, res = 0;
    rect_t in = rect_grow(r, -1); int total = n * rh; bool bar = total > in.h; int vw = in.w - (bar ? 14 : 0);
    ui_sunken(u, r, cfg.base_bg);
    focusable(u, id);
    bool kb = w->focus == id || (!w->focus && !u->list_seen);
    u->list_seen = true;
    if (u->ev.type == EV_WHEEL && !u->used && u->hover && rect_has(r, u->mx, u->my)) { *scroll += u->ev.wheel * rh * 3; u->used = true; }
    if (kb && u->ev.type == EV_KEY && !u->used && n > 0 && !(u->ev.mods & (MOD_CTRL | MOD_ALT | MOD_SUPER))) {
        int s = *sel, page = MAX(in.h / rh - 1, 1); bool move = true;
        switch (u->ev.key) {
        case K_UP: s = s < 0 ? 0 : s - 1; break;   case K_DOWN: s++; break;
        case K_PGUP: s -= page; break;              case K_PGDN: s += page; break;
        case K_HOME: s = 0; break;                  case K_END: s = n - 1; break;
        case '\n': move = false; if (*sel >= 0 && *sel < n) { res = 2; u->used = true; } break;
        default: move = false;
        }
        if (move) {
            u->used = true; s = CLAMP(s, 0, n - 1);
            if (s != *sel) { *sel = s; res = 1; }
            if (s * rh < *scroll) *scroll = s * rh;
            if ((s + 1) * rh > *scroll + in.h) *scroll = (s + 1) * rh - in.h;
        }
    }
    if (bar) ui_vscroll(u, R(in.x + vw, in.y, 14, in.h), scroll, total, in.h);
    *scroll = CLAMP(*scroll, 0, MAX(total - in.h, 0));
    rect_t rows = R(in.x, in.y, vw, in.h);
    if (u->ev.type == EV_DOWN && (u->ev.btn == 1 || u->ev.btn == 2) && !u->used && rect_has(rows, u->mx, u->my)) {
        int i = (u->my - in.y + *scroll) / rh;
        u->used = true; u->focus_claimed = true; w->focus = id;
        if (i >= 0 && i < n) { if (i != *sel) { *sel = i; res = 1; } else if (u->ev.btn == 1 && u->ev.clicks == 2) res = 2; }
        else if (*sel != -1) { *sel = -1; res = 1; }
    }
    rect_t save = u->s->clip; u->s->clip = rect_isect(save, rows);
    for (int i = *scroll / rh; i < n && i * rh - *scroll < in.h; i++) {
        int y = in.y + i * rh - *scroll, x = in.x + 4, icon = -1; rect_t row = R(in.x, y, vw, rh);
        const char *t = get(ctx, i, &icon); u32 fg = cfg.base_fg;
        if (!t) t = "";
        if (i == *sel) { gfx_fill(u->s, row, cfg.accent); fg = ui_sel_fg(); }
        else if (u->hover && !w->active && rect_has(row, u->mx, u->my)) gfx_fill(u->s, row, col_mix(cfg.base_bg, cfg.accent, 30));
        if (icon >= 0) { gfx_icon(u->s, x, y + (rh - 16) / 2, 16, icon); x += 22; }
        int nc = 0; for (const char *p = t; *p; p++) nc += *p == '\t';
        const int cw = 124; if (vw - nc * cw < 150) nc = 0;                          /* too narrow: only the first column */
        const char *seg = t;
        for (int k = 0; ; k++) {
            const char *e = seg; while (*e && *e != '\t') e++;
            char tmp[160]; size_t sl = MIN((size_t)(e - seg), sizeof tmp - 1); memcpy(tmp, seg, sl); tmp[sl] = 0;
            if (k == 0) gfx_text_in(u->s, R(x, y, in.x + vw - nc * cw - x - 4, rh), tmp, u->f, fg, -1);
            else if (k <= nc) gfx_text_in(u->s, R(in.x + vw - (nc - k + 1) * cw, y, cw - 8, rh), tmp, u->f, i == *sel ? fg : col_mix(cfg.base_bg, cfg.base_fg, 150), -1);
            if (!*e || k >= nc) break;
            seg = e + 1;
        }
    }
    u->s->clip = save;
    return res;
}

/* ---- sizes and durations as text ---- */
void fmt_size(char *b, size_t cap, u64 n) {
    static const char *const unit[3] = { "KiB", "MiB", "GiB" }; int k = 0;
    if (n < 1024) { ksnprintf(b, cap, "%lu byte%s", n, n == 1 ? "" : "s"); return; }
    while (k < 2 && n >= 1024u * 1024) { n >>= 10; k++; }
    u64 t = n * 10 / 1024;
    ksnprintf(b, cap, "%lu.%lu %s", t / 10, t % 10, unit[k]);
}
void fmt_duration(char *b, size_t cap, u64 s) {
    if (s >= 3600) ksnprintf(b, cap, "%lu h %lu min", s / 3600, s / 60 % 60); else ksnprintf(b, cap, "%lu min %lu s", s / 60, s % 60);
}

/* ---- directory listing shared by the file dialog and the file manager ---- */
static int dent_cmp(const dent_t *a, const dent_t *b) {
    if ((a->type == FFS_T_DIR) != (b->type == FFS_T_DIR)) return a->type == FFS_T_DIR ? -1 : 1;
    int c = strcasecmp(a->name, b->name);
    return c ? c : strcmp(a->name, b->name);
}
int dir_load(const char *path, dent_t **out) {
    int cap = 64, n = 0, r; u32 cur = 0; struct ffs_dirent de; char full[400];
    dent_t *v = kmalloc((size_t)cap * sizeof *v);
    *out = NULL;
    while ((r = vfs_readdir(path, &cur, &de)) == 1) {
        if (n == cap) { cap *= 2; v = krealloc(v, (size_t)cap * sizeof *v); }
        ffs_stat_t st = { 0 };
        ksnprintf(full, sizeof full, "%s/%s", strcmp(path, "/") ? path : "", de.name);
        vfs_stat(full, &st);
        memset(&v[n], 0, sizeof v[n]);
        strlcpy(v[n].name, de.name, sizeof v[n].name); v[n].type = de.type; v[n].size = st.size; v[n].mtime = st.mtime;
        n++;
    }
    if (r < 0) { kfree(v); return r; }
    for (int gap = n / 2; gap > 0; gap /= 2)                                         /* shell sort */
        for (int i = gap; i < n; i++) { dent_t t = v[i]; int j = i; for (; j >= gap && dent_cmp(&v[j - gap], &t) > 0; j -= gap) v[j] = v[j - gap]; v[j] = t; }
    *out = v;
    return n;
}

/* ---- dialogs ---- */
#define BW 88
#define BH 26
static bool orphan(win_t *w) { if (w->parent && !wm_valid(w->parent)) { win_close(w); return true; } return false; }
static win_t *dlg_new(win_t *parent, const char *title, int icon, int cw, int ch, win_fn fn, void *data, void (*on_close)(win_t *)) {
    win_t *w = win_create(title, icon, cw, ch, fn, data);
    if (!w) return NULL;
    w->flags |= WF_DIALOG; w->parent = parent && wm_valid(parent) ? parent : NULL; w->on_close = on_close;
    win_center(w);
    return w;
}
static char *dupstr(const char *s) { size_t n = strlen(s) + 1; char *d = kmalloc(n); memcpy(d, s, n); return d; }

typedef struct { char *text; int icon; bool confirm; void (*cb)(void *, bool); void *ctx; } msg_t;
static void msg_free(win_t *w) { msg_t *m = w->data; kfree(m->text); kfree(m); }
static void msg_answer(win_t *w, bool yes) {
    msg_t *m = w->data; void (*cb)(void *, bool) = m->cb; void *ctx = m->ctx;
    m->cb = NULL; win_close(w);
    if (cb) cb(ctx, yes);
}
static bool msg_query(win_t *w) { msg_t *m = w->data; void (*cb)(void *, bool) = m->cb; m->cb = NULL; if (cb) cb(m->ctx, false); return true; }
static void msg_frame(win_t *w, ui_t *u) {
    msg_t *m = w->data; int by = u->H - BH - 12;
    if (orphan(w)) return;
    gfx_icon(u->s, 16, 16, 32, m->icon);
    ui_wrap(u, R(64, 18, u->W - 80, by - 26), m->text, cfg.win_fg, u->f);
    if (m->confirm) {
        bool yes = ui_button(u, R(u->W - 2 * BW - 20, by, BW, BH), "Yes") | ui_key(u, '\n', 0);
        bool no = ui_button(u, R(u->W - BW - 12, by, BW, BH), "No") | ui_key(u, 27, 0);
        if (yes || no) msg_answer(w, yes);
    } else if (ui_button(u, R(u->W - BW - 12, by, BW, BH), "OK") | ui_key(u, '\n', 0) | ui_key(u, 27, 0)) win_close(w);
}
static void msg_open(win_t *parent, const char *title, const char *text, int icon, bool confirm, void (*cb)(void *, bool), void *ctx) {
    int cw = 400, th = text_wrap(NULL, R(0, 0, cw - 80, 0), text, 0, ui_font());
    msg_t *m = kzalloc(sizeof *m);
    m->text = dupstr(text); m->icon = icon; m->confirm = confirm; m->cb = cb; m->ctx = ctx;
    win_t *w = dlg_new(parent, title, icon, cw, MAX(th, 36) + 18 + 26 + BH + 12, msg_frame, m, msg_free);
    if (!w) { kfree(m->text); kfree(m); if (cb) cb(ctx, false); return; }
    if (confirm) w->query_close = msg_query;
}
void dlg_message(win_t *parent, const char *title, const char *text, int icon) { msg_open(parent, title, text, icon, false, NULL, NULL); }
void dlg_confirm(win_t *parent, const char *title, const char *text, void (*cb)(void *, bool), void *ctx) { msg_open(parent, title, text, IC_WARN, true, cb, ctx); }

typedef struct { char buf[160]; char *label; void (*cb)(void *, const char *); void *ctx; } inp_t;
static void inp_free(win_t *w) { inp_t *d = w->data; kfree(d->label); kfree(d); }
#define INP_FIELD(W) R(14, 42, (W) - 28, 26)
static void inp_frame(win_t *w, ui_t *u) {
    inp_t *d = w->data; int by = u->H - BH - 12;
    if (orphan(w)) return;
    ui_label(u, R(14, 12, u->W - 28, 24), d->label, -1);
    bool ok = ui_text(u, INP_FIELD(u->W), d->buf, sizeof d->buf);
    ok |= ui_button(u, R(u->W - 2 * BW - 20, by, BW, BH), "OK");
    bool cancel = ui_button(u, R(u->W - BW - 12, by, BW, BH), "Cancel") | ui_key(u, 27, 0);
    if (ok && d->buf[0]) { win_close(w); d->cb(d->ctx, d->buf); }
    else if (cancel) win_close(w);
}
void dlg_input(win_t *parent, const char *title, const char *label, const char *initial, void (*cb)(void *, const char *), void *ctx) {
    inp_t *d = kzalloc(sizeof *d);
    d->label = dupstr(label); d->cb = cb; d->ctx = ctx; strlcpy(d->buf, initial ? initial : "", sizeof d->buf);
    win_t *w = dlg_new(parent, title, IC_TEXT, 380, 42 + 26 + 16 + BH + 12, inp_frame, d, inp_free);
    if (!w) { kfree(d->label); kfree(d); return; }
    take_focus(w, wid(INP_FIELD(w->r.w)));
}

/* file chooser */
typedef struct {
    win_t *self; bool save; char dir[256], path[256], name[64], pending[330];
    dent_t *ents; int n, sel, scroll; void (*cb)(void *, const char *); void *ctx;
} fdlg_t;
static void fd_load(fdlg_t *f) {
    if (f->ents) kfree(f->ents);
    f->ents = NULL; f->n = dir_load(f->dir, &f->ents);
    if (f->n < 0) f->n = 0;
    f->sel = -1; f->scroll = 0; strlcpy(f->path, f->dir, sizeof f->path);
}
static void fd_free(win_t *w) { fdlg_t *f = w->data; if (f->ents) kfree(f->ents); kfree(f); }
static bool fd_has_up(fdlg_t *f) { return strcmp(f->dir, "/") != 0; }
static const char *fd_row(void *ctx, int i, int *icon) {
    fdlg_t *f = ctx;
    if (fd_has_up(f)) { if (i == 0) { *icon = IC_UP; return ".."; } i--; }
    *icon = icon_for(f->ents[i].name, f->ents[i].type);
    return f->ents[i].name;
}
static void fd_finish(fdlg_t *f, const char *path) {
    char p[330]; void (*cb)(void *, const char *) = f->cb; void *ctx = f->ctx;
    strlcpy(p, path, sizeof p);
    win_close(f->self);
    cb(ctx, p);
}
static void fd_replace(void *ctx, bool yes) { fdlg_t *f = ctx; if (yes) fd_finish(f, f->pending); }
static void fd_enter(fdlg_t *f, const char *dir) { strlcpy(f->dir, dir, sizeof f->dir); f->self->focus = 0; fd_load(f); }
static void fd_accept(fdlg_t *f) {
    char full[330], msg[420]; ffs_stat_t st;
    if (!f->name[0]) return;
    vfs_norm(full, sizeof full, f->dir, f->name);
    int r = vfs_stat(full, &st);
    if (!r && st.type == FFS_T_DIR) { f->name[0] = 0; fd_enter(f, full); return; }
    if (f->save) {
        if (strchr(f->name, '/') || strlen(path_base(full)) > FFS_NAME_MAX) { dlg_message(f->self, "Save", "That name cannot be used. Names may be up to 57 bytes long and must not contain a slash.", IC_WARN); return; }
        if (r) { fd_finish(f, full); return; }
        strlcpy(f->pending, full, sizeof f->pending);
        ksnprintf(msg, sizeof msg, "\"%s\" already exists. Replace it?", path_base(full));
        dlg_confirm(f->self, "Replace file", msg, fd_replace, f);
    } else if (r) { ksnprintf(msg, sizeof msg, "\"%s\" was not found.", f->name); dlg_message(f->self, "Open", msg, IC_WARN); }
    else fd_finish(f, full);
}
#define FD_NAME(W, H) R(70, (H) - 78, (W) - 82, 26)
static void fd_frame(win_t *w, ui_t *u) {
    fdlg_t *f = w->data; int W = u->W, H = u->H, by = H - BH - 12; char full[330];
    if (orphan(w)) return;
    ui_label(u, R(12, 10, 56, 26), "Folder:", -1);
    if (ui_text(u, R(70, 10, W - 70 - 46, 26), f->path, sizeof f->path)) {
        ffs_stat_t st; vfs_norm(full, sizeof full, f->dir, f->path);
        if (!vfs_stat(full, &st) && st.type == FFS_T_DIR) fd_enter(f, full);
        else { strlcpy(f->path, f->dir, sizeof f->path); dlg_message(w, "Folder", "That folder does not exist.", IC_WARN); }
    }
    if (ui_icon_button(u, R(W - 40, 10, 28, 26), IC_UP, NULL) && fd_has_up(f)) { vfs_norm(full, sizeof full, f->dir, ".."); fd_enter(f, full); }
    int up = fd_has_up(f) ? 1 : 0;
    int res = ui_list(u, R(12, 44, W - 24, H - 44 - 88), f->n + up, fd_row, f, &f->sel, &f->scroll);
    if (res && f->sel >= 0 && f->sel < f->n + up) {
        if (up && f->sel == 0) { if (res == 2) { vfs_norm(full, sizeof full, f->dir, ".."); fd_enter(f, full); } }
        else {
            dent_t *e = &f->ents[f->sel - up];
            if (e->type == FFS_T_DIR) { if (res == 2) { vfs_norm(full, sizeof full, f->dir, e->name); fd_enter(f, full); } }
            else { strlcpy(f->name, e->name, sizeof f->name); if (w->focus == wid(FD_NAME(W, H))) w->caret = -1; if (res == 2) fd_accept(f); }
        }
    }
    ui_label(u, R(12, H - 78, 56, 26), "Name:", -1);
    bool ok = ui_text(u, FD_NAME(W, H), f->name, sizeof f->name);
    ok |= ui_button(u, R(W - 2 * BW - 20, by, BW, BH), f->save ? "Save" : "Open");
    bool cancel = ui_button(u, R(W - BW - 12, by, BW, BH), "Cancel") | ui_key(u, 27, 0);
    if (!wm_valid(w)) return;
    if (ok) fd_accept(f); else if (cancel) win_close(w);
}
void dlg_file(win_t *parent, const char *title, bool save, const char *dir, const char *name, void (*cb)(void *, const char *), void *ctx) {
    fdlg_t *f = kzalloc(sizeof *f); ffs_stat_t st;
    f->save = save; f->cb = cb; f->ctx = ctx;
    vfs_norm(f->dir, sizeof f->dir, "/", dir && *dir ? dir : "/home");
    if (vfs_stat(f->dir, &st) || st.type != FFS_T_DIR) strlcpy(f->dir, "/", sizeof f->dir);
    strlcpy(f->name, name ? name : "", sizeof f->name);
    win_t *w = dlg_new(parent, title, save ? IC_SAVE : IC_OPEN, 540, 400, fd_frame, f, fd_free);
    if (!w) { kfree(f); return; }
    f->self = w; fd_load(f);
    take_focus(w, wid(FD_NAME(w->r.w, w->r.h)));
}

/* colour chooser */
typedef struct { u32 *target, orig, cur; int h, s, v; char hex[8]; } cdlg_t;
static void cd_push(win_t *w, cdlg_t *c) {
    ksnprintf(c->hex, sizeof c->hex, "%06x", c->cur & 0xFFFFFF);
    *c->target = c->cur;
    if (w->parent && wm_valid(w->parent)) w->parent->redraw = true;
}
static void cd_rgb(win_t *w, cdlg_t *c, u32 col) {
    int h, s, v; col_to_hsv(col, &h, &s, &v);
    if (s && v) c->h = h;                                          /* greys keep the hue that was chosen before */
    c->s = s; c->v = v; c->cur = col | 0xFF000000u; cd_push(w, c);
}
static void cd_hsv(win_t *w, cdlg_t *c) { c->cur = col_hsv(c->h, c->s, c->v); cd_push(w, c); }
static bool cd_query(win_t *w) { cdlg_t *c = w->data; c->cur = c->orig; cd_push(w, c); return true; }
static void cd_free(win_t *w) { kfree(w->data); }
static bool hex6(const char *s, u32 *out) {
    u32 v = 0; int n = 0;
    if (*s == '#') s++;
    for (; *s; s++, n++) {
        int d = *s >= '0' && *s <= '9' ? *s - '0' : *s >= 'a' && *s <= 'f' ? *s - 'a' + 10 : *s >= 'A' && *s <= 'F' ? *s - 'A' + 10 : -1;
        if (d < 0 || n >= 6) return false;
        v = v << 4 | (u32)d;
    }
    if (n != 6) return false;
    *out = v | 0xFF000000u; return true;
}
static void cd_frame(win_t *w, ui_t *u) {
    static const u32 pal[16] = { 0x000000, 0x555A62, 0xA9AEB6, 0xFFFFFF, 0xE0554D, 0xE6873C, 0xE6B450, 0x9BC24A, 0x5FB878, 0x3FB8AF, 0x4F8FD9, 0x3A5FCD, 0x7E62D6, 0xB072D1, 0xD96AA7, 0x8A5A3C };
    cdlg_t *c = w->data; rect_t sv = R(12, 12, 180, 180), hb = R(202, 12, 18, 180); int by = u->H - BH - 12;
    bool drag_ev = u->ev.type == EV_MOVE || u->ev.type == EV_DOWN;
    if (orphan(w)) return;
    behave(u, sv, wid(sv), NULL);
    if (w->active == wid(sv) && drag_ev) { c->s = CLAMP((u->mx - sv.x) * 255 / (sv.w - 1), 0, 255); c->v = 255 - CLAMP((u->my - sv.y) * 255 / (sv.h - 1), 0, 255); cd_hsv(w, c); }
    behave(u, hb, wid(hb), NULL);
    if (w->active == wid(hb) && drag_ev) { c->h = CLAMP((u->my - hb.y) * 359 / (hb.h - 1), 0, 359); cd_hsv(w, c); }
    for (int y = 0; y < sv.h; y++) for (int x = 0; x < sv.w; x++) gfx_fill(u->s, R(sv.x + x, sv.y + y, 1, 1), col_hsv(c->h, x * 255 / (sv.w - 1), 255 - y * 255 / (sv.h - 1)));
    for (int y = 0; y < hb.h; y++) gfx_fill(u->s, R(hb.x, hb.y + y, hb.w, 1), col_hsv(y * 359 / (hb.h - 1), 255, 255));
    gfx_frame(u->s, rect_grow(sv, 1), c_border()); gfx_frame(u->s, rect_grow(hb, 1), c_border());
    int px = sv.x + c->s * (sv.w - 1) / 255, py = sv.y + (255 - c->v) * (sv.h - 1) / 255, hy = hb.y + c->h * (hb.h - 1) / 359;
    rect_t save = u->s->clip; u->s->clip = rect_isect(save, sv);
    gfx_frame(u->s, R(px - 4, py - 4, 9, 9), 0xFF000000u); gfx_frame(u->s, R(px - 3, py - 3, 7, 7), 0xFFFFFFFFu);
    u->s->clip = save;
    gfx_fill(u->s, R(hb.x - 3, hy - 1, hb.w + 6, 3), 0xFF000000u); gfx_fill(u->s, R(hb.x - 2, hy, hb.w + 4, 1), 0xFFFFFFFFu);
    int x0 = 236, cw = u->W - x0 - 12;
    gfx_fill(u->s, R(x0, 12, cw, 34), c->cur); gfx_fill(u->s, R(x0, 46, cw, 20), c->orig); gfx_frame(u->s, R(x0 - 1, 11, cw + 2, 56), c_border());
    if (ui_clicked(u, R(x0, 46, cw, 20), 1)) cd_rgb(w, c, c->orig);
    int ch[3] = { (int)(c->cur >> 16) & 255, (int)(c->cur >> 8) & 255, (int)c->cur & 255 }; bool moved = false;
    for (int i = 0; i < 3; i++) {
        static const char *const nm[3] = { "R", "G", "B" }; char num[8];
        ui_label(u, R(x0, 78 + i * 26, 14, 22), nm[i], -1);
        moved |= ui_slider(u, R(x0 + 16, 78 + i * 26, cw - 16 - 30, 22), &ch[i], 0, 255);
        ksnprintf(num, sizeof num, "%d", ch[i]); ui_label(u, R(x0 + cw - 28, 78 + i * 26, 28, 22), num, 1);
    }
    if (moved) cd_rgb(w, c, RGB(ch[0], ch[1], ch[2]));
    ui_label(u, R(x0, 162, 14, 26), "#", -1);
    if (ui_text(u, R(x0 + 16, 162, 76, 26), c->hex, sizeof c->hex)) { u32 v; if (hex6(c->hex, &v)) cd_rgb(w, c, v); else ksnprintf(c->hex, sizeof c->hex, "%06x", c->cur & 0xFFFFFF); }
    for (int i = 0; i < 16; i++) {
        rect_t p = R(12 + i * 21, 204, 18, 18);
        gfx_fill(u->s, p, pal[i]); gfx_frame(u->s, p, c_border());
        if (ui_clicked(u, p, 1)) cd_rgb(w, c, pal[i] | 0xFF000000u);
    }
    if (ui_button(u, R(u->W - 2 * BW - 20, by, BW, BH), "OK") | ui_key(u, '\n', 0)) win_close(w);
    else if (ui_button(u, R(u->W - BW - 12, by, BW, BH), "Cancel") | ui_key(u, 27, 0)) { cd_query(w); win_close(w); }
}
void dlg_color(win_t *parent, const char *title, u32 *target) {
    cdlg_t *c = kzalloc(sizeof *c);
    c->target = target; c->orig = c->cur = *target | 0xFF000000u;
    col_to_hsv(c->cur, &c->h, &c->s, &c->v);
    ksnprintf(c->hex, sizeof c->hex, "%06x", c->cur & 0xFFFFFF);
    win_t *w = dlg_new(parent, title, IC_PALETTE, 372, 204 + 18 + 14 + BH + 12, cd_frame, c, cd_free);
    if (!w) { kfree(c); return; }
    w->query_close = cd_query;
}
