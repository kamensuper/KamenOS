/* KamenOS - Settings: the options kept in /etc/kamenos.conf. A change takes effect at once and is written to the file shortly afterwards. */
#include "desk.h"

#define PAD 14
#define WALL_DIR "/usr/share/backgrounds"
#define MAXWALL 32
enum { PG_LOOK, PG_WIN, PG_PANEL, PG_DESK, PG_MOUSE, PG_KBD, PG_DISP, PG_TIME, PG_COUNT };
static const char *const pg_name[PG_COUNT] = { "Appearance", "Windows", "Panel", "Desktop", "Mouse", "Keyboard", "Display", "Date and Time" };
static const char *const pg_key[PG_COUNT] = { "appearance", "windows", "panel", "desktop", "mouse", "keyboard", "display", "time" };   /* the argument the menus pass */
static const int pg_icon[PG_COUNT] = { IC_PALETTE, IC_WINDOW, IC_PANEL, IC_DESKTOP, IC_MOUSE, IC_KEYBOARD, IC_DISPLAY, IC_CLOCK };

typedef struct {
    win_t *w; int page, pscroll;
    config_t seen;                              /* cfg as it was last applied: any difference, whoever made it, is acted on */
    bool dirty, failed; u64 changed;
    char walls[MAXWALL][96]; int nwall, wscroll;
    int dbl; char sample[64];
} set_t;
static win_t *set_win;

static u32 c_dim(void) { return col_mix(cfg.win_bg, cfg.win_fg, 150); }
static u32 c_line(void) { return col_mix(cfg.win_bg, cfg.win_fg, 60); }

/* ---- applying and saving ---- */
static void set_sync(set_t *s) {
    config_t *o = &s->seen;
    if (!memcmp(o, &cfg, sizeof cfg)) return;
    bool wall = strcmp(o->wallpaper, cfg.wallpaper) || o->wall_mode != cfg.wall_mode || o->desk1 != cfg.desk1 || o->desk2 != cfg.desk2;
    bool lay = o->layout != cfg.layout || o->layout_alt != cfg.layout_alt; int cur = kbd_layout;
    cfg_apply();
    if (!lay) kbd_layout = cur;                 /* an unrelated change must not switch the layout being typed in */
    if (wall) wm_wallpaper_reload();
    wm_relayout();
    s->seen = cfg; s->dirty = true; s->failed = false; s->changed = time_ms();
}
static void set_flush(set_t *s) {
    if (!s->dirty) return;
    s->dirty = false; s->failed = cfg_save() != 0;
    if (s->failed) notify("The settings could not be saved");
}
int set_flush_pending(void) {
    if (!set_win) return 0;
    set_t *s = set_win->data;
    if (s->failed) s->dirty = true;
    set_flush(s);
    return s->failed ? FFS_EIO : 0;
}
static void set_closed(win_t *w) { set_t *s = w->data; set_flush(s); kfree(s); if (set_win == w) set_win = NULL; }
/* A minimized window gets no paint, only ticks, and the change has to be saved all the same: ask for one tick now. The frame sets the rate it needs after that. */
void set_refresh(void) { if (set_win && wm_valid(set_win)) { set_win->redraw = true; set_win->tick_ms = 300; set_win->next_tick = 0; } }
static void set_reset_cb(void *ctx, bool yes) { set_t *s = ctx; if (yes) { cfg_defaults(); s->w->redraw = true; } }

/* ---- desktop pictures ---- */
static int wall_index(set_t *s) { for (int i = 0; i < s->nwall; i++) if (!strcmp(s->walls[i], cfg.wallpaper)) return i; return -1; }
static void walls_load(set_t *s) {
    dent_t *e = NULL; int n = dir_load(WALL_DIR, &e);
    s->nwall = 0;
    for (int i = 0; i < n && s->nwall < MAXWALL - 1; i++)
        if (e[i].type == FFS_T_FILE && !strcasecmp(path_ext(e[i].name), "bmp")) ksnprintf(s->walls[s->nwall++], sizeof s->walls[0], WALL_DIR "/%s", e[i].name);
    if (e) kfree(e);
    if (cfg.wallpaper[0] && wall_index(s) < 0) strlcpy(s->walls[s->nwall++], cfg.wallpaper, sizeof s->walls[0]);    /* a picture from somewhere else */
}
static const char *wall_get(void *ctx, int i, int *icon) { set_t *s = ctx; *icon = IC_IMAGE; return path_base(s->walls[i]); }
static void wall_use(const char *path) { strlcpy(cfg.wallpaper, path, sizeof cfg.wallpaper); if (cfg.wall_mode == 4) cfg.wall_mode = 0; }
static void wall_chosen(void *ctx, const char *path) {
    set_t *s = ctx; u32 len = 0; char msg[240];
    u8 *d = vfs_read_all(path, &len); surf_t *img = d ? bmp_decode(d, len) : NULL;
    if (d) kfree(d);
    if (img) surf_free(img);
    if (!img) ksnprintf(msg, sizeof msg, "\"%s\" cannot be used as a desktop picture. KamenOS shows uncompressed 24-bit and 32-bit BMP files.", path_base(path));
    else if (strlen(path) >= sizeof cfg.wallpaper) ksnprintf(msg, sizeof msg, "The path of \"%s\" is too long to store in the settings. Move the picture to a folder nearer the top.", path_base(path));
    else { wall_use(path); walls_load(s); s->w->redraw = true; return; }
    dlg_message(s->w, "Settings", msg, IC_WARN);
}
static void set_page(set_t *s, int page) { s->page = CLAMP(page, 0, PG_COUNT - 1); if (s->page == PG_DESK) walls_load(s); }

/* ---- page layout: rows with a label column and a control column ---- */
typedef struct { ui_t *u; int x, y, w, lw, rh; } lay_t;
static rect_t row(lay_t *L, const char *label) {
    if (label) ui_label(L->u, R(L->x, L->y, L->lw - 10, L->rh), label, -1);
    rect_t r = R(L->x + L->lw, L->y, L->w - L->lw, L->rh);
    L->y += L->rh + 6;
    return r;
}
static void head(lay_t *L, const char *title) {
    ui_t *u = L->u; int fh = font_h(u->fb), tw = text_w(u->fb, title);
    L->y += 4;
    gfx_text(u->s, L->x, L->y, title, u->fb, cfg.win_fg);
    gfx_fill(u->s, R(L->x + tw + 8, L->y + fh / 2, L->w - tw - 8, 1), c_line());
    L->y += fh + 8;
}
static bool combo(lay_t *L, const char *label, const char *const *items, int n, int *v) {
    rect_t r = row(L, label);
    return ui_combo(L->u, R(r.x, r.y, MIN(r.w, 320), r.h), items, n, v);
}
static void slider(lay_t *L, const char *label, int *v, int lo, int hi, const char *unit) {
    ui_t *u = L->u; rect_t r = row(L, label); char b[32];
    int vw = text_w(u->f, "0000 ms") + 12, sw = CLAMP(r.w - vw - 12, 60, 300);
    ui_slider(u, R(r.x, r.y + (r.h - 22) / 2, sw, 22), v, lo, hi);
    ksnprintf(b, sizeof b, "%d%s", *v, unit);
    ui_label_c(u, R(r.x + sw + 12, r.y, vw, r.h), b, -1, c_dim(), u->f);
}
static void check(lay_t *L, const char *text, int *v) {
    ui_t *u = L->u; rect_t r = row(L, NULL); int need = text_w(u->f, text) + 32;
    if (need > r.w) r = R(L->x, r.y, L->w, r.h);                    /* too long for the control column: use the whole row rather than cut the text */
    ui_check(u, R(r.x, r.y, MIN(need, r.w), r.h), text, v);
}
static void note(lay_t *L, const char *text) {                      /* small print under the control column */
    ui_t *u = L->u;
    L->y += ui_wrap(u, R(L->x + L->lw, L->y - 2, L->w - L->lw, 200), text, c_dim(), u->f) + 8;
}

/* ---- pages ---- */
static void page_look(set_t *s, lay_t *L) {
    static const struct { const char *name; u16 off; } cols[] = {
        { "Accent", offsetof(config_t, accent) }, { "Window background", offsetof(config_t, win_bg) }, { "Window text", offsetof(config_t, win_fg) },
        { "Field background", offsetof(config_t, base_bg) }, { "Field text", offsetof(config_t, base_fg) }, { "Window border", offsetof(config_t, border) },
        { "Panel background", offsetof(config_t, panel_bg) }, { "Panel text", offsetof(config_t, panel_fg) }, { "Title bar, top", offsetof(config_t, title1) },
        { "Title bar, bottom", offsetof(config_t, title2) }, { "Title text", offsetof(config_t, title_fg) }, { "Inactive title, top", offsetof(config_t, ititle1) },
        { "Inactive title, bottom", offsetof(config_t, ititle2) }, { "Inactive title text", offsetof(config_t, ititle_fg) } };
    static const char *const faces[] = { "Sans", "Serif", "Monospace" };
    static const char *const sizes[] = { "10", "11", "12", "13", "14", "15", "16", "17", "18", "19", "20" };
    ui_t *u = L->u; int t = cfg.theme, half = (ARRAY_LEN(cols) + 1) / 2, cw = L->w / 2, ch = MAX(font_h(u->f) + 8, 24), sz = cfg.font_size - 10;
    if (combo(L, "Theme", theme_names, NTHEMES, &t)) cfg_theme(t);
    note(L, "A theme sets the colours below and the window decoration. Change any of them afterwards.");
    head(L, "Colours");
    for (int i = 0; i < ARRAY_LEN(cols); i++) {
        int x = L->x + (i / half) * cw, y = L->y + (i % half) * ch;
        ui_color(u, R(x, y + 2, 40, ch - 4), (u32 *)((u8 *)&cfg + cols[i].off), cols[i].name);
        ui_label(u, R(x + 50, y, cw - 56, ch), cols[i].name, -1);
    }
    L->y += half * ch + 8;
    head(L, "Text and controls");
    combo(L, "Font", faces, ARRAY_LEN(faces), &cfg.font_face);
    if (combo(L, "Text size", sizes, ARRAY_LEN(sizes), &sz)) cfg.font_size = sz + 10;       /* a list, not a slider: the page reflows under the pointer */
    slider(L, "Corner rounding", &cfg.widget_radius, 0, 8, " px");
}
static void page_win(set_t *s, lay_t *L) {
    static const char *const btns[] = { "Round, coloured", "Flat squares", "Symbols only", "Bevelled" }, *const aligns[] = { "Left", "Centre", "Right" };
    slider(L, "Title bar height", &cfg.title_h, 18, 40, " px");
    slider(L, "Border width", &cfg.border_w, 1, 8, " px");
    slider(L, "Corner rounding", &cfg.radius, 0, 12, " px");
    slider(L, "Shadow", &cfg.shadow, 0, 24, " px");
    combo(L, "Buttons", btns, ARRAY_LEN(btns), &cfg.btn_style);
    check(L, "Buttons on the left", &cfg.btn_left);
    combo(L, "Title position", aligns, ARRAY_LEN(aligns), &cfg.title_align);
    check(L, "Glossy title bar", &cfg.title_gloss);
    check(L, "Bold title text", &cfg.title_bold);
    head(L, "Behaviour");
    check(L, "The window under the pointer gets the keyboard", &cfg.focus_follows);
    check(L, "Snap windows dragged to a screen edge", &cfg.snap);
}
static void page_panel(set_t *s, lay_t *L) {
    static const char *const layouts[] = { "Two bars, menus at the top", "One bar at the bottom", "One bar at the top", "Two bars, menus at the bottom" };
    combo(L, "Layout", layouts, ARRAY_LEN(layouts), &cfg.panel_layout);
    slider(L, "Height", &cfg.panel_h, 22, 48, " px");
    slider(L, "Opacity", &cfg.panel_alpha, 40, 100, " %");
    slider(L, "Workspaces", &cfg.workspaces, 1, 6, "");
    note(L, "Windows on a workspace that is removed move to the last one that remains.");
}
static void page_desk(set_t *s, lay_t *L) {
    static const char *const modes[] = { "Zoom to fill the screen", "Stretch", "Centre", "Tile", "No picture" };
    ui_t *u = L->u; surf_t *wall = wm_wall(); int ph = 120, pw = MIN(ph * screen.w / MAX(screen.h, 1), L->w / 2), ws = wall_index(s);
    rect_t lr = R(L->x, L->y, L->w - pw - 14, ph), pr = R(L->x + L->w - pw, L->y, pw, ph);
    if (ui_list(u, lr, s->nwall, wall_get, s, &ws, &s->wscroll) == 1 && ws >= 0) wall_use(s->walls[ws]);
    if (wall) gfx_scale(u->s, pr, wall, R(0, 0, wall->w, wall->h));         /* what the desktop looks like right now */
    gfx_frame(u->s, rect_grow(pr, 1), c_dim());
    L->y += ph + 10;
    if (ui_button(u, R(L->x, L->y, text_w(u->f, "Other Picture\xE2\x80\xA6") + 28, L->rh), "Other Picture\xE2\x80\xA6")) dlg_file(s->w, "Choose a Picture", false, "/home/Pictures", "", wall_chosen, s);
    L->y += L->rh + 10;
    combo(L, "Picture placement", modes, ARRAY_LEN(modes), &cfg.wall_mode);
    rect_t r = row(L, "Colours"); int tw = text_w(u->f, "top");
    ui_color(u, R(r.x, r.y + 3, 40, r.h - 6), &cfg.desk1, "Desktop colour, top"); ui_label(u, R(r.x + 48, r.y, tw + 4, r.h), "top", -1);
    ui_color(u, R(r.x + 72 + tw, r.y + 3, 40, r.h - 6), &cfg.desk2, "Desktop colour, bottom"); ui_label(u, R(r.x + 120 + tw, r.y, r.w - 120 - tw, r.h), "bottom", -1);
    note(L, "The two colours blend from top to bottom wherever the picture does not cover the screen.");
    head(L, "Icons");
    check(L, "Show icons on the desktop", &cfg.desk_icons);
    slider(L, "Icon size", &cfg.icon_size, 32, 64, " px");
}
static void page_mouse(set_t *s, lay_t *L) {
    static const char *const scales[] = { "Normal", "Large", "Very large" };
    ui_t *u = L->u; int sc = cfg.cursor_scale - 1;
    slider(L, "Pointer speed", &cfg.mouse_speed, 1, 20, "");
    check(L, "Speed up fast movements", &cfg.mouse_accel);
    check(L, "Left-handed: swap the buttons", &cfg.left_handed);
    check(L, "Reverse the scroll wheel", &cfg.wheel_reverse);
    slider(L, "Double-click interval", &cfg.dbl_ms, 200, 900, " ms");
    rect_t r = row(L, "Try it"), box = R(r.x, r.y, 44, 40);
    L->y += MAX(40 - L->rh, 0);
    ui_sunken(u, box, cfg.base_bg);
    if (u->ev.type == EV_DOWN && u->ev.btn == 1 && !u->used && rect_has(box, u->mx, u->my)) { u->used = true; if (u->ev.clicks == 2) s->dbl ^= 1; }
    gfx_icon(u->s, box.x + 6, box.y + 4, 32, s->dbl ? IC_OPEN : IC_FOLDER);
    ui_label_c(u, R(box.x + 54, box.y, r.w - 54, 40), s->dbl ? "Opened. Double-click again to close it." : "Double-click the folder.", -1, c_dim(), u->f);
    head(L, "Pointer");
    if (combo(L, "Size", scales, ARRAY_LEN(scales), &sc)) cfg.cursor_scale = sc + 1;
    check(L, "Dark pointer", &cfg.cursor_dark);
}
static void page_kbd(set_t *s, lay_t *L) {
    static const char *const first[] = { "English (US)", "Russian", "Dvorak" }, *const second[] = { "None", "English (US)", "Russian", "Dvorak" };
    ui_t *u = L->u; int alt = cfg.layout_alt + 1;
    combo(L, "Layout", first, ARRAY_LEN(first), &cfg.layout);
    if (combo(L, "Second layout", second, ARRAY_LEN(second), &alt)) cfg.layout_alt = alt - 1;
    note(L, "Alt+Shift, or a click on the layout name in the panel, switches between the two.");
    head(L, "Held keys");
    slider(L, "Delay before repeating", &cfg.rep_delay, 150, 1500, " ms");
    slider(L, "Repeat speed", &cfg.rep_rate, 2, 60, " /s");
    rect_t r = row(L, "Try it");
    ui_text(u, R(r.x, r.y, MIN(r.w, 320), r.h), s->sample, sizeof s->sample);
}
static void page_disp(set_t *s, lay_t *L) {
    ui_t *u = L->u; char b[64];
    ksnprintf(b, sizeof b, "%d \xC3\x97 %d pixels", screen.w, screen.h);
    ui_label(u, row(L, "Resolution"), b, -1);
    note(L, "The firmware sets the resolution when the computer starts. The boot menu has a 1024 \xC3\x97 768 entry for screens that stay black or look garbled.");
    head(L, "Picture");
    slider(L, "Brightness", &cfg.brightness, 20, 100, " %");
    note(L, "This darkens the picture itself; the backlight stays as it is.");
    slider(L, "Night light", &cfg.night, 0, 100, " %");
    check(L, "Shades of grey", &cfg.gray);
}
static const struct { short min; const char *name; } zones[] = {
    { -720, "UTC-12:00" }, { -660, "UTC-11:00  Samoa" }, { -600, "UTC-10:00  Hawaii" }, { -570, "UTC-09:30  Marquesas" }, { -540, "UTC-09:00  Alaska" },
    { -480, "UTC-08:00  Los Angeles" }, { -420, "UTC-07:00  Denver" }, { -360, "UTC-06:00  Chicago, Mexico City" }, { -300, "UTC-05:00  New York, Lima" },
    { -240, "UTC-04:00  Halifax, Santiago" }, { -210, "UTC-03:30  St. John's" }, { -180, "UTC-03:00  Buenos Aires" }, { -120, "UTC-02:00" }, { -60, "UTC-01:00  Azores" },
    { 0, "UTC  London, Lisbon" }, { 60, "UTC+01:00  Berlin, Paris, Lagos" }, { 120, "UTC+02:00  Athens, Cairo, Kyiv" }, { 180, "UTC+03:00  Moscow, Istanbul" },
    { 210, "UTC+03:30  Tehran" }, { 240, "UTC+04:00  Dubai, Samara" }, { 270, "UTC+04:30  Kabul" }, { 300, "UTC+05:00  Karachi, Yekaterinburg" }, { 330, "UTC+05:30  Delhi, Colombo" },
    { 345, "UTC+05:45  Kathmandu" }, { 360, "UTC+06:00  Dhaka, Omsk" }, { 390, "UTC+06:30  Yangon" }, { 420, "UTC+07:00  Bangkok, Novosibirsk" }, { 480, "UTC+08:00  Beijing, Singapore" },
    { 525, "UTC+08:45  Eucla" }, { 540, "UTC+09:00  Tokyo, Seoul" }, { 570, "UTC+09:30  Adelaide" }, { 600, "UTC+10:00  Sydney, Vladivostok" }, { 630, "UTC+10:30  Lord Howe" },
    { 660, "UTC+11:00  Magadan" }, { 720, "UTC+12:00  Auckland, Fiji" }, { 765, "UTC+12:45  Chatham" }, { 780, "UTC+13:00  Tonga" }, { 840, "UTC+14:00  Kiritimati" } };
static const char *zone_names[ARRAY_LEN(zones)];
static void page_time(set_t *s, lay_t *L) {
    static const char *const wd[7] = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
    static const char *const mon[12] = { "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" };
    ui_t *u = L->u; struct datetime t; char b[96]; font_t *big = font_get(cfg.font_face, true, 32); int z = -1, fh = font_h(u->f);
    epoch_to_date(clock_epoch(), &t);
    if (cfg.clock_24h) ksnprintf(b, sizeof b, "%02d:%02d:%02d", t.hour, t.min, t.sec);
    else ksnprintf(b, sizeof b, "%d:%02d:%02d %s", t.hour % 12 ? t.hour % 12 : 12, t.min, t.sec, t.hour < 12 ? "AM" : "PM");
    gfx_text(u->s, L->x, L->y, b, big, cfg.win_fg); L->y += font_h(big) + 2;
    ksnprintf(b, sizeof b, "%s, %d %s %d", wd[t.wday % 7], t.day, mon[CLAMP(t.mon, 1, 12) - 1], t.year);
    ui_label_c(u, R(L->x, L->y, L->w, fh + 4), b, -1, c_dim(), u->f); L->y += fh + 16;
    for (int i = 0; i < ARRAY_LEN(zones); i++) { zone_names[i] = zones[i].name; if (zones[i].min == cfg.tz) z = i; }
    if (combo(L, "Time zone", zone_names, ARRAY_LEN(zones), &z) && z >= 0) cfg.tz = zones[z].min;
    note(L, "The computer's clock is read as UTC and this offset is added to it. Daylight saving time is not applied for you: pick the offset that is in force.");
    head(L, "Clock in the panel");
    check(L, "24-hour clock", &cfg.clock_24h);
    check(L, "Show seconds", &cfg.clock_secs);
    check(L, "Show the date", &cfg.clock_date);
}

/* ---- window ---- */
static const char *pg_get(void *ctx, int i, int *icon) { *icon = pg_icon[i]; return pg_name[i]; }
static void set_frame(win_t *w, ui_t *u) {
    static void (*const pages[PG_COUNT])(set_t *, lay_t *) = { page_look, page_win, page_panel, page_desk, page_mouse, page_kbd, page_disp, page_time };
    set_t *s = w->data; int fh = font_h(u->f), bh = MAX(fh + 10, 26), fy = u->H - bh - 12, sbw = MAX(170, text_w(u->f, "Date and Time") + 52), sel = s->page;
    font_t *big = font_get(cfg.font_face, true, 18); rect_t wa = wm_workarea();
    if (u->ev.type == EV_KEY && !u->used && u->ev.key == 'w' && (u->ev.mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) == MOD_CTRL) { u->used = true; wm_request_close(w); return; }
    ui_list(u, R(PAD, PAD, sbw, u->H - 2 * PAD), PG_COUNT, pg_get, NULL, &sel, &s->pscroll);
    if (sel >= 0 && sel != s->page) set_page(s, sel);                /* a click below the last entry selects nothing: stay where we are */
    lay_t L = { u, PAD + sbw + PAD + 4, PAD, 0, 0, bh };
    L.w = u->W - L.x - PAD - 4; L.lw = MIN(text_w(u->f, "Delay before repeating") + 20, L.w / 2);
    gfx_icon(u->s, L.x, L.y, 32, pg_icon[s->page]);
    gfx_text(u->s, L.x + 42, L.y + (32 - font_h(big)) / 2, pg_name[s->page], big, cfg.win_fg);
    L.y += 38; gfx_fill(u->s, R(L.x, L.y, L.w, 1), c_line()); L.y += 12;
    pages[s->page](s, &L);
    /* the page decides how tall the window has to be: larger text or a longer page makes it grow */
    int need = MIN(L.y + 14 + bh + 12, wa.h - cfg.title_h - 2 * cfg.border_w);
    w->min_h = need;
    if (u->H < need && !w->maximized) {
        rect_t r = w->r; r.h = need;
        if (r.y + need > wa.y + wa.h - cfg.border_w) r.y = MAX(wa.y + cfg.title_h + cfg.border_w, wa.y + wa.h - cfg.border_w - need);
        win_set_rect(w, r);
    }
    gfx_fill(u->s, R(L.x, fy - 10, L.w, 1), c_line());
    int rw = text_w(u->f, "Restore Defaults") + 28;
    if (ui_button(u, R(L.x, fy, rw, bh), "Restore Defaults"))
        dlg_confirm(w, "Settings", "Put every setting back to the value KamenOS starts with? Your colours, panel layout and desktop picture are replaced too.", set_reset_cb, s);
    ui_label_c(u, R(L.x + rw + 12, fy, L.w - rw - 96 - 24, bh), s->failed ? "The settings could not be saved." : "Changes take effect at once.", -1, c_dim(), u->f);
    if (ui_button(u, R(L.x + L.w - 96, fy, 96, bh), "Close")) wm_request_close(w);
    set_sync(s);
    if (s->dirty && !w->active && time_ms() - s->changed >= 300) { set_flush(s); if (s->failed) w->redraw = true; }   /* not while a slider is being dragged; a failure is said in the footer */
    w->tick_ms = s->dirty ? 300 : s->page == PG_TIME && !w->minimized ? 1000 : 0;    /* frames with no input: until a change has been saved, and for the clock on its page while it can be seen */
    if (s->page == PG_TIME) { u64 nb = (time_ms() / 1000 + 1) * 1000; if (nb < w->next_tick) w->next_tick = nb; }   /* change with the clock in the panel, not up to half a second after it */
}
void set_open(const char *arg) {
    int page = 0;
    for (int i = 0; arg && i < PG_COUNT; i++) if (!strcasecmp(arg, pg_key[i])) page = i;
    if (set_win && wm_valid(set_win)) {
        if (arg) set_page(set_win->data, page);
        set_win->redraw = true; wm_activate(set_win);
        return;
    }
    set_t *s = kzalloc(sizeof *s);
    win_t *w = win_create("Settings", IC_SETTINGS, 780, 520, set_frame, s);
    if (!w) { kfree(s); return; }
    s->w = w; s->seen = cfg; set_page(s, page);
    w->on_close = set_closed; w->min_w = 660; w->min_h = 420; set_win = w;
}
