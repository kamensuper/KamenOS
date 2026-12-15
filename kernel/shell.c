/* KamenOS - desktop shell: popup menus, panels (menus, launchers, task list, pager, clock), notifications, calendar, desktop icons */
#include "desk.h"
#include "idle.h"

#define DESK_DIR "/home/Desktop"
enum { M_APP = 100, M_SET = 200, M_PLACE = 300 };                  /* menu id ranges: launch an app, open a settings page, open a place */
enum { ID_CLK_SECS = 10, ID_CLK_24, ID_CLK_DATE, ID_D_OPEN = 20, ID_D_RENAME, ID_D_DELETE, ID_D_NEWDIR, ID_D_NEWFILE };

static inline int iabs(int v) { return v < 0 ? -v : v; }
static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static u32 c_border(void) { return col_mix(cfg.win_bg, cfg.win_fg, 96); }
static u32 p_mix(int t) { return col_mix(cfg.panel_bg, cfg.panel_fg, t); }
static win_t *win_by_id(int id) { for (int i = 0; i < wm_count(); i++) { win_t *w = wm_get(i); if (w->id == id && !w->closing) return w; } return NULL; }
static void bar_hover(void);
static void bar_step(int dir);

/* ================= popup menus ================= */
#define MENU_DEPTH 4
typedef struct { const mitem_t *it; int n, sel, parent_item, scroll, content_h; rect_t r; bool icons; } mlevel_t;
static struct {
    mlevel_t lv[MENU_DEPTH]; int depth; menu_cb cb; void *ctx;
    bool armed; int ox, oy;                  /* a release only picks an item after a press inside the menu or a drag into it */
    int pend_lv, pend_item; u64 pend_at;     /* submenu change waiting for the pointer to rest */
    int bar, owner;                          /* which panel menu this is (-1: none); window the menu belongs to (0: none) */
} menu = { .bar = -1, .pend_lv = -1 };

static int mi_h(const mitem_t *m) { return (m->flags & MI_SEP) ? 7 : MAX(font_h(ui_font()) + 8, 24); }
static rect_t lv_dmg(mlevel_t *l) { return rect_grow(l->r, 12); }
static int lv_maxscroll(mlevel_t *l) { return MAX(l->content_h + 8 - l->r.h, 0); }
static rect_t item_rect(mlevel_t *l, int i) {
    int y = l->r.y + 4 - l->scroll;
    for (int k = 0; k < i; k++) y += mi_h(&l->it[k]);
    return R(l->r.x + 3, y, l->r.w - 6, mi_h(&l->it[i]));
}
static int item_at(mlevel_t *l, int x, int y) {                    /* the selectable item under a point, or -1 */
    if (!rect_has(rect_grow(l->r, -1), x, y)) return -1;
    int yy = l->r.y + 4 - l->scroll;
    for (int i = 0; i < l->n; i++) {
        int h = mi_h(&l->it[i]);
        if (y >= yy && y < yy + h) return (l->it[i].flags & (MI_SEP | MI_DISABLED)) ? -1 : i;
        yy += h;
    }
    return -1;
}
static void level_open(int L, const mitem_t *it, int n, int x, int y, int alt_x, int parent_item) {
    mlevel_t *l = &menu.lv[L]; font_t *f = ui_font(); int w = 60, h = 0; bool icons = false, subs = false;
    for (int i = 0; i < n; i++) {
        h += mi_h(&it[i]);
        if (it[i].flags & MI_SEP) continue;
        w = MAX(w, text_w(f, it[i].label ? it[i].label : ""));
        if (it[i].icon >= 0 || (it[i].flags & MI_CHECKED)) icons = true;
        if (it[i].sub) subs = true;
    }
    w = MIN(w + 16 + (icons ? 24 : 0) + (subs ? 22 : 10), screen.w - 8);
    int vis = MIN(h + 8, screen.h - 8);
    if (x + w > screen.w - 2) x = alt_x >= 0 ? alt_x - w : screen.w - 2 - w;            /* submenus flip to the other side of their parent */
    if (y + vis > screen.h - 2) y = L == 0 && y - vis >= 2 ? y - vis : screen.h - 2 - vis;   /* a root menu opens upwards from its anchor */
    *l = (mlevel_t){ .it = it, .n = n, .sel = -1, .parent_item = parent_item, .content_h = h, .r = R(MAX(x, 2), MAX(y, 2), w, vis), .icons = icons };
    menu.depth = L + 1;
    wm_damage(lv_dmg(l));
}
static void close_from(int L) { while (menu.depth > L) wm_damage(lv_dmg(&menu.lv[--menu.depth])); }
static void set_sel(int L, int i) { mlevel_t *l = &menu.lv[L]; if (l->sel != i) { l->sel = i; wm_damage(l->r); } }
static bool open_sub(int L) {                                      /* show the submenu of the selected item of level L */
    mlevel_t *l = &menu.lv[L]; int i = l->sel;
    if (i < 0 || !l->it[i].sub || l->it[i].nsub <= 0 || (l->it[i].flags & MI_DISABLED) || L + 1 >= MENU_DEPTH) return false;
    if (menu.depth > L + 1 && menu.lv[L + 1].parent_item == i) return true;
    close_from(L + 1);
    level_open(L + 1, l->it[i].sub, l->it[i].nsub, l->r.x + l->r.w - 3, item_rect(l, i).y - 4, l->r.x + 3, i);
    return true;
}
static void key_sel(int L, int i) {
    mlevel_t *l = &menu.lv[L]; rect_t ir;
    set_sel(L, i); menu.pend_lv = -1;
    ir = item_rect(l, i);
    if (ir.y < l->r.y + 4) l->scroll -= l->r.y + 4 - ir.y;
    if (ir.y + ir.h > l->r.y + l->r.h - 4) l->scroll += ir.y + ir.h - (l->r.y + l->r.h - 4);
    l->scroll = CLAMP(l->scroll, 0, lv_maxscroll(l)); wm_damage(l->r);
}
static void key_move(int L, int from, int dir) {
    mlevel_t *l = &menu.lv[L]; int i = from;
    for (int k = 0; k < l->n; k++) {
        i = (i + dir + l->n) % l->n;
        if (!(l->it[i].flags & (MI_SEP | MI_DISABLED))) { key_sel(L, i); return; }
    }
}
bool menu_active(void) { return menu.depth > 0; }
void menu_close(void) {
    if (!menu.depth && menu.bar < 0) return;
    close_from(0);
    menu.cb = NULL; menu.pend_lv = -1; menu.owner = 0;
    if (menu.bar >= 0) { menu.bar = -1; panel_damage(); }
}
void menu_win_closed(int id) { if (menu.depth && menu.owner == id) menu_close(); }
void menu_popup(int x, int y, const mitem_t *items, int n, menu_cb cb, void *ctx) {
    win_t *f = wm_focus();
    menu_close();
    if (n <= 0) return;
    menu.cb = cb; menu.ctx = ctx; menu.armed = false; menu.ox = mouse_x; menu.oy = mouse_y; menu.pend_lv = -1;
    menu.owner = f && wm_valid(f) ? f->id : 0;
    level_open(0, items, n, x, y, -1, -1);
}
static void activate(int L, int i, bool by_key) {
    const mitem_t *m = &menu.lv[L].it[i];
    if (m->flags & (MI_SEP | MI_DISABLED)) return;
    if (m->sub) { set_sel(L, i); menu.pend_lv = -1; if (open_sub(L) && by_key) key_move(L + 1, -1, 1); return; }
    menu_cb cb = menu.cb; void *ctx = menu.ctx; int id = m->id;
    menu_close();                                                   /* first, so that the callback may open another menu or a dialog */
    if (cb) cb(id, ctx);
}
bool menu_mouse(int type, int btn) {
    int L = -1, it = -1;
    if (!menu.depth) return false;
    for (int k = menu.depth - 1; k >= 0 && L < 0; k--) if (rect_has(menu.lv[k].r, mouse_x, mouse_y)) { L = k; it = item_at(&menu.lv[k], mouse_x, mouse_y); }
    switch (type) {
    case EV_MOVE:
        if (mouse_b && (iabs(mouse_x - menu.ox) > 5 || iabs(mouse_y - menu.oy) > 5)) menu.armed = true;
        if (L < 0) { if (menu.bar >= 0) bar_hover(); break; }
        if (it < 0) break;
        for (int k = 0; k < L; k++) set_sel(k, menu.lv[k + 1].parent_item);          /* the path to this level stays highlighted */
        set_sel(L, it);
        if (menu.depth > L + 1 && menu.lv[L + 1].parent_item != it) {              /* another submenu is open: switch only once the pointer rests here */
            if (menu.pend_lv != L || menu.pend_item != it) { menu.pend_lv = L; menu.pend_item = it; menu.pend_at = time_ms() + 220; }
        } else { menu.pend_lv = -1; open_sub(L); }
        break;
    case EV_DOWN:
        if (L < 0) menu_close(); else menu.armed = true;
        break;
    case EV_UP:
        if (L >= 0 && it >= 0 && menu.armed) activate(L, it, false);
        break;
    case EV_WHEEL:
        if (L >= 0) { mlevel_t *l = &menu.lv[L]; int s = CLAMP(l->scroll + btn * 48, 0, lv_maxscroll(l)); if (s != l->scroll) { l->scroll = s; close_from(L + 1); wm_damage(l->r); } }
        break;
    }
    return true;
}
void menu_key(u16 key) {
    if (!menu.depth) return;
    int L = menu.depth - 1; mlevel_t *l = &menu.lv[L];
    switch (key) {
    case 27: if (L) close_from(L); else menu_close(); return;
    case K_UP: key_move(L, l->sel < 0 ? l->n : l->sel, -1); return;
    case K_DOWN: key_move(L, l->sel, 1); return;
    case K_HOME: key_move(L, -1, 1); return;
    case K_END: key_move(L, l->n, -1); return;
    case K_LEFT: if (L) close_from(L); else if (menu.bar >= 0) bar_step(-1); return;
    case K_RIGHT:
        if (l->sel >= 0 && l->it[l->sel].sub) activate(L, l->sel, true); else if (menu.bar >= 0) bar_step(1);
        return;
    case '\n': case ' ': if (l->sel >= 0) activate(L, l->sel, true); return;
    }
    if (key > 32 && key < 127)                                      /* a letter jumps to the next item that starts with it */
        for (int k = 1; k <= l->n; k++) {
            int i = (l->sel + k + l->n) % l->n; const mitem_t *m = &l->it[i];
            if (!(m->flags & (MI_SEP | MI_DISABLED)) && m->label && lower((u8)m->label[0]) == lower(key)) { key_sel(L, i); return; }
        }
}
static u64 menu_next_scroll;
static mlevel_t *menu_edge(int *to) {                               /* a menu taller than the screen scrolls while the pointer is at its edge: which one, and to where */
    for (int k = menu.depth - 1; k >= 0; k--) {
        mlevel_t *l = &menu.lv[k];
        if (!rect_has(l->r, mouse_x, mouse_y)) continue;
        int d = mouse_y < l->r.y + 14 ? -8 : mouse_y >= l->r.y + l->r.h - 14 ? 8 : 0;
        *to = CLAMP(l->scroll + d, 0, lv_maxscroll(l));
        return *to != l->scroll ? l : NULL;
    }
    return NULL;
}
static void menu_tick(u64 now) {
    int s; mlevel_t *l;
    if (!menu.depth) return;
    if (menu.pend_lv >= 0 && now >= menu.pend_at) {
        int L = menu.pend_lv; menu.pend_lv = -1;
        if (L < menu.depth && menu.lv[L].sel == menu.pend_item) { close_from(L + 1); open_sub(L); }
    }
    if ((l = menu_edge(&s)) && now >= menu_next_scroll) { l->scroll = s; menu_next_scroll = now + 25; close_from((int)(l - menu.lv) + 1); wm_damage(l->r); }
}
static u64 menu_next_wake(void) {
    int s; u64 t = WAKE_NEVER;
    if (!menu.depth) return t;
    if (menu.pend_lv >= 0) t = menu.pend_at;
    if (menu_edge(&s)) t = MIN(t, menu_next_scroll);
    return t;
}
void menu_draw(void) {
    font_t *f = ui_font(); rect_t save = screen.clip;
    for (int L = 0; L < menu.depth; L++) {
        mlevel_t *l = &menu.lv[L]; int y = l->r.y + 4 - l->scroll, rad = MIN(cfg.widget_radius, 4);
        if (rect_empty(rect_isect(save, lv_dmg(l)))) continue;
        gfx_shadow(&screen, l->r, 10, 110);
        gfx_fill(&screen, l->r, cfg.win_bg); gfx_frame(&screen, l->r, c_border());
        screen.clip = rect_isect(save, rect_grow(l->r, -1));
        for (int i = 0; i < l->n; i++) {
            const mitem_t *m = &l->it[i]; int h = mi_h(m); rect_t ir = R(l->r.x + 3, y, l->r.w - 6, h);
            y += h;
            if (ir.y + ir.h <= l->r.y || ir.y >= l->r.y + l->r.h) continue;
            if (m->flags & MI_SEP) { gfx_fill(&screen, R(ir.x + 4, ir.y + 3, ir.w - 8, 1), c_border()); continue; }
            bool dis = m->flags & MI_DISABLED, sel = i == l->sel && !dis; u32 fg = dis ? col_mix(cfg.win_bg, cfg.win_fg, 110) : cfg.win_fg; int x = ir.x + 6;
            if (sel) { gfx_rrect(&screen, ir, rad, cfg.accent, cfg.accent); fg = ui_sel_fg(); }
            if (l->icons) {
                if (m->flags & MI_CHECKED) gfx_check(&screen, x + 1, ir.y + (h - 14) / 2, 14, fg);
                else if (m->icon >= 0) gfx_icon_dim(&screen, x, ir.y + (h - 16) / 2, 16, m->icon, dis ? 110 : 255);
                x += 24;
            }
            gfx_text_in(&screen, R(x, ir.y, ir.x + ir.w - x - (m->sub ? 18 : 4), h), m->label ? m->label : "", f, fg, -1);
            if (m->sub) gfx_arrow(&screen, ir.x + ir.w - 10, ir.y + h / 2, 5, 1, fg);
        }
        if (l->scroll > 0) { gfx_fill(&screen, R(l->r.x + 1, l->r.y + 1, l->r.w - 2, 12), cfg.win_bg); gfx_arrow(&screen, l->r.x + l->r.w / 2, l->r.y + 7, 5, 0, cfg.win_fg); }
        if (l->scroll < lv_maxscroll(l)) { gfx_fill(&screen, R(l->r.x + 1, l->r.y + l->r.h - 13, l->r.w - 2, 12), cfg.win_bg); gfx_arrow(&screen, l->r.x + l->r.w / 2, l->r.y + l->r.h - 7, 5, 2, cfg.win_fg); }
        screen.clip = save;
    }
}

/* ================= the menus of the shell ================= */
static const char *const set_pages[] = { "appearance", "windows", "panel", "desktop", "mouse", "keyboard", "display", "time" };
#define SEP { NULL, -1, 0, NULL, 0, MI_SEP }
static const mitem_t m_acc[] = { { "Text Editor", IC_EDITOR, M_APP + APP_EDITOR }, { "Calculator", IC_CALC, M_APP + APP_CALC }, { "Image Viewer", IC_IMAGE, M_APP + APP_IMAGE } };
static const mitem_t m_games[] = { { "Mines", IC_GAME, M_APP + APP_MINES } };
static const mitem_t m_inet[] = { { "Web Browser", IC_WEB, M_APP + APP_BROWSER }, { "Network", IC_NET, M_APP + APP_NET } };
static const mitem_t m_tools[] = { { "File Manager", IC_FOLDER, M_APP + APP_FILES }, { "Terminal", IC_TERM, M_APP + APP_TERM }, { "System Monitor", IC_MONITOR, M_APP + APP_MONITOR }, { "TinyGL", IC_LOGO, M_APP + APP_GL } };
static const mitem_t m_apps[] = { { "Accessories", IC_CALC, 0, m_acc, ARRAY_LEN(m_acc) }, { "Games", IC_GAME, 0, m_games, ARRAY_LEN(m_games) },
    { "Internet", IC_WEB, 0, m_inet, ARRAY_LEN(m_inet) }, { "System Tools", IC_COMPUTER, 0, m_tools, ARRAY_LEN(m_tools) } };
static const mitem_t m_prefs[] = { { "Appearance", IC_PALETTE, M_SET + 0 }, { "Windows", IC_WINDOW, M_SET + 1 }, { "Panel", IC_PANEL, M_SET + 2 }, { "Desktop", IC_DESKTOP, M_SET + 3 },
    { "Mouse", IC_MOUSE, M_SET + 4 }, { "Keyboard", IC_KEYBOARD, M_SET + 5 }, { "Display", IC_DISPLAY, M_SET + 6 }, { "Date and Time", IC_CLOCK, M_SET + 7 } };
static const mitem_t m_admin[] = { { "Disks", IC_DISK, M_APP + APP_DISKS }, { "System Log", IC_SCRIPT, M_APP + APP_LOG } };
static const mitem_t m_system[] = { { "Preferences", IC_SETTINGS, 0, m_prefs, ARRAY_LEN(m_prefs) }, { "Administration", IC_COMPUTER, 0, m_admin, ARRAY_LEN(m_admin) }, SEP,
    { "Run Program\xE2\x80\xA6", IC_TERM, M_APP + APP_RUN }, { "About KamenOS", IC_INFO, M_APP + APP_ABOUT }, SEP, { "Shut Down\xE2\x80\xA6", IC_POWER, M_APP + APP_POWER } };
static const mitem_t m_panel[] = { { "Panel Settings\xE2\x80\xA6", IC_PANEL, M_SET + 2 }, { "Appearance\xE2\x80\xA6", IC_PALETTE, M_SET + 0 }, SEP, { "System Monitor", IC_MONITOR, M_APP + APP_MONITOR } };
static mitem_t m_places[12], m_main[16], m_clock[5], m_desk[8];
static char place_path[12][24], dtarget[128], dname[58]; static bool dsys;

static int build_places(void) {
    static const struct { const char *label, *path; int icon; } fixed[] = { { "Home Folder", "/home", IC_HOME }, { "Desktop", DESK_DIR, IC_DESKTOP },
        { "Documents", "/home/Documents", IC_FOLDER }, { "Pictures", "/home/Pictures", IC_IMAGE }, { NULL, "", -1 }, { "Computer", "/", IC_COMPUTER } };
    int n = 0;
    for (int i = 0; i < ARRAY_LEN(fixed); i++, n++) {
        strlcpy(place_path[n], fixed[i].path, sizeof place_path[n]);
        m_places[n] = fixed[i].label ? (mitem_t){ fixed[i].label, fixed[i].icon, M_PLACE + n } : (mitem_t)SEP;
    }
    for (int i = 0; i < nmounts && n < ARRAY_LEN(m_places); i++) if (strcmp(mounts[i].prefix, "/")) {       /* other mounted volumes */
        strlcpy(place_path[n], mounts[i].prefix, sizeof place_path[n]);
        m_places[n] = (mitem_t){ place_path[n], IC_DISK, M_PLACE + n }; n++;
    }
    return n;
}
static void desk_open(const char *path, bool sys) { if (sys) app_launch(APP_FILES, path); else app_open(path); }
static void desk_err(const char *what, int r) { char m[160]; ksnprintf(m, sizeof m, "%s: %s.", what, ffs_strerror(r)); dlg_message(NULL, "Desktop", m, IC_WARN); }
static bool desk_target(char *out, size_t cap, const char *name) {  /* path of a new desktop entry, or a message when the name is unusable or taken */
    ffs_stat_t st;
    if (!name_ok(name)) { dlg_message(NULL, "Desktop", "That name cannot be used. Names may be up to 57 bytes long and must not contain a slash.", IC_WARN); return false; }
    ksnprintf(out, cap, DESK_DIR "/%s", name);
    if (!vfs_stat(out, &st)) { dlg_message(NULL, "Desktop", "Something with that name already exists on the desktop.", IC_WARN); return false; }
    return true;
}
static void desk_rename_cb(void *ctx, const char *text) {
    char to[128]; int r;
    if (!strcmp(text, dname) || !desk_target(to, sizeof to, text)) return;
    if ((r = vfs_rename(dtarget, to))) desk_err("Could not rename", r);
    fs_changed();
}
static void desk_delete_cb(void *ctx, bool yes) {
    int r;
    if (!yes) return;
    if ((r = vfs_rm_r(dtarget))) desk_err("Could not delete", r);
    fs_changed();
}
static void desk_new_cb(void *ctx, const char *text) {
    char p[128]; bool dir = ctx != NULL; int r;
    if (!desk_target(p, sizeof p, text)) return;
    if ((r = dir ? vfs_mkdir(p) : vfs_write_all(p, "", 0))) desk_err(dir ? "Could not create the folder" : "Could not create the file", r);
    fs_changed();
}
static void shell_cb(int id, void *ctx) {
    char msg[160];
    if (id >= M_PLACE) { if (id - M_PLACE < ARRAY_LEN(m_places)) app_launch(APP_FILES, place_path[id - M_PLACE]); return; }
    if (id >= M_SET) { if (id - M_SET < ARRAY_LEN(set_pages)) app_launch(APP_SETTINGS, set_pages[id - M_SET]); return; }
    if (id >= M_APP) { if (id - M_APP < APP_COUNT) app_launch(id - M_APP, NULL); return; }
    switch (id) {
    case ID_CLK_SECS: case ID_CLK_24: case ID_CLK_DATE:
        if (id == ID_CLK_SECS) cfg.clock_secs ^= 1; else if (id == ID_CLK_24) cfg.clock_24h ^= 1; else cfg.clock_date ^= 1;
        if (cfg_save()) notify("The clock setting could not be saved");
        panel_damage(); set_refresh(); break;
    case ID_D_OPEN: desk_open(dtarget, dsys); break;
    case ID_D_RENAME: dlg_input(NULL, "Rename", "New name:", dname, desk_rename_cb, NULL); break;
    case ID_D_DELETE:
        ksnprintf(msg, sizeof msg, "Delete \"%s\" permanently? This cannot be undone.", dname);
        dlg_confirm(NULL, "Delete", msg, desk_delete_cb, NULL); break;
    case ID_D_NEWDIR: dlg_input(NULL, "New Folder", "Folder name:", "New Folder", desk_new_cb, (void *)1); break;
    case ID_D_NEWFILE: dlg_input(NULL, "New Text File", "File name:", "New File.txt", desk_new_cb, NULL); break;
    }
}

/* ================= panels ================= */
enum { PK_NONE, PK_MENU, PK_LAUNCH, PK_DESK, PK_TASK, PK_PAGER, PK_KBD, PK_CLOCK };
typedef struct { rect_t r; int kind, arg; } pitem_t;
static pitem_t pit[96]; static int npit;
static int hov_kind, hov_arg, down_kind, down_arg; static u64 hov_since;
static char tip[128]; static rect_t tip_r; static bool tip_on;
static char note[200]; static rect_t note_r; static u64 note_until;
static win_t *cal_win;
static const int launchers[] = { APP_FILES, APP_TERM, APP_BROWSER, APP_EDITOR, APP_SETTINGS, APP_MONITOR };
static const char *const bar_names[3] = { "Applications", "Places", "System" };
static const char *const wd_short[7] = { "Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat" }, *const wd_long[7] = { "Sunday", "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday" };
static const char *const mon_long[12] = { "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" };
static const char *const kb_code[3] = { "EN", "RU", "DV" }, *const kb_name[3] = { "English (US)", "Russian", "Dvorak" };

/* panel_layout: 0 two panels, menus on top; 1 one panel at the bottom; 2 one panel at the top; 3 two panels, menus at the bottom */
static bool two_bars(void) { return cfg.panel_layout == 0 || cfg.panel_layout == 3; }
static int main_bar(void) { return cfg.panel_layout == 1 || cfg.panel_layout == 3; }                 /* the bar with the menus and the clock: 0 top, 1 bottom */
int panel_h(int which) { return two_bars() || which == main_bar() ? cfg.panel_h : 0; }
static rect_t bar_rect(int which) { int h = panel_h(which); return R(0, which ? screen.h - h : 0, screen.w, h); }
void panel_damage(void) { wm_damage(bar_rect(0)); wm_damage(bar_rect(1)); }
static bool listed(win_t *w) { return !w->closing && !w->parent && !(w->flags & WF_NODECOR) && (w->ws == wm_ws || (w->flags & WF_ALLWS)); }
static int icon_px(void) { return cfg.panel_h >= 40 ? 32 : cfg.panel_h >= 32 ? 24 : 16; }
static void clock_text(char *buf, size_t cap, bool full) {
    struct datetime t; int n = 0, h;
    epoch_to_date(clock_epoch(), &t);
    if (full) { ksnprintf(buf, cap, "%s, %d %s %d", wd_long[t.wday], t.day, mon_long[t.mon - 1], t.year); return; }
    if (cfg.clock_date) { char m[4]; strlcpy(m, mon_long[t.mon - 1], sizeof m); n = ksnprintf(buf, cap, "%s %d %s  ", wd_short[t.wday], t.day, m); }
    h = cfg.clock_24h ? t.hour : t.hour % 12 ? t.hour % 12 : 12;
    if (cfg.clock_24h) n += ksnprintf(buf + n, cap - n, "%02d:%02d", h, t.min); else n += ksnprintf(buf + n, cap - n, "%d:%02d", h, t.min);
    if (cfg.clock_secs) n += ksnprintf(buf + n, cap - n, ":%02d", t.sec);
    if (!cfg.clock_24h) ksnprintf(buf + n, cap - n, " %s", t.hour < 12 ? "AM" : "PM");
}
static void padd(rect_t r, int kind, int arg) { if (npit < ARRAY_LEN(pit) && r.w > 0) pit[npit++] = (pitem_t){ r, kind, arg }; }
static void layout(void) {
    font_t *f = ui_font(), *fb = ui_bold(); int ph = cfg.panel_h, isz = icon_px(); char ct[64];
    rect_t mb = bar_rect(main_bar()), tb = bar_rect(two_bars() ? !main_bar() : main_bar());
    int x = mb.x + 2, xr = mb.x + mb.w - 2, w, tx, txr, count = 0;
    npit = 0;
    if (two_bars()) for (int i = 0; i < 3; i++) { w = text_w(f, bar_names[i]) + 16 + (i ? 0 : isz + 4); padd(R(x, mb.y, w, ph), PK_MENU, i); x += w; }
    else { w = isz + text_w(fb, "Menu") + 20; padd(R(x, mb.y, w, ph), PK_MENU, 0); x += w; }
    x += 8;
    for (int i = 0; i < ARRAY_LEN(launchers); i++) { padd(R(x, mb.y, isz + 10, ph), PK_LAUNCH, launchers[i]); x += isz + 10; }
    clock_text(ct, sizeof ct, false);
    w = text_w(f, ct) + 16; xr -= w; padd(R(xr, mb.y, w, ph), PK_CLOCK, 0);
    w = text_w(fb, "EN") + 14; xr -= w; padd(R(xr, mb.y, w, ph), PK_KBD, 0);
    if (two_bars()) { tx = tb.x + 2; txr = tb.x + tb.w - 3; } else { tx = x + 6; txr = xr - 6; }
    padd(R(tx, tb.y, isz + 10, ph), PK_DESK, 0); tx += isz + 14;
    if (cfg.workspaces > 1) {
        int ch = ph - 6, cw = MAX(ch * screen.w / MAX(screen.h, 1), 12);
        for (int i = cfg.workspaces - 1; i >= 0; i--) { txr -= cw; padd(R(txr, tb.y + 3, cw, ch), PK_PAGER, i); txr -= 2; }
        txr -= 6;
    }
    for (int i = 0; i < wm_count(); i++) count += listed(wm_get(i));
    if (count && txr > tx) {
        w = MIN((txr - tx) / count, 180);
        for (int i = 0; i < wm_count(); i++) if (listed(wm_get(i))) { padd(R(tx, tb.y, w, ph), PK_TASK, wm_get(i)->id); tx += w; }
    }
}
static pitem_t *pitem_at(int x, int y) { layout(); for (int i = 0; i < npit; i++) if (rect_has(pit[i].r, x, y)) return &pit[i]; return NULL; }
static pitem_t *pitem_find(int kind, int arg) { layout(); for (int i = 0; i < npit; i++) if (pit[i].kind == kind && pit[i].arg == arg) return &pit[i]; return NULL; }
static void tip_hide(void) { if (tip_on) { tip_on = false; wm_damage(rect_grow(tip_r, 2)); } }
static void set_hover(int kind, int arg) {
    if (kind == hov_kind && arg == hov_arg) return;
    hov_kind = kind; hov_arg = arg; hov_since = time_ms(); tip_hide(); panel_damage();
}
static void tip_show(void) {
    pitem_t *p = pitem_find(hov_kind, hov_arg); win_t *w; font_t *f = ui_font();
    hov_since = time_ms();                                          /* if there is nothing to show now, look again after the same wait, not at once */
    if (!p) return;
    tip[0] = 0;
    switch (p->kind) {
    case PK_LAUNCH: strlcpy(tip, app_names[p->arg], sizeof tip); break;
    case PK_DESK: strlcpy(tip, "Show the desktop", sizeof tip); break;
    case PK_TASK: if ((w = win_by_id(p->arg))) strlcpy(tip, w->title, sizeof tip); break;
    case PK_PAGER: ksnprintf(tip, sizeof tip, "Workspace %d", p->arg + 1); break;
    case PK_KBD: ksnprintf(tip, sizeof tip, "Keyboard layout: %s", kb_name[CLAMP(kbd_layout, 0, 2)]); break;
    case PK_CLOCK: clock_text(tip, sizeof tip, true); break;
    }
    if (!tip[0]) return;
    int tw = MIN(text_w(f, tip) + 14, screen.w - 8), h = font_h(f) + 8;
    tip_r = R(CLAMP(p->r.x + p->r.w / 2 - tw / 2, 4, screen.w - tw - 4), p->r.y > screen.h / 2 ? p->r.y - h - 5 : p->r.y + p->r.h + 5, tw, h);
    tip_on = true; wm_damage(rect_grow(tip_r, 2));
}
void notify(const char *text) {                                     /* a short message shown near the top right corner for a few seconds */
    font_t *f = ui_font(); int w, h;
    klog("notice: %s", text);
    if (note_until) wm_damage(rect_grow(note_r, 14));
    strlcpy(note, text, sizeof note);
    w = MIN(text_w(f, note), MIN(440, screen.w - 80));
    h = text_wrap(NULL, R(0, 0, w, 0), note, 0, f);
    note_r = R(screen.w - w - 52, panel_h(0) + 10, w + 42, MAX(h, 16) + 16);
    note_until = time_ms() + 4000 + strlen(note) * 40;
    wm_damage(rect_grow(note_r, 14));
}

/* calendar popup under the clock */
typedef struct { int year, mon; } cal_t;
static int dow(int y, int m, int d) { static const u8 t[12] = { 0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4 }; y -= m < 3; return (y + y / 4 - y / 100 + y / 400 + t[m - 1] + d) % 7; }   /* 0 = Sunday */
static int mdays(int y, int m) { static const u8 d[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 }; return m == 2 && ((y % 4 == 0 && y % 100) || y % 400 == 0) ? 29 : d[m - 1]; }
static void cal_free(win_t *w) { kfree(w->data); if (cal_win == w) cal_win = NULL; }
static void cal_frame(win_t *w, ui_t *u) {
    static const char *const wd[7] = { "Mo", "Tu", "We", "Th", "Fr", "Sa", "Su" };
    cal_t *c = w->data; struct datetime now; char buf[64]; int W = u->W, step = 0, cw = (W - 12) / 7, x0 = (W - cw * 7) / 2, y0 = 40;
    epoch_to_date(clock_epoch(), &now);
    if (u->ev.type == EV_TICK && wm_focus() != w) { win_close(w); return; }      /* it goes away as soon as something else is used */
    if (u->ev.type == EV_KEY && !u->used) {
        u->used = true;
        if (u->ev.key == 27) { win_close(w); return; }
        if (u->ev.key == K_LEFT || u->ev.key == K_PGUP) step = -1; else if (u->ev.key == K_RIGHT || u->ev.key == K_PGDN) step = 1;
        else if (u->ev.key == K_HOME) { c->year = now.year; c->mon = now.mon; }
    }
    gfx_frame(u->s, R(0, 0, W, u->H), c_border());
    if (ui_button(u, R(8, 8, 26, 24), "<")) step = -1;
    if (ui_button(u, R(W - 34, 8, 26, 24), ">")) step = 1;
    c->mon += step;
    if (c->mon < 1) { if (c->year > 1970) { c->mon = 12; c->year--; } else c->mon = 1; }
    if (c->mon > 12) { if (c->year < 9999) { c->mon = 1; c->year++; } else c->mon = 12; }
    ksnprintf(buf, sizeof buf, "%s %d", mon_long[c->mon - 1], c->year);
    ui_label_c(u, R(36, 8, W - 72, 24), buf, 0, cfg.win_fg, u->fb);
    for (int i = 0; i < 7; i++) ui_label_c(u, R(x0 + i * cw, y0, cw, 18), wd[i], 0, col_mix(cfg.win_bg, cfg.win_fg, i >= 5 ? 110 : 160), u->f);
    int first = (dow(c->year, c->mon, 1) + 6) % 7, nd = mdays(c->year, c->mon);
    for (int d = 1; d <= nd; d++) {
        int cell = first + d - 1; rect_t r = R(x0 + cell % 7 * cw, y0 + 20 + cell / 7 * 22, cw, 22);
        bool today = d == now.day && c->mon == now.mon && c->year == now.year;
        if (today) gfx_rrect(u->s, rect_grow(r, -1), 4, cfg.accent, cfg.accent);
        ksnprintf(buf, sizeof buf, "%d", d);
        ui_label_c(u, r, buf, 0, today ? ui_sel_fg() : cfg.win_fg, today ? u->fb : u->f);
    }
    clock_text(buf, sizeof buf, true);
    ui_label_c(u, R(6, y0 + 20 + 6 * 22 + 4, W - 12, 20), buf, 0, col_mix(cfg.win_bg, cfg.win_fg, 170), u->f);
}
static void cal_toggle(rect_t clock) {
    struct datetime t; rect_t wa = wm_workarea();
    if (cal_win) { win_close(cal_win); return; }
    cal_t *c = kzalloc(sizeof *c);
    epoch_to_date(clock_epoch(), &t); c->year = t.year; c->mon = t.mon;
    win_t *w = win_create("Calendar", IC_CLOCK, 236, 226, cal_frame, c);
    if (!w) { kfree(c); return; }
    w->flags |= WF_NODECOR | WF_FIXED | WF_ALLWS; w->on_close = cal_free; w->tick_ms = 200;
    win_set_rect(w, R(CLAMP(clock.x + clock.w - w->r.w - 2, wa.x + 2, MAX(wa.x + wa.w - w->r.w - 2, wa.x + 2)), main_bar() ? MAX(wa.y + wa.h - w->r.h - 2, wa.y) : wa.y + 2, w->r.w, w->r.h));
    cal_win = w; panel_damage();
}

static void bar_open(int which) {
    const mitem_t *items; int n; pitem_t *p; rect_t r;
    if (!two_bars()) {
        int np = build_places(); n = 0; which = 0;
        for (int i = 0; i < ARRAY_LEN(m_apps); i++) m_main[n++] = m_apps[i];
        m_main[n++] = (mitem_t)SEP;
        m_main[n++] = (mitem_t){ "Places", IC_FOLDER, 0, m_places, np };
        m_main[n++] = m_system[0]; m_main[n++] = m_system[1];
        for (int i = 2; i < ARRAY_LEN(m_system); i++) m_main[n++] = m_system[i];
        items = m_main;
    } else if (which == 1) { n = build_places(); items = m_places; }
    else if (which == 2) { items = m_system; n = ARRAY_LEN(m_system); }
    else { which = 0; items = m_apps; n = ARRAY_LEN(m_apps); }
    p = pitem_find(PK_MENU, which); r = p ? p->r : bar_rect(main_bar());
    tip_hide();
    menu_popup(r.x, main_bar() ? r.y : r.y + r.h, items, n, shell_cb, NULL);
    menu.bar = which; menu.owner = 0; panel_damage();
}
void panel_menu(int which) {                                        /* keyboard entry point: toggles, and starts on the first item */
    if (!two_bars()) which = 0;
    if (menu.depth && menu.bar == which) { menu_close(); return; }
    bar_open(which); key_move(0, -1, 1);
}
static void bar_hover(void) {                                       /* with a panel menu open, pointing at another menu title switches to it */
    pitem_t *p = pitem_at(mouse_x, mouse_y);
    if (p && p->kind == PK_MENU && p->arg != menu.bar) bar_open(p->arg);
}
static void bar_step(int dir) { if (two_bars()) { bar_open((menu.bar + dir + 3) % 3); key_move(0, -1, 1); } }
static win_t *focus_root(void) { win_t *f = wm_focus(); while (f && f->parent && wm_valid(f->parent)) f = f->parent; return f; }
static void panel_click(int kind, int arg, rect_t r) {
    win_t *w;
    switch (kind) {
    case PK_LAUNCH: app_launch(arg, NULL); break;
    case PK_DESK: wm_show_desktop(); break;
    case PK_TASK:
        if (!(w = win_by_id(arg))) break;
        if (w == wm_focus() && !w->minimized) win_minimize(w); else wm_activate(w);
        break;
    case PK_PAGER: wm_switch_ws(arg); break;
    case PK_KBD:
        if (cfg.layout_alt >= 0 && cfg.layout_alt != cfg.layout) { kbd_layout = kbd_layout == cfg.layout_alt ? cfg.layout : cfg.layout_alt; panel_damage(); }
        else notify("No second keyboard layout is set. Choose one in Preferences \xE2\x80\xBA Keyboard.");
        break;
    case PK_CLOCK: cal_toggle(r); break;
    }
}
bool panel_mouse(int type, int btn) {
    pitem_t *p = pitem_at(mouse_x, mouse_y); int k = p ? p->kind : PK_NONE, a = p ? p->arg : 0; rect_t r = p ? p->r : R(0, 0, 0, 0); win_t *w;
    switch (type) {
    case EV_MOVE: set_hover(k, a); break;
    case EV_DOWN:
        tip_hide(); hov_since = time_ms();
        if (cal_win && k != PK_CLOCK) win_close(cal_win);
        if (btn == 1) {
            if (k == PK_MENU) bar_open(a);
            else { down_kind = k; down_arg = a; panel_damage(); }
        } else if (btn == 2) {
            if (k == PK_TASK) { if ((w = win_by_id(a))) wm_window_menu(w, mouse_x, mouse_y); break; }
            if (k == PK_CLOCK) {
                m_clock[0] = (mitem_t){ "Show Seconds", -1, ID_CLK_SECS, NULL, 0, cfg.clock_secs ? MI_CHECKED : 0 };
                m_clock[1] = (mitem_t){ "24-Hour Clock", -1, ID_CLK_24, NULL, 0, cfg.clock_24h ? MI_CHECKED : 0 };
                m_clock[2] = (mitem_t){ "Show Date", -1, ID_CLK_DATE, NULL, 0, cfg.clock_date ? MI_CHECKED : 0 };
                m_clock[3] = (mitem_t)SEP;
                m_clock[4] = (mitem_t){ "Date and Time Settings\xE2\x80\xA6", IC_CLOCK, M_SET + 7 };
                menu_popup(mouse_x, mouse_y, m_clock, 5, shell_cb, NULL);
            } else menu_popup(mouse_x, mouse_y, m_panel, ARRAY_LEN(m_panel), shell_cb, NULL);
            menu.owner = 0;
        } else if (btn == 3 && k == PK_TASK && (w = win_by_id(a))) wm_request_close(w);       /* middle click closes */
        break;
    case EV_UP:
        if (btn == 1 && down_kind) { bool hit = k == down_kind && a == down_arg; down_kind = PK_NONE; panel_damage(); if (hit) panel_click(k, a, r); }
        break;
    case EV_WHEEL:
        if (k == PK_PAGER && cfg.workspaces > 1) wm_switch_ws((wm_ws + (btn > 0 ? 1 : cfg.workspaces - 1)) % cfg.workspaces);
        break;
    }
    return true;
}
void panel_tick(void) {
    static u64 clock_key; static int last_layout = -1; static u32 last_sum;
    u64 now = time_ms(), t = clock_epoch(), key = cfg.clock_secs ? t : t / 60; u32 sum = 0;
    bool over = mouse_y < panel_h(0) || mouse_y >= screen.h - panel_h(1);
    menu_tick(now);
    if (hov_kind && (!over || menu_active())) set_hover(PK_NONE, 0);
    if (down_kind && !(mouse_b & 1)) { down_kind = PK_NONE; panel_damage(); }                 /* the button was released somewhere else */
    if (hov_kind && !tip_on && !mouse_b && now - hov_since > 700) tip_show();
    if (key != clock_key) { clock_key = key; wm_damage(bar_rect(main_bar())); }
    if (kbd_layout != last_layout) { last_layout = kbd_layout; wm_damage(bar_rect(main_bar())); }
    for (int i = 0; i < wm_count(); i++) {                          /* the pager shows window positions: redraw when any of them moved */
        win_t *w = wm_get(i);
        sum = sum * 31 + (u32)w->id; sum = sum * 31 + (u32)w->r.x; sum = sum * 31 + (u32)w->r.y; sum = sum * 31 + (u32)w->r.w; sum = sum * 31 + (u32)w->r.h;
        sum = sum * 31 + (u32)w->ws * 2 + w->minimized;
    }
    if (sum != last_sum) { last_sum = sum; panel_damage(); }
    if (note_until && now >= note_until) { note_until = 0; wm_damage(rect_grow(note_r, 14)); }
}
u64 panel_next_wake(void) {                                         /* when panel_tick next has work that no input brings; it must name every timed check above */
    u64 now = time_ms(), t = clock_next_ms(now, clock_epoch_at(now), cfg.clock_secs);
    if (hov_kind && !tip_on && !mouse_b) t = MIN(t, hov_since + 701);
    if (note_until) t = MIN(t, note_until);
    return MIN(t, menu_next_wake());
}
static void draw_bar(int b) {
    rect_t r = bar_rect(b); int a = cfg.panel_alpha * 255 / 100;
    if (!r.h) return;
    if (a >= 255) gfx_vgrad(&screen, r, col_light(cfg.panel_bg, 12), col_light(cfg.panel_bg, -10)); else gfx_fill_a(&screen, r, cfg.panel_bg, a);
    gfx_fill(&screen, R(r.x, b ? r.y : r.y + r.h - 1, r.w, 1), p_mix(80));
}
static void draw_item(pitem_t *p, win_t *froot) {
    font_t *f = ui_font(), *fb = ui_bold(); rect_t r = p->r, in = R(r.x + 1, r.y + 2, r.w - 2, r.h - 4), save; char buf[64]; win_t *w;
    int isz = icon_px(), rad = MIN(cfg.widget_radius, 4), dn;
    bool hot = hov_kind == p->kind && hov_arg == p->arg && !menu_active() && !down_kind, down = down_kind == p->kind && down_arg == p->arg && rect_has(r, mouse_x, mouse_y);
    u32 fg = cfg.panel_fg;
    dn = down ? 1 : 0;
    if (p->kind != PK_TASK && p->kind != PK_PAGER) {
        if (down) gfx_rrect_a(&screen, in, rad, cfg.panel_fg, 60); else if (hot) gfx_rrect_a(&screen, in, rad, cfg.panel_fg, 30);
    }
    switch (p->kind) {
    case PK_MENU: {
        bool two = two_bars(); int x = r.x + 8;
        if (menu.bar == p->arg) { gfx_rrect(&screen, in, rad, cfg.accent, cfg.accent); fg = ui_sel_fg(); }
        if (!two || p->arg == 0) { gfx_icon(&screen, r.x + 6, r.y + (r.h - isz) / 2, isz, IC_LOGO); x = r.x + isz + 12; }
        gfx_text_in(&screen, R(x, r.y, r.x + r.w - x - 4, r.h), two ? bar_names[p->arg] : "Menu", two ? f : fb, fg, -1);
        break;
    }
    case PK_LAUNCH: gfx_icon(&screen, r.x + (r.w - isz) / 2, r.y + (r.h - isz) / 2 + dn, isz, app_icons[p->arg]); break;
    case PK_DESK: gfx_icon(&screen, r.x + (r.w - isz) / 2, r.y + (r.h - isz) / 2 + dn, isz, IC_DESKTOP); break;
    case PK_TASK: {
        if (!(w = win_by_id(p->arg))) break;
        bool act = w == froot && !w->minimized;
        if (act || down) { gfx_rrect(&screen, in, rad, col_mix(cfg.panel_bg, cfg.accent, 120), col_mix(cfg.panel_bg, cfg.accent, 80)); gfx_rframe(&screen, in, rad, cfg.accent); }
        else { if (hot) gfx_rrect_a(&screen, in, rad, cfg.panel_fg, 30); gfx_rframe(&screen, in, rad, p_mix(60)); }
        if (w->minimized) fg = p_mix(140);
        if (in.w < 64) { gfx_icon_dim(&screen, in.x + (in.w - 16) / 2, in.y + (in.h - 16) / 2 + dn, 16, w->icon, w->minimized ? 130 : 255); break; }
        gfx_icon_dim(&screen, in.x + 5, in.y + (in.h - 16) / 2 + dn, 16, w->icon, w->minimized ? 130 : 255);
        gfx_text_in(&screen, R(in.x + 26, in.y + dn, in.w - 31, in.h), w->title, act ? fb : f, fg, -1);
        break;
    }
    case PK_PAGER: {
        bool cur = p->arg == wm_ws;
        gfx_fill(&screen, r, cur ? col_mix(cfg.panel_bg, cfg.accent, 150) : col_light(cfg.panel_bg, hot ? -8 : -30));
        save = screen.clip; screen.clip = rect_isect(save, r);
        for (int i = 0; i < wm_count(); i++) {
            w = wm_get(i);
            if (w->closing || w->minimized || (w->flags & WF_NODECOR) || !(w->ws == p->arg || (w->flags & WF_ALLWS))) continue;
            rect_t o = win_outer(w), m = R(r.x + o.x * r.w / screen.w, r.y + o.y * r.h / screen.h, MAX(o.w * r.w / screen.w, 3), MAX(o.h * r.h / screen.h, 3));
            gfx_fill(&screen, m, p_mix(w == froot ? 215 : 130)); gfx_frame(&screen, m, p_mix(40));
        }
        screen.clip = save;
        gfx_frame(&screen, r, cur ? cfg.accent : p_mix(100));
        break;
    }
    case PK_KBD: gfx_text_in(&screen, R(r.x, r.y + dn, r.w, r.h), kb_code[CLAMP(kbd_layout, 0, 2)], fb, fg, 0); break;
    case PK_CLOCK:
        if (cal_win) gfx_rrect_a(&screen, in, rad, cfg.panel_fg, 45);
        clock_text(buf, sizeof buf, false);
        gfx_text_in(&screen, R(r.x, r.y + dn, r.w, r.h), buf, f, fg, 0);
        break;
    }
}
void panel_draw(void) {
    rect_t save = screen.clip; font_t *f = ui_font(); bool any = false;
    for (int b = 0; b < 2; b++) if (!rect_empty(rect_isect(save, bar_rect(b)))) any = true;
    if (any) {
        win_t *froot = focus_root();
        layout();
        for (int b = 0; b < 2; b++) {
            rect_t br = bar_rect(b);
            if (rect_empty(rect_isect(save, br))) continue;
            screen.clip = rect_isect(save, br);
            draw_bar(b);
            for (int i = 0; i < npit; i++) if (rect_has(br, pit[i].r.x, pit[i].r.y) && !rect_empty(rect_isect(screen.clip, pit[i].r))) draw_item(&pit[i], froot);
        }
        screen.clip = save;
    }
    if (note_until && !rect_empty(rect_isect(save, rect_grow(note_r, 14)))) {
        gfx_shadow(&screen, note_r, 10, 100);
        gfx_rrect(&screen, note_r, 5, cfg.win_bg, cfg.win_bg); gfx_rframe(&screen, note_r, 5, cfg.accent);
        gfx_icon(&screen, note_r.x + 9, note_r.y + 8, 16, IC_INFO);
        text_wrap(&screen, R(note_r.x + 33, note_r.y + 8, note_r.w - 42, note_r.h - 16), note, cfg.win_fg, f);
    }
    if (tip_on && !rect_empty(rect_isect(save, rect_grow(tip_r, 2)))) {
        gfx_rrect(&screen, tip_r, 3, cfg.base_bg, cfg.base_bg); gfx_rframe(&screen, tip_r, 3, c_border());
        gfx_text_in(&screen, rect_grow(tip_r, -4), tip, f, cfg.base_fg, 0);
    }
}

/* ================= desktop icons ================= */
typedef struct { char name[58], path[128]; int icon; bool sys; rect_t r; } dicon_t;
static dicon_t *dicons; static int ndicons, dsel = -1;

void desktop_reload(void) {
    static const struct { const char *name, *path; int icon; } fixed[2] = { { "Computer", "/", IC_COMPUTER }, { "Home", "/home", IC_HOME } };
    dent_t *e = NULL; int n = dir_load(DESK_DIR, &e);
    if (n < 0) n = 0;
    dicon_t *v = kzalloc((size_t)(n + 2) * sizeof *v);
    for (int i = 0; i < 2; i++) { strlcpy(v[i].name, fixed[i].name, sizeof v[i].name); strlcpy(v[i].path, fixed[i].path, sizeof v[i].path); v[i].icon = fixed[i].icon; v[i].sys = true; }
    for (int i = 0; i < n; i++) {
        dicon_t *d = &v[i + 2];
        strlcpy(d->name, e[i].name, sizeof d->name); ksnprintf(d->path, sizeof d->path, DESK_DIR "/%s", e[i].name); d->icon = icon_for(e[i].name, e[i].type);
    }
    if (e) kfree(e);
    if (dicons) kfree(dicons);
    dicons = v; ndicons = n + 2; dsel = -1;
    wm_damage_all();
}
void shell_init(void) {
    static const char *const dirs[] = { "/home", DESK_DIR, "/home/Documents", "/home/Pictures" };
    for (int i = 0; i < ARRAY_LEN(dirs); i++) vfs_mkdir(dirs[i]);     /* already there on an installed system */
    desktop_reload();
}
static void desk_layout(void) {
    rect_t wa = wm_workarea(); int cw = cfg.icon_size + 48, ch = cfg.icon_size + 2 * (font_h(ui_font()) + 1) + 18, x = wa.x + 6, y = wa.y + 8;
    for (int i = 0; i < ndicons; i++) {
        if (y + ch > wa.y + wa.h && y > wa.y + 8) { y = wa.y + 8; x += cw; }
        dicons[i].r = R(x, y, cw, ch); y += ch;
    }
}
static void halo_text(int x, int y, const char *s, int n, font_t *f, bool halo, u32 fg) {       /* readable on any wallpaper */
    static const i8 off[4][2] = { { 1, 1 }, { -1, 0 }, { 1, 0 }, { 0, -1 } };
    if (halo) for (int i = 0; i < 4; i++) gfx_textn(&screen, x + off[i][0], y + off[i][1], s, n, f, 0xFF000000u);
    gfx_textn(&screen, x, y, s, n, f, fg);
}
static void desk_label(rect_t r, const char *name, bool sel) {      /* up to two centred lines */
    font_t *f = ui_font(); int lh = font_h(f) + 1, len = (int)strlen(name), n1 = text_fit(f, name, r.w), n2 = 0, w1, w2 = 0; const char *l2 = NULL; char buf[64];
    if (n1 < len) {
        int k = n1;
        while (k > 0 && name[k] != ' ') k--;
        if (k > 0) n1 = k; else if (!n1) n1 = utf8_next(name, 0);
        for (l2 = name + n1; *l2 == ' '; l2++);
        n2 = text_fit(f, l2, r.w);
        if (l2[n2]) {                                               /* still too long: end the second line with an ellipsis */
            n2 = MIN(text_fit(f, l2, r.w - text_w(f, "\xE2\x80\xA6")), (int)sizeof buf - 4);
            memcpy(buf, l2, (size_t)n2); memcpy(buf + n2, "\xE2\x80\xA6", 4); l2 = buf; n2 += 3;
        }
        w2 = text_wn(f, l2, n2);
    }
    w1 = text_wn(f, name, n1);
    if (sel) gfx_rrect(&screen, R(r.x + (r.w - MAX(w1, w2)) / 2 - 4, r.y - 1, MAX(w1, w2) + 8, (l2 ? 2 : 1) * lh + 2), 3, cfg.accent, cfg.accent);
    u32 fg = sel ? ui_sel_fg() : 0xFFFFFFFFu;
    halo_text(r.x + (r.w - w1) / 2, r.y, name, n1, f, !sel, fg);
    if (l2) halo_text(r.x + (r.w - w2) / 2, r.y + lh, l2, n2, f, !sel, fg);
}
void desktop_draw(void) {
    int isz = cfg.icon_size;
    if (!cfg.desk_icons || !ndicons) return;
    desk_layout();
    for (int i = 0; i < ndicons; i++) {
        rect_t r = dicons[i].r; int ix = r.x + (r.w - isz) / 2, iy = r.y + 4;
        if (rect_empty(rect_isect(screen.clip, r))) continue;
        if (i == dsel) gfx_rrect_a(&screen, R(ix - 5, iy - 3, isz + 10, isz + 6), 6, cfg.accent, 100);
        gfx_icon(&screen, ix, iy, isz, dicons[i].icon);
        desk_label(R(r.x + 3, iy + isz + 5, r.w - 6, r.h - isz - 9), dicons[i].name, i == dsel);
    }
}
void desktop_mouse(int type, int btn, int clicks) {
    int hit = -1, n = 0;
    if (type != EV_DOWN) return;
    if (cal_win) win_close(cal_win);
    if (cfg.desk_icons) { desk_layout(); for (int i = 0; i < ndicons; i++) if (rect_has(dicons[i].r, mouse_x, mouse_y)) hit = i; }
    if (hit != dsel) {
        if (dsel >= 0 && dsel < ndicons) wm_damage(dicons[dsel].r);
        if (hit >= 0) wm_damage(dicons[hit].r);
        dsel = hit;
    }
    if (btn == 1 && hit >= 0 && clicks == 2) { desk_open(dicons[hit].path, dicons[hit].sys); return; }
    if (btn != 2) return;
    if (hit >= 0) {
        strlcpy(dtarget, dicons[hit].path, sizeof dtarget); strlcpy(dname, dicons[hit].name, sizeof dname); dsys = dicons[hit].sys;
        m_desk[n++] = (mitem_t){ "Open", IC_OPEN, ID_D_OPEN };
        if (!dsys) { m_desk[n++] = (mitem_t){ "Rename\xE2\x80\xA6", -1, ID_D_RENAME }; m_desk[n++] = (mitem_t){ "Delete", IC_DELETE, ID_D_DELETE }; }
    } else {
        m_desk[n++] = (mitem_t){ "New Folder\xE2\x80\xA6", IC_NEWFOLDER, ID_D_NEWDIR };
        m_desk[n++] = (mitem_t){ "New Text File\xE2\x80\xA6", IC_NEWFILE, ID_D_NEWFILE };
        m_desk[n++] = (mitem_t)SEP;
        m_desk[n++] = (mitem_t){ "Open Terminal", IC_TERM, M_APP + APP_TERM };
        m_desk[n++] = (mitem_t)SEP;
        m_desk[n++] = (mitem_t){ "Change Desktop Background\xE2\x80\xA6", IC_IMAGE, M_SET + 3 };
        m_desk[n++] = (mitem_t){ "Appearance\xE2\x80\xA6", IC_PALETTE, M_SET + 0 };
    }
    menu_popup(mouse_x, mouse_y, m_desk, n, shell_cb, NULL);
    menu.owner = 0;
}
