/* KamenOS - desktop layer: virtual filesystem, configuration, window manager, panels and menus, widget toolkit, applications */
#pragma once
#include "k.h"
#include "gfx.h"
#include "falsfs.h"

static inline rect_t rect_grow(rect_t r, int n) { return R(r.x - n, r.y - n, r.w + 2 * n, r.h + 2 * n); }
static inline bool rect_in(rect_t inner, rect_t outer) { return inner.x >= outer.x && inner.y >= outer.y && inner.x + inner.w <= outer.x + outer.w && inner.y + inner.h <= outer.y + outer.h; }

/* ---- vfs.c: one namespace over the mounted FalsFS volumes ---- */
typedef struct { char prefix[16]; ffs_t *fs; } mount_t;
extern mount_t mounts[4];
extern int nmounts;
void vfs_mount(const char *prefix, ffs_t *fs);
void vfs_norm(char *out, size_t cap, const char *cwd, const char *path);    /* absolute, normalised; empty on overflow */
bool vfs_holds_mount(const char *p);                  /* a volume is mounted at or below p */
int vfs_stat(const char *p, ffs_stat_t *st);
void *vfs_read_all(const char *p, u32 *len);          /* kmalloc'd and NUL-terminated; NULL on failure */
int vfs_write_all(const char *p, const void *d, u32 len);
int vfs_append(const char *p, const void *d, u32 len);
int vfs_mkdir(const char *p);
int vfs_unlink(const char *p);
int vfs_rename(const char *a, const char *b);
int vfs_readdir(const char *p, u32 *cursor, struct ffs_dirent *de);
int vfs_copy(const char *a, const char *b);            /* recursive */
int vfs_rm_r(const char *p);
int vfs_statfs(const char *p, u64 *total, u64 *avail);
int vfs_sync(void);
void msc_begin(const void *marker, size_t size);
blkdev_t *msc_boot_disk(void);
const char *storage_status(void);
int storage_sync(void);
int set_flush_pending(void);
const char *path_base(const char *p);
bool name_ok(const char *s);                           /* usable as the name of a new file or folder */
const char *path_ext(const char *p);                   /* "" when there is none */

/* ---- config.c ---- */
#define NTHEMES 7
typedef struct {
    int theme;
    u32 accent, win_bg, win_fg, base_bg, base_fg, title1, title2, title_fg, ititle1, ititle2, ititle_fg, border, panel_bg, panel_fg, desk1, desk2;
    int font_face, font_size, title_bold, title_h, border_w, radius, shadow, btn_style, btn_left, title_align, title_gloss, widget_radius;
    int panel_layout, panel_h, panel_alpha, clock_24h, clock_secs, clock_date, workspaces;
    char wallpaper[96]; int wall_mode, desk_icons, icon_size;
    int focus_follows, snap;
    int mouse_speed, mouse_accel, left_handed, wheel_reverse, cursor_scale, cursor_dark, dbl_ms;
    int rep_delay, rep_rate, layout, layout_alt;
    int brightness, night, gray, tz;
    int term_scheme, term_size, ed_size, ed_lines;
    char hostname[32], homepage[96];
} config_t;
extern config_t cfg;
extern const char *theme_names[NTHEMES];
void cfg_defaults(void);
void cfg_theme(int preset);          /* load the colours and decoration metrics of a preset */
void cfg_load(void);
int cfg_save(void);
void cfg_apply(void);                /* clamp values and push them into the drivers */

/* ---- wm.c ---- */
typedef struct win win_t;
typedef struct ui ui_t;
enum { EV_PAINT, EV_MOVE, EV_DOWN, EV_UP, EV_WHEEL, EV_KEY, EV_TICK, EV_KEYUP };
typedef struct { int type, x, y, btn, clicks, wheel; u16 key; u8 mods; } event_t;
typedef void (*win_fn)(win_t *w, ui_t *u);
enum { WF_FIXED = 1, WF_DIALOG = 2, WF_NODECOR = 4, WF_ALLWS = 8, WF_KEYUP = 16 };
struct win {
    int id, icon, ws; u32 flags; char title[96];
    rect_t r, restore;                       /* r is the client area in screen coordinates */
    bool maximized, minimized, closing, redraw;
    int min_w, min_h;
    surf_t *surf, *shown;
    win_fn frame; void (*on_close)(win_t *w); void *data; win_t *parent;
    bool (*query_close)(win_t *w);           /* optional veto when the user asks to close (unsaved changes) */
    u32 tick_ms; u64 next_tick;
    int active, focus, caret, tscroll;       /* widget toolkit state: pressed widget, keyboard focus, text caret (bytes; -1 = end), text scroll */
    int combo_id, combo_val; bool combo_set;
    rect_t blink_r; u32 blink_c; u64 blink_t0; bool blink_on;   /* a blinking caret (ui_caret): where in the client area, its colour, when it last moved, whether it is lit */
};
extern int wm_ws, mouse_x, mouse_y, mouse_b;
void wm_init(void);
bool wm_initialized(void);
void wm_input(void);
bool term_schedule(void);
void wm_tick(void);
u64 wm_next_wake(void);                  /* the moment on the time_ms() clock when wm_tick next has work that no input brings */
void wm_compose(void);
void wm_damage(rect_t r);
void wm_damage_all(void);
void wm_relayout(void);                  /* after theme, panel or resolution changes */
void wm_wallpaper_reload(void);
surf_t *wm_wall(void);
rect_t wm_workarea(void);
win_t *win_create(const char *title, int icon, int w, int h, win_fn fn, void *data);
void win_close(win_t *w);                 /* unconditional; destruction happens at the end of the current tick */
void wm_request_close(win_t *w);          /* what the close button does: asks query_close first */
void win_set_title(win_t *w, const char *title);
void win_set_rect(win_t *w, rect_t client);
void win_center(win_t *w);
void win_maximize(win_t *w, bool on);
void win_minimize(win_t *w);
rect_t win_outer(win_t *w);
bool wm_valid(win_t *w);
bool wm_mouse_in(win_t *w);
void wm_cursor_for(win_t *w, int type);
int wm_count(void);
win_t *wm_get(int i);
win_t *wm_focus(void);
void wm_activate(win_t *w);
void wm_switch_ws(int n);
void wm_show_desktop(void);
void wm_window_menu(win_t *w, int x, int y);
void wm_screenshot(void);

/* ---- shell.c: menus, panels, desktop ---- */
enum { MI_SEP = 1, MI_DISABLED = 2, MI_CHECKED = 4 };
typedef struct mitem { const char *label; int icon, id; const struct mitem *sub; int nsub, flags; } mitem_t;
typedef void (*menu_cb)(int id, void *ctx);
void menu_popup(int x, int y, const mitem_t *items, int n, menu_cb cb, void *ctx);
bool menu_active(void);
void menu_win_closed(int id);          /* the window manager destroyed a window: a menu that belonged to it goes too */
void menu_close(void);
bool menu_mouse(int type, int btn);
void menu_key(u16 key);
void menu_draw(void);
int panel_h(int which);                  /* 0 top, 1 bottom */
bool panel_mouse(int type, int btn);
void panel_draw(void);
void panel_damage(void);
void panel_tick(void);
u64 panel_next_wake(void);
void panel_menu(int which);
void desktop_draw(void);
void desktop_mouse(int type, int btn, int clicks);
void desktop_reload(void);
void notify(const char *text);           /* a short message shown near the top right corner for a few seconds */
void shell_init(void);                   /* create the standard folders and load the desktop icons */

/* ---- ui.c: immediate-mode widgets ---- */
struct ui {
    win_t *w; surf_t *s; event_t ev; int mx, my, W, H, cursor; font_t *f, *fb;
    bool used;                               /* the event was consumed; code that handles keys or clicks itself must set this */
    bool hover, focus_claimed, list_seen, tab_take, tab_done, tab_wrap; int tab_first, tab_last;
};
void ui_begin(ui_t *u, win_t *w, event_t *ev);
void ui_end(ui_t *u);
void ui_caret(ui_t *u, rect_t r, u32 c);                      /* a blinking caret at r; call it on every frame that has one */
font_t *ui_font(void);
font_t *ui_bold(void);
u32 ui_sel_fg(void);
bool ui_clicked(ui_t *u, rect_t r, int btn);                  /* raw press inside r, consumes the event */
bool ui_key(ui_t *u, u16 key, u8 mods);                       /* an unused press of this key with exactly these of Ctrl, Alt and Super held; consumes it */
void ui_label(ui_t *u, rect_t r, const char *text, int align);
void ui_label_c(ui_t *u, rect_t r, const char *text, int align, u32 col, font_t *f);
int ui_wrap(ui_t *u, rect_t r, const char *text, u32 col, font_t *f);     /* word-wrapped; returns the height used */
int text_wrap(surf_t *s, rect_t r, const char *text, u32 col, font_t *f);   /* the same on any surface; s == NULL only measures */
bool ui_button(ui_t *u, rect_t r, const char *text);
bool ui_icon_button(ui_t *u, rect_t r, int icon, const char *text);
bool ui_check(ui_t *u, rect_t r, const char *text, int *v);
bool ui_radio(ui_t *u, rect_t r, const char *text, int *v, int val);
bool ui_slider(ui_t *u, rect_t r, int *v, int lo, int hi);
bool ui_text(ui_t *u, rect_t r, char *buf, int cap);          /* true when Enter is pressed */
bool ui_combo(ui_t *u, rect_t r, const char *const *items, int n, int *v);
bool ui_tabs(ui_t *u, rect_t r, const char *const *names, int n, int *cur);
bool ui_vscroll(ui_t *u, rect_t r, int *pos, int total, int page);
bool ui_color(ui_t *u, rect_t r, u32 *c, const char *title);  /* swatch that opens the colour dialog */
void ui_progress(ui_t *u, rect_t r, u64 v, u64 max, u32 col);
void ui_group(ui_t *u, rect_t r, const char *title);
void ui_sunken(ui_t *u, rect_t r, u32 bg);
void ui_focus(win_t *w, rect_t r);                            /* give the keyboard to the text field or list drawn at r */
bool ui_focused(win_t *w, rect_t r);
typedef const char *(*list_fn)(void *ctx, int i, int *icon);
int ui_list(ui_t *u, rect_t r, int n, list_fn get, void *ctx, int *sel, int *scroll);   /* 1 selection changed, 2 activated */
typedef struct { char name[58]; u8 type; u64 size, mtime; } dent_t;
int dir_load(const char *path, dent_t **out);                 /* sorted, folders first; returns the count or an FFS_E* error; kfree *out */
void fmt_size(char *b, size_t cap, u64 bytes);                /* "3.5 MiB" */
void fmt_duration(char *b, size_t cap, u64 secs);             /* "2 h 5 min" */
void clip_set(const char *s, int len);
const char *clip_get(int *len);
/* Dialogs belong to `parent` (may be NULL) and close with it; in that case no callback runs. */
void dlg_message(win_t *parent, const char *title, const char *text, int icon);
void dlg_confirm(win_t *parent, const char *title, const char *text, void (*cb)(void *ctx, bool yes), void *ctx);   /* closing the dialog answers "no" */
void dlg_input(win_t *parent, const char *title, const char *label, const char *initial, void (*cb)(void *ctx, const char *text), void *ctx);   /* cb only on OK */
void dlg_file(win_t *parent, const char *title, bool save, const char *dir, const char *name, void (*cb)(void *ctx, const char *path), void *ctx);   /* cb only on OK */
void dlg_color(win_t *parent, const char *title, u32 *target);   /* edits *target live; Cancel puts the old colour back. target must outlive the dialog */

/* ---- apps ---- */
enum { APP_FILES, APP_TERM, APP_EDITOR, APP_BROWSER, APP_SETTINGS, APP_MONITOR, APP_CALC, APP_IMAGE, APP_ABOUT, APP_MINES, APP_NET, APP_DISKS, APP_LOG, APP_RUN, APP_POWER, APP_GL, APP_COUNT };
void render_open(const char *arg);
extern const char *const app_names[APP_COUNT];
extern const int app_icons[APP_COUNT];
void app_launch(int app, const char *arg);
void app_open(const char *path);          /* open a file or folder with the matching application */
int icon_for(const char *name, int type); /* icon for a directory entry */
void fm_open(const char *arg);            /* fm.c: a file manager window on a folder, or on the folder of a file with that file selected */
void ed_open(const char *arg);            /* editor.c: a text editor window, empty or on a file */
void set_refresh(void);                   /* settings.c: a setting was changed elsewhere; an open Settings window shows it at once */
void set_open(const char *arg);           /* settings.c: the Settings window; arg names a page ("appearance", "panel", ...) or is NULL */
void calc_open(const char *arg);          /* acc.c: the accessories. A calculator */
void mines_open(const char *arg);         /* a game of Mines */
void iv_open(const char *arg);            /* an image viewer window, empty or on a picture; one window per picture */
void mon_open(const char *arg);           /* the System Monitor */
void term_open(const char *arg);          /* term.c: a terminal window; arg names the folder it starts in, or is NULL for the home folder */
void fs_changed(void);                    /* call after creating, moving or deleting files: file manager windows and the desktop reload */
