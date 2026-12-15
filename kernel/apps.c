/* KamenOS - applications: registry, launching, file associations, and the small built-in tools (about, run, power, system log) */
#include "desk.h"
#include "web.h"

#define BW 96
#define BH 26
const char *const app_names[APP_COUNT] = { "File Manager", "Terminal", "Text Editor", "Web Browser", "Settings", "System Monitor", "Calculator", "Image Viewer",
    "About KamenOS", "Mines", "Network", "Disks", "System Log", "Run Program", "Shut Down", "TinyGL" };
const int app_icons[APP_COUNT] = { IC_FOLDER, IC_TERM, IC_EDITOR, IC_WEB, IC_SETTINGS, IC_MONITOR, IC_CALC, IC_IMAGE, IC_INFO, IC_GAME, IC_NET, IC_DISK, IC_SCRIPT, IC_TERM, IC_POWER, IC_LOGO };

static u32 c_dim(void) { return col_mix(cfg.win_bg, cfg.win_fg, 150); }
/* tools that only ever need one window: a second launch brings the first one forward */
static bool raise_one(win_t *w) { if (w && wm_valid(w)) { wm_activate(w); return true; } return false; }

/* ---- About ---- */
static win_t *about_win;
static void about_closed(win_t *w) { if (about_win == w) about_win = NULL; }
static void about_row(ui_t *u, int y, const char *key, const char *val) {
    ui_label_c(u, R(20, y, 90, 20), key, -1, c_dim(), u->f);
    ui_label(u, R(112, y, u->W - 124, 20), val, -1);
}
static void about_frame(win_t *w, ui_t *u) {
    char b[160]; u64 up = time_ms() / 1000; int y = 100;
    gfx_icon(u->s, 20, 16, 64, IC_LOGO);
    gfx_text(u->s, 100, 20, "KamenOS " KAMENOS_VERSION, font_get(FACE_SANS, true, 24), cfg.win_fg);
    ui_label_c(u, R(100, 54, u->W - 112, 20), "A small desktop operating system", -1, c_dim(), u->f);
    gfx_fill(u->s, R(16, 90, u->W - 32, 1), col_mix(cfg.win_bg, cfg.win_fg, 60));
    about_row(u, y, "Processor", cpu_brand[0] ? cpu_brand : cpu_vendor); y += 22;
    ksnprintf(b, sizeof b, "%lu MiB, %lu MiB in use", mm_ram_bytes >> 20, mm_used_bytes >> 20);
    about_row(u, y, "Memory", b); y += 22;
    ksnprintf(b, sizeof b, "%d \xC3\x97 %d", screen.w, screen.h);
    about_row(u, y, "Display", b); y += 22;
    about_row(u, y, "Firmware", firmware_name); y += 22;
    about_row(u, y, "Computer", cfg.hostname); y += 22;
    fmt_duration(b, sizeof b, up);
    about_row(u, y, "Running for", b); y += 22;
    about_row(u, y, "Storage", storage_status());
    if (ui_button(u, R(u->W - BW - 12, u->H - BH - 12, BW, BH), "Close") | ui_key(u, 27, 0) | ui_key(u, '\n', 0)) win_close(w);
}
static void about_open(const char *arg) {
    if (raise_one(about_win)) return;
    win_t *w = win_create("About KamenOS", IC_INFO, 400, 306, about_frame, NULL);
    if (!w) return;
    w->flags |= WF_FIXED; w->on_close = about_closed; w->tick_ms = 1000; win_center(w); about_win = w;
}

/* ---- Shut Down ---- */
static win_t *power_win;
static void force_power(void *ctx, bool yes) {
    if (!yes) return;
    if (ctx) sys_poweroff(); else sys_reboot();
}
static void power_closed(win_t *w) { if (power_win == w) power_win = NULL; }
static void power_frame(win_t *w, ui_t *u) {
    int by = u->H - BH - 12, x = u->W - 3 * BW - 28;
    gfx_icon(u->s, 16, 16, 32, IC_POWER);
    ui_wrap(u, R(64, 16, u->W - 80, by - 24), "Shut down or restart this computer? Unsaved work in open windows will be lost.", cfg.win_fg, u->f);
    bool off = ui_button(u, R(x, by, BW, BH), "Shut Down"), again = ui_button(u, R(x + BW + 8, by, BW, BH), "Restart");
    if (ui_button(u, R(x + 2 * BW + 16, by, BW, BH), "Cancel") | ui_key(u, 27, 0)) { win_close(w); return; }
    if (!off && !again) return;
    if (storage_sync()) {
        dlg_confirm(w, "Changes not saved", off ? "Some changes could not be saved. Shut down anyway?" : "Some changes could not be saved. Restart anyway?", force_power, off ? w : NULL);
        return;
    }
    klog("power: %s requested from the desktop", off ? "shutdown" : "restart");
    if (off) sys_poweroff(); else sys_reboot();
}
static void power_open(const char *arg) {
    if (raise_one(power_win)) return;
    win_t *w = win_create("Shut Down", IC_POWER, 420, 116, power_frame, NULL);
    if (!w) return;
    w->flags |= WF_DIALOG; w->on_close = power_closed; win_center(w); power_win = w;
}

/* ---- System Log ---- */
typedef struct { int scroll; bool follow; u32 seen; } logv_t;
static win_t *log_win;
static void log_closed(win_t *w) { kfree(w->data); if (log_win == w) log_win = NULL; }
static void log_frame(win_t *w, ui_t *u) {
    logv_t *l = w->data; font_t *m = font_get(FACE_MONO, false, 12); int lh = font_h(m) + 1, lines = 0, sbw = 14;
    rect_t body = R(0, 0, u->W - sbw, u->H);
    for (const char *p = klog_buf; *p; p++) if (*p == '\n') lines++;
    int total = lines * lh + 8, page = body.h, max = MAX(total - page, 0);
    if (u->ev.type == EV_WHEEL && !u->used) { l->scroll += u->ev.wheel * lh * 3; u->used = true; }
    if (ui_key(u, K_UP, 0)) l->scroll -= lh; else if (ui_key(u, K_DOWN, 0)) l->scroll += lh;
    else if (ui_key(u, K_PGUP, 0)) l->scroll -= page - lh; else if (ui_key(u, K_PGDN, 0)) l->scroll += page - lh;
    else if (ui_key(u, K_HOME, 0)) l->scroll = 0; else if (ui_key(u, K_END, 0)) l->scroll = max;
    else if (klog_len != l->seen && l->follow) l->scroll = max;                  /* stay on the newest line unless the reader scrolled away */
    l->seen = klog_len;
    ui_vscroll(u, R(u->W - sbw, 0, sbw, u->H), &l->scroll, total, page);         /* also clamps the position */
    l->follow = l->scroll >= max;
    gfx_fill(u->s, body, cfg.base_bg);
    surf_clip(u->s, body);
    int y = 4 - l->scroll;
    for (const char *p = klog_buf; *p && y < body.h;) {
        const char *nl = strchr(p, '\n'); int n = nl ? (int)(nl - p) : (int)strlen(p);
        if (y + lh > 0) gfx_textn(u->s, 6, y, p, n, m, cfg.base_fg);
        y += lh; p += n + (nl ? 1 : 0);
    }
    surf_unclip(u->s);
}
static void log_open(const char *arg) {
    if (raise_one(log_win)) return;
    logv_t *l = kzalloc(sizeof *l);
    win_t *w = win_create("System Log", IC_SCRIPT, 720, 420, log_frame, l);
    if (!w) { kfree(l); return; }
    l->follow = true; w->on_close = log_closed; w->tick_ms = 500; log_win = w;
}

/* ---- Run Program ---- */
static const struct { const char *cmd; int app; } run_cmds[] = {
    { "tinygl", APP_GL },
    { "files", APP_FILES }, { "terminal", APP_TERM }, { "term", APP_TERM }, { "editor", APP_EDITOR }, { "edit", APP_EDITOR }, { "browser", APP_BROWSER }, { "web", APP_BROWSER },
    { "settings", APP_SETTINGS }, { "monitor", APP_MONITOR }, { "calculator", APP_CALC }, { "calc", APP_CALC }, { "image", APP_IMAGE }, { "about", APP_ABOUT },
    { "mines", APP_MINES }, { "network", APP_NET }, { "disks", APP_DISKS }, { "log", APP_LOG }, { "shutdown", APP_POWER },
};
static void run_cb(void *ctx, const char *text) {
    char cmd[160], msg[240], *arg; ffs_stat_t st;
    while (*text == ' ') text++;
    strlcpy(cmd, text, sizeof cmd);
    for (int n = (int)strlen(cmd); n > 0 && cmd[n - 1] == ' '; n--) cmd[n - 1] = 0;
    if (!cmd[0]) return;
    if (cmd[0] == '/') {                                            /* a path opens with the application for its type */
        if (!vfs_stat(cmd, &st)) app_open(cmd);
        else { ksnprintf(msg, sizeof msg, "There is no file or folder named \"%s\".", cmd); dlg_message(NULL, "Run Program", msg, IC_WARN); }
        return;
    }
    if ((arg = strchr(cmd, ' '))) { *arg++ = 0; while (*arg == ' ') arg++; if (!*arg) arg = NULL; }
    for (int i = 0; i < ARRAY_LEN(run_cmds); i++) if (!strcasecmp(cmd, run_cmds[i].cmd)) { app_launch(run_cmds[i].app, arg); return; }
    ksnprintf(msg, sizeof msg, "\"%s\" is not a program. Type a program name such as files, terminal, editor, settings or log, or a path that starts with a slash.", cmd);
    dlg_message(NULL, "Run Program", msg, IC_WARN);
}
static void run_open(const char *arg) { dlg_input(NULL, "Run Program", "Program name or path to open:", "", run_cb, NULL); }

/* ---- registry ---- */
static void (*const app_entry[APP_COUNT])(const char *arg) = {
    [APP_BROWSER] = browser_open, [APP_NET] = network_open, [APP_GL] = render_open,
    [APP_FILES] = fm_open, [APP_EDITOR] = ed_open, [APP_SETTINGS] = set_open, [APP_ABOUT] = about_open, [APP_LOG] = log_open, [APP_RUN] = run_open, [APP_POWER] = power_open,
    [APP_TERM] = term_open, [APP_CALC] = calc_open, [APP_MINES] = mines_open, [APP_IMAGE] = iv_open, [APP_MONITOR] = mon_open,
};
void app_launch(int app, const char *arg) {
    char msg[96];
    if (app < 0 || app >= APP_COUNT) return;
    if (app == APP_DISKS) { mon_open("storage"); return; }
    if (app_entry[app]) { app_entry[app](arg); return; }
    ksnprintf(msg, sizeof msg, "%s is not part of this build yet", app_names[app]);
    notify(msg);
}
int icon_for(const char *name, int type) {
    static const struct { const char *ext; int icon; } map[] = { { "txt", IC_TEXT }, { "md", IC_TEXT }, { "conf", IC_TEXT }, { "log", IC_TEXT }, { "htm", IC_WEB }, { "html", IC_WEB },
        { "bmp", IC_IMAGE }, { "sh", IC_SCRIPT }, { "c", IC_SCRIPT }, { "h", IC_SCRIPT } };
    const char *e = path_ext(name);
    if (type == FFS_T_DIR) return IC_FOLDER;
    for (int i = 0; i < ARRAY_LEN(map); i++) if (!strcasecmp(e, map[i].ext)) return map[i].icon;
    return IC_FILE;
}
void app_open(const char *path) {
    ffs_stat_t st; const char *e = path_ext(path);
    if (vfs_stat(path, &st)) { notify("That file or folder no longer exists"); desktop_reload(); return; }
    if (st.type == FFS_T_DIR) app_launch(APP_FILES, path);
    else if (!strcasecmp(e, "bmp")) app_launch(APP_IMAGE, path);
    else if (!strcasecmp(e, "htm") || !strcasecmp(e, "html")) app_launch(APP_BROWSER, path);
    else app_launch(APP_EDITOR, path);
}
