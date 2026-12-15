/* KamenOS - file manager: places, a folder listing with sizes and dates, and the usual file operations */
#include "desk.h"

#define HIST 16
#define TB_H 38                          /* toolbar */
#define SIDE_W 150                       /* places */
#define ST_H 24                          /* status line */
#define HDR_H 22                         /* column titles */
#define COL_W 124                        /* ui_list gives every extra column this much room */
enum { FM_OPEN = 1, FM_OPEN_NEW, FM_CUT, FM_COPY, FM_PASTE, FM_RENAME, FM_DELETE, FM_PROPS, FM_NEWDIR, FM_NEWFILE, FM_HIDDEN, FM_REFRESH,
       FM_BACK, FM_UP, FM_HOME, FM_PLACE, FM_NEWWIN, FM_CLOSE };

typedef struct {
    win_t *w; char dir[256], path[256], pend[330];          /* path is the text in the location field; pend is what an open dialog acts on */
    dent_t *ents; int n, total, sel, scroll, side_scroll, err;
    char hist[HIST][256]; int nhist;
    bool hidden, newdir, reveal;
} fm_t;
static char fclip[330]; static bool fclip_cut;               /* the file or folder picked with Cut or Copy */
static struct { const char *label; char path[24]; int icon; } places[12]; static int nplaces;
static const char *go_to;
static void fm_frame(win_t *w, ui_t *u);

static u32 c_dim(void) { return col_mix(cfg.win_bg, cfg.win_fg, 150); }
static u32 c_line(void) { return col_mix(cfg.win_bg, cfg.win_fg, 96); }
static void join(char *out, size_t cap, const char *dir, const char *name) { ksnprintf(out, cap, "%s/%s", strcmp(dir, "/") ? dir : "", name); }
static bool exists(const char *p) { ffs_stat_t st; return !vfs_stat(p, &st); }
static bool is_dir(const char *p) { ffs_stat_t st; return !vfs_stat(p, &st) && st.type == FFS_T_DIR; }
static bool inside(const char *p, const char *dir) { size_t l = strlen(dir); return !strncmp(p, dir, l) && (p[l] == '/' || !p[l]); }   /* p is dir or below it */
static dent_t *cur(fm_t *f) { return f->sel >= 0 && f->sel < f->n ? &f->ents[f->sel] : NULL; }
static void fmt_time(char *b, size_t cap, u64 t) {
    struct datetime d;
    if (!t) { b[0] = 0; return; }
    epoch_to_date(t, &d);
    ksnprintf(b, cap, "%04d-%02d-%02d %02d:%02d", d.year, d.mon, d.day, d.hour, d.min);
}
static const char *kind_of(const char *name, int type) {
    switch (icon_for(name, type)) {
    case IC_FOLDER: return "Folder";      case IC_TEXT: return "Text document";  case IC_WEB: return "Web page";
    case IC_IMAGE: return "Picture";      case IC_SCRIPT: return "Script or source file";
    }
    return "File";
}
static void fm_err(fm_t *f, const char *what, const char *path, int r) {
    char m[300];
    ksnprintf(m, sizeof m, "%s \"%s\": %s.", what, path_base(path), ffs_strerror(r));
    dlg_message(f->w, "File Manager", m, IC_WARN);
}

/* ---- the listing ---- */
static void fm_pick(fm_t *f, const char *name) {
    for (int i = 0; i < f->n; i++) if (!strcmp(f->ents[i].name, name)) { f->sel = i; f->reveal = true; return; }
}
static void fm_load(fm_t *f, const char *keep) {              /* keep: the entry to select again, may point into the old listing */
    char name[58] = "", was[256];
    if (keep) strlcpy(name, keep, sizeof name);
    strlcpy(was, f->dir, sizeof was);
    while (strcmp(f->dir, "/") && !is_dir(f->dir)) vfs_norm(f->dir, sizeof f->dir, f->dir, "..");       /* the folder is gone: show the nearest one left */
    if (strcmp(was, f->dir)) strlcpy(f->path, f->dir, sizeof f->path);
    if (f->ents) kfree(f->ents);
    f->ents = NULL; f->sel = -1; f->err = 0;
    int n = dir_load(f->dir, &f->ents);
    if (n < 0) { f->err = n; n = 0; }
    f->total = n;
    if (!f->hidden) { int k = 0; for (int i = 0; i < n; i++) if (f->ents[i].name[0] != '.') f->ents[k++] = f->ents[i]; n = k; }
    f->n = n;
    if (name[0]) fm_pick(f, name);
    win_set_title(f->w, strcmp(f->dir, "/") ? path_base(f->dir) : "Computer");
}
static bool fm_go(fm_t *f, const char *to, bool record) {
    char d[256], msg[340];
    vfs_norm(d, sizeof d, f->dir, to);
    if (!is_dir(d)) { ksnprintf(msg, sizeof msg, "There is no folder named \"%s\".", d); dlg_message(f->w, "File Manager", msg, IC_WARN); return false; }
    if (record && strcmp(d, f->dir)) {
        if (f->nhist == HIST) { memmove(f->hist[0], f->hist[1], (HIST - 1) * sizeof f->hist[0]); f->nhist--; }
        strlcpy(f->hist[f->nhist++], f->dir, sizeof f->hist[0]);
    }
    strlcpy(f->dir, d, sizeof f->dir); strlcpy(f->path, d, sizeof f->path);
    f->scroll = 0; f->w->focus = 0;
    fm_load(f, NULL);
    return true;
}
/* Something in the filesystem changed: every file manager window and the desktop show the new state. */
void fs_changed(void) {
    for (int i = 0; i < wm_count(); i++) {
        win_t *w = wm_get(i);
        if (w->frame != fm_frame || !wm_valid(w)) continue;
        fm_t *f = w->data; dent_t *e = cur(f);
        fm_load(f, e ? e->name : NULL); w->redraw = true;
    }
    desktop_reload();
}

/* ---- operations ---- */
static void fresh_name(char *out, size_t cap, const char *dir, const char *stem, const char *ext) {   /* "New Folder", "New Folder 2", ... */
    char p[330];
    for (int i = 1; i < 100; i++) {
        if (i == 1) ksnprintf(out, cap, "%s%s", stem, ext); else ksnprintf(out, cap, "%s %d%s", stem, i, ext);
        join(p, sizeof p, dir, out);
        if (!exists(p)) return;
    }
}
static bool copy_name(char *out, size_t cap, const char *dir, const char *base) {                     /* "notes (copy).txt", "notes (copy 2).txt", ... */
    const char *ext = path_ext(base); int stem = (int)strlen(base) - (*ext ? (int)strlen(ext) + 1 : 0); char p[330];
    for (int i = 1; i < 100; i++) {
        if (i == 1) ksnprintf(out, cap, "%.*s (copy)%s%s", stem, base, *ext ? "." : "", ext);
        else ksnprintf(out, cap, "%.*s (copy %d)%s%s", stem, base, i, *ext ? "." : "", ext);
        if (strlen(out) > FFS_NAME_MAX) return false;
        join(p, sizeof p, dir, out);
        if (!exists(p)) return true;
    }
    return false;
}
static void fm_paste(fm_t *f) {
    char dst[330], par[256], name[80], msg[300]; int r;
    if (!fclip[0]) return;
    if (!exists(fclip)) {
        ksnprintf(msg, sizeof msg, "\"%s\" no longer exists.", path_base(fclip)); dlg_message(f->w, "Paste", msg, IC_WARN);
        fclip[0] = 0; return;
    }
    if (is_dir(fclip) && inside(f->dir, fclip)) { dlg_message(f->w, "Paste", "A folder cannot be put inside itself.", IC_WARN); return; }
    strlcpy(name, path_base(fclip), sizeof name);
    join(dst, sizeof dst, f->dir, name);
    vfs_norm(par, sizeof par, fclip, "..");
    if (fclip_cut) {
        if (!strcmp(par, f->dir)) return;                          /* it is already here */
        if (exists(dst)) { ksnprintf(msg, sizeof msg, "This folder already has something named \"%s\".", name); dlg_message(f->w, "Paste", msg, IC_WARN); return; }
        if ((r = vfs_rename(fclip, dst))) fm_err(f, "Could not move", fclip, r); else fclip[0] = 0;
    } else {
        if (exists(dst)) {
            if (!copy_name(name, sizeof name, f->dir, path_base(fclip))) { dlg_message(f->w, "Paste", "The name of the copy would be too long. Rename the original first.", IC_WARN); return; }
            join(dst, sizeof dst, f->dir, name);
        }
        if ((r = vfs_copy(fclip, dst))) { vfs_rm_r(dst); fm_err(f, "Could not copy", fclip, r); }      /* dst did not exist before: remove the partial copy */
    }
    fs_changed();
    fm_pick(f, name);
}
static void fm_rename_cb(void *ctx, const char *text) {
    fm_t *f = ctx; char par[256], to[330], msg[300]; int r;
    if (!strcmp(text, path_base(f->pend))) return;
    if (!name_ok(text)) { dlg_message(f->w, "Rename", "That name cannot be used. Names may be up to 57 bytes long and must not contain a slash.", IC_WARN); return; }
    vfs_norm(par, sizeof par, f->pend, "..");
    join(to, sizeof to, par, text);
    if (exists(to)) { ksnprintf(msg, sizeof msg, "This folder already has something named \"%s\".", text); dlg_message(f->w, "Rename", msg, IC_WARN); return; }
    if ((r = vfs_rename(f->pend, to))) fm_err(f, "Could not rename", f->pend, r);
    else if (!strcmp(fclip, f->pend)) strlcpy(fclip, to, sizeof fclip);
    else if (inside(fclip, f->pend)) fclip[0] = 0;
    fs_changed();
    if (!r) fm_pick(f, text);
}
static void fm_delete_cb(void *ctx, bool yes) {
    fm_t *f = ctx; int r;
    if (!yes) return;
    if ((r = vfs_rm_r(f->pend))) fm_err(f, "Could not delete", f->pend, r);
    if (fclip[0] && !exists(fclip)) fclip[0] = 0;
    fs_changed();                                                  /* also after a failure: part of a folder may be gone */
}
static void fm_new_cb(void *ctx, const char *text) {
    fm_t *f = ctx; char p[330], msg[300]; int r; const char *title = f->newdir ? "New Folder" : "New Text File";
    if (!name_ok(text)) { dlg_message(f->w, title, "That name cannot be used. Names may be up to 57 bytes long and must not contain a slash.", IC_WARN); return; }
    join(p, sizeof p, f->pend, text);
    if (exists(p)) { ksnprintf(msg, sizeof msg, "This folder already has something named \"%s\".", text); dlg_message(f->w, title, msg, IC_WARN); return; }
    if ((r = f->newdir ? vfs_mkdir(p) : vfs_write_all(p, "", 0))) fm_err(f, f->newdir ? "Could not create the folder" : "Could not create the file", p, r);
    fs_changed();
    if (!r && !strcmp(f->pend, f->dir)) fm_pick(f, text);
}
static void fm_props(fm_t *f, const char *path) {
    ffs_stat_t st; char msg[640], sz[40], tm[24], par[256], what[96];
    if (vfs_stat(path, &st)) { fs_changed(); return; }
    vfs_norm(par, sizeof par, path, "..");
    fmt_time(tm, sizeof tm, st.mtime);
    if (st.type == FFS_T_DIR) {
        dent_t *v = NULL; int n = dir_load(path, &v);
        if (v) kfree(v);
        if (n < 0) strlcpy(what, "Contains: unknown", sizeof what); else ksnprintf(what, sizeof what, "Contains: %d item%s", n, n == 1 ? "" : "s");
    } else {
        fmt_size(sz, sizeof sz, st.size);
        if (st.size < 1024) ksnprintf(what, sizeof what, "Size: %s", sz); else ksnprintf(what, sizeof what, "Size: %s (%lu bytes)", sz, st.size);
    }
    ksnprintf(msg, sizeof msg, "Name: %s\nType: %s\n%s\nModified: %s\nLocation: %s", strcmp(path, "/") ? path_base(path) : "/", kind_of(path_base(path), st.type), what, tm, par);
    dlg_message(f->w, "Properties", msg, icon_for(path_base(path), st.type));
}
static void fm_do(fm_t *f, int act) {
    dent_t *e = cur(f); char full[330] = "", msg[200], nm[64];
    if (e) join(full, sizeof full, f->dir, e->name);
    switch (act) {
    case FM_BACK:
        while (f->nhist) { const char *h = f->hist[--f->nhist]; if (is_dir(h) && strcmp(h, f->dir)) { fm_go(f, h, false); break; } }
        break;
    case FM_UP:
        if (!strcmp(f->dir, "/")) break;
        strlcpy(nm, path_base(f->dir), sizeof nm);
        if (fm_go(f, "..", true)) fm_pick(f, nm);                  /* leave the folder we came out of selected */
        break;
    case FM_HOME: fm_go(f, "/home", true); break;
    case FM_PLACE: fm_go(f, go_to, true); break;
    case FM_REFRESH: fm_load(f, e ? e->name : NULL); break;
    case FM_HIDDEN: f->hidden = !f->hidden; fm_load(f, e ? e->name : NULL); break;
    case FM_NEWWIN: fm_open(f->dir); break;
    case FM_CLOSE: wm_request_close(f->w); break;
    case FM_OPEN: if (e) { if (e->type == FFS_T_DIR) fm_go(f, full, true); else app_open(full); } break;
    case FM_OPEN_NEW: if (e && e->type == FFS_T_DIR) fm_open(full); break;
    case FM_CUT: case FM_COPY: if (e) { strlcpy(fclip, full, sizeof fclip); fclip_cut = act == FM_CUT; } break;
    case FM_PASTE: fm_paste(f); break;
    case FM_RENAME: if (e) { strlcpy(f->pend, full, sizeof f->pend); dlg_input(f->w, "Rename", "New name:", e->name, fm_rename_cb, f); } break;
    case FM_DELETE:
        if (!e) break;
        strlcpy(f->pend, full, sizeof f->pend);
        if (e->type == FFS_T_DIR) ksnprintf(msg, sizeof msg, "Delete the folder \"%s\" and everything in it permanently? This cannot be undone.", e->name);
        else ksnprintf(msg, sizeof msg, "Delete \"%s\" permanently? This cannot be undone.", e->name);
        dlg_confirm(f->w, "Delete", msg, fm_delete_cb, f);
        break;
    case FM_NEWDIR: case FM_NEWFILE:
        f->newdir = act == FM_NEWDIR; strlcpy(f->pend, f->dir, sizeof f->pend);
        fresh_name(nm, sizeof nm, f->dir, f->newdir ? "New Folder" : "New File", f->newdir ? "" : ".txt");
        dlg_input(f->w, f->newdir ? "New Folder" : "New Text File", f->newdir ? "Folder name:" : "File name:", nm, fm_new_cb, f);
        break;
    case FM_PROPS: fm_props(f, e ? full : f->dir); break;
    }
}

/* ---- context menu ---- */
#define SEP { NULL, -1, 0, NULL, 0, MI_SEP }
static mitem_t fm_items[12];
static void fm_menu_cb(int id, void *ctx) {
    for (int i = 0; i < wm_count(); i++) {
        win_t *w = wm_get(i);
        if (w->id == (int)(intptr_t)ctx && w->frame == fm_frame && wm_valid(w)) { fm_do(w->data, id); if (wm_valid(w)) w->redraw = true; return; }
    }
}
static void fm_menu(fm_t *f, int x, int y) {
    dent_t *e = cur(f); int n = 0, paste = fclip[0] ? 0 : MI_DISABLED;
    if (e) {
        fm_items[n++] = (mitem_t){ "Open", IC_OPEN, FM_OPEN };
        if (e->type == FFS_T_DIR) fm_items[n++] = (mitem_t){ "Open in New Window", -1, FM_OPEN_NEW };
        fm_items[n++] = (mitem_t)SEP;
        fm_items[n++] = (mitem_t){ "Cut", -1, FM_CUT };
        fm_items[n++] = (mitem_t){ "Copy", -1, FM_COPY };
        fm_items[n++] = (mitem_t){ "Paste", -1, FM_PASTE, NULL, 0, paste };
        fm_items[n++] = (mitem_t)SEP;
        fm_items[n++] = (mitem_t){ "Rename\xE2\x80\xA6", -1, FM_RENAME };
        fm_items[n++] = (mitem_t){ "Delete", IC_DELETE, FM_DELETE };
    } else {
        fm_items[n++] = (mitem_t){ "New Folder\xE2\x80\xA6", IC_NEWFOLDER, FM_NEWDIR };
        fm_items[n++] = (mitem_t){ "New Text File\xE2\x80\xA6", IC_NEWFILE, FM_NEWFILE };
        fm_items[n++] = (mitem_t)SEP;
        fm_items[n++] = (mitem_t){ "Paste", -1, FM_PASTE, NULL, 0, paste };
        fm_items[n++] = (mitem_t)SEP;
        fm_items[n++] = (mitem_t){ "Show Hidden Files", -1, FM_HIDDEN, NULL, 0, f->hidden ? MI_CHECKED : 0 };
        fm_items[n++] = (mitem_t){ "Refresh", IC_REFRESH, FM_REFRESH };
    }
    fm_items[n++] = (mitem_t)SEP;
    fm_items[n++] = (mitem_t){ "Properties", IC_INFO, FM_PROPS };
    menu_popup(x, y, fm_items, n, fm_menu_cb, (void *)(intptr_t)f->w->id);
}

/* ---- window ---- */
static const char *fm_row(void *ctx, int i, int *icon) {
    static char row[160]; fm_t *f = ctx; dent_t *e = &f->ents[i]; char sz[32] = "", tm[24];
    *icon = icon_for(e->name, e->type);
    if (e->type != FFS_T_DIR) fmt_size(sz, sizeof sz, e->size);
    fmt_time(tm, sizeof tm, e->mtime);
    ksnprintf(row, sizeof row, "%s\t%s\t%s", e->name, sz, tm);
    return row;
}
static const char *side_row(void *ctx, int i, int *icon) { *icon = places[i].icon; return places[i].label; }
static void build_places(void) {
    static const struct { const char *label, *path; int icon; } fixed[] = { { "Home", "/home", IC_HOME }, { "Desktop", "/home/Desktop", IC_DESKTOP },
        { "Documents", "/home/Documents", IC_FOLDER }, { "Pictures", "/home/Pictures", IC_IMAGE }, { "Computer", "/", IC_COMPUTER } };
    nplaces = 0;
    for (int i = 0; i < ARRAY_LEN(fixed); i++, nplaces++) { places[nplaces].label = fixed[i].label; places[nplaces].icon = fixed[i].icon; strlcpy(places[nplaces].path, fixed[i].path, sizeof places[0].path); }
    for (int i = 0; i < nmounts && nplaces < ARRAY_LEN(places); i++) if (strcmp(mounts[i].prefix, "/")) {            /* other mounted volumes */
        strlcpy(places[nplaces].path, mounts[i].prefix, sizeof places[0].path);
        places[nplaces].label = places[nplaces].path; places[nplaces].icon = IC_DISK; nplaces++;
    }
}
static int fold(int c) { return (c >= 'A' && c <= 'Z') || (c >= 0x410 && c <= 0x42F) ? c + 32 : c == 0x401 ? 0x451 : c; }
static void fm_typed(fm_t *f, int key) {                           /* a letter jumps to the next entry that starts with it */
    for (int j = 1; j <= f->n; j++) {
        int i = (MAX(f->sel, -1) + j) % f->n; const char *p = f->ents[i].name;
        if (fold(utf8_dec(&p)) == fold(key)) { f->sel = i; f->reveal = true; return; }
    }
}
static void fm_frame(win_t *w, ui_t *u) {
    static const struct { int icon, act; } tb[5] = { { IC_BACK, FM_BACK }, { IC_UP, FM_UP }, { IC_HOME, FM_HOME }, { IC_REFRESH, FM_REFRESH }, { IC_NEWFOLDER, FM_NEWDIR } };
    fm_t *f = w->data; int W = u->W, H = u->H, act = 0; char buf[200], sz[40];
    bool side = W >= 480; int lx = side ? SIDE_W + 12 : 6;
    rect_t path_r = R(162, 6, W - 168, 26), hdr = R(lx, TB_H, W - lx - 6, HDR_H), lr = R(lx, TB_H + HDR_H - 1, W - lx - 6, H - TB_H - HDR_H - ST_H + 1);
    /* the same geometry ui_list works out, for the column titles and for telling a row from the scroll bar */
    rect_t in = rect_grow(lr, -1); int rh = font_h(u->f) + 6; bool bar = f->n * rh > in.h; int vw = in.w - (bar ? 14 : 0), nc = vw - 2 * COL_W < 150 ? 0 : 2;
    rect_t rows = R(in.x, in.y, vw, in.h);

    for (int i = 0; i < 5; i++) {
        rect_t b = R(6 + i * 30, 6, 28, 26);
        if ((tb[i].act == FM_BACK && !f->nhist) || (tb[i].act == FM_UP && !strcmp(f->dir, "/"))) gfx_icon_dim(u->s, b.x + 6, b.y + 5, 16, tb[i].icon, 80);
        else if (ui_icon_button(u, b, tb[i].icon, NULL)) act = tb[i].act;
    }
    if (ui_text(u, path_r, f->path, sizeof f->path)) {             /* Enter in the location field: a folder is opened, a file is shown in its folder */
        char p[256], par[256];
        vfs_norm(p, sizeof p, f->dir, f->path);
        if (!is_dir(p) && exists(p)) { vfs_norm(par, sizeof par, p, ".."); if (fm_go(f, par, true)) fm_pick(f, path_base(p)); }
        else fm_go(f, p, true);
    }
    bool typing = ui_focused(w, path_r);
    if (typing && ui_key(u, 27, 0)) { strlcpy(f->path, f->dir, sizeof f->path); w->focus = 0; typing = false; }

    if (f->reveal) {
        f->reveal = false;
        if (f->sel >= 0) { if (f->sel * rh < f->scroll) f->scroll = f->sel * rh; if ((f->sel + 1) * rh > f->scroll + in.h) f->scroll = (f->sel + 1) * rh - in.h; }
    }
    bool rclick = u->ev.type == EV_DOWN && u->ev.btn == 2 && !u->used && rect_has(rows, u->mx, u->my);
    if (ui_list(u, lr, f->n, fm_row, f, &f->sel, &f->scroll) == 2) act = FM_OPEN;          /* before the places, so the arrow keys belong to it */
    if (rclick) fm_menu(f, mouse_x, mouse_y);
    if (!f->n) ui_label_c(u, R(in.x, in.y + 28, in.w, 24), f->err ? "This folder cannot be read" : f->total ? "Everything in this folder is hidden" : "This folder is empty",
                          0, col_mix(cfg.base_bg, cfg.base_fg, 130), u->f);
    if (side) {
        int ss = -1;
        build_places();
        for (int i = 0; i < nplaces; i++) if (!strcmp(places[i].path, f->dir)) ss = i;
        if (ui_list(u, R(6, TB_H, SIDE_W, H - TB_H - ST_H), nplaces, side_row, NULL, &ss, &f->side_scroll) == 1 && ss >= 0 && ss < nplaces) { go_to = places[ss].path; act = FM_PLACE; }
    }

    if (!act) {
        if (ui_key(u, K_LEFT, MOD_ALT)) act = FM_BACK;
        else if (ui_key(u, K_UP, MOD_ALT)) act = FM_UP;
        else if (ui_key(u, K_HOME, MOD_ALT)) act = FM_HOME;
        else if (ui_key(u, K_F5, 0)) act = FM_REFRESH;
        else if (ui_key(u, 'l', MOD_CTRL)) ui_focus(w, path_r);
        else if (ui_key(u, 'h', MOD_CTRL)) act = FM_HIDDEN;
        else if (ui_key(u, 'n', MOD_CTRL)) act = (u->ev.mods & MOD_SHIFT) ? FM_NEWDIR : FM_NEWWIN;
        else if (ui_key(u, 'w', MOD_CTRL)) act = FM_CLOSE;
        else if (!typing) {
            if (ui_key(u, '\b', 0)) act = FM_UP;
            else if (ui_key(u, K_DEL, 0)) act = FM_DELETE;
            else if (ui_key(u, K_F2, 0)) act = FM_RENAME;
            else if (ui_key(u, 'c', MOD_CTRL)) act = FM_COPY;
            else if (ui_key(u, 'x', MOD_CTRL)) act = FM_CUT;
            else if (ui_key(u, 'v', MOD_CTRL)) act = FM_PASTE;
            else if (ui_key(u, '\n', MOD_ALT)) act = FM_PROPS;
            else if (ui_key(u, K_MENU, 0)) fm_menu(f, w->r.x + in.x + 30, w->r.y + in.y + (f->sel >= 0 ? CLAMP((f->sel + 1) * rh - f->scroll, 0, in.h) : 8));
            else if (u->ev.type == EV_KEY && !u->used && !(u->ev.mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) && u->ev.key > 32 && u->ev.key < 0xE000 && u->ev.key != 127 && f->n) {
                u->used = true; fm_typed(f, u->ev.key);
            }
        }
    }

    gfx_fill(u->s, hdr, col_light(cfg.win_bg, -8)); gfx_frame(u->s, hdr, c_line());
    ui_label_c(u, R(in.x + 26, hdr.y, vw - nc * COL_W - 30, HDR_H), "Name", -1, c_dim(), u->f);
    if (nc) {
        ui_label_c(u, R(in.x + vw - 2 * COL_W, hdr.y, COL_W - 8, HDR_H), "Size", -1, c_dim(), u->f);
        ui_label_c(u, R(in.x + vw - COL_W, hdr.y, COL_W - 8, HDR_H), "Modified", -1, c_dim(), u->f);
    }
    dent_t *e = cur(f); u64 tot, av;
    if (e && e->type == FFS_T_DIR) ksnprintf(buf, sizeof buf, "\"%s\"  folder", e->name);
    else if (e) { fmt_size(sz, sizeof sz, e->size); ksnprintf(buf, sizeof buf, "\"%s\"  %s, %s", e->name, kind_of(e->name, e->type), sz); }
    else if (f->total > f->n) ksnprintf(buf, sizeof buf, "%d item%s, %d hidden", f->n, f->n == 1 ? "" : "s", f->total - f->n);
    else ksnprintf(buf, sizeof buf, "%d item%s", f->n, f->n == 1 ? "" : "s");
    ui_label(u, R(10, H - ST_H, W - 228, ST_H), buf, -1);
    if (!vfs_statfs(f->dir, &tot, &av)) {
        fmt_size(sz, sizeof sz, av);
        ksnprintf(buf, sizeof buf, "%s  |  %s free", mounts[0].fs->dev->mem ? "RAM only" : "USB", sz);
    } else strlcpy(buf, "Storage offline", sizeof buf);
    ui_label_c(u, R(W - 210, H - ST_H, 200, ST_H), buf, 1, c_dim(), u->f);

    if (act) fm_do(f, act);                                        /* last: it may replace the listing or close the window */
}
static void fm_closed(win_t *w) { fm_t *f = w->data; if (f->ents) kfree(f->ents); kfree(f); }
void fm_open(const char *arg) {
    char p[256], nm[64] = "";
    fm_t *f = kzalloc(sizeof *f);
    win_t *w = win_create("File Manager", IC_FOLDER, 760, 480, fm_frame, f);
    if (!w) { kfree(f); return; }
    f->w = w; w->on_close = fm_closed; w->min_w = 420; w->min_h = 260;
    vfs_norm(p, sizeof p, "/", arg && *arg ? arg : "/home");
    if (!is_dir(p)) {
        if (exists(p)) { strlcpy(nm, path_base(p), sizeof nm); vfs_norm(p, sizeof p, p, ".."); }      /* a file: open its folder with the file selected */
        else strlcpy(p, is_dir("/home") ? "/home" : "/", sizeof p);
    }
    strlcpy(f->dir, p, sizeof f->dir); strlcpy(f->path, p, sizeof f->path);
    fm_load(f, nm[0] ? nm : NULL);
}
