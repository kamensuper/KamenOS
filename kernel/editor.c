/* KamenOS - text editor: one document per window, selection, clipboard, undo and redo, find and replace */
#include "desk.h"

#define TB_H 34                          /* toolbar */
#define ST_H 22                          /* status line */
#define ROW_H 32                         /* one row of the find bar */
#define SBW 14                           /* scroll bars */
#define PADX 4
#define PADY 2
#define TABW 4                           /* columns between tab stops */
#define TEXT_ID 2                        /* w->active while a selection is dragged; the toolkit's own widget ids are odd */
#define HS_ID 4
#define UNDO_MAX 256
#define UNDO_BYTES (8 << 20)
#define DOC_MAX (16 << 20)
#define OPEN_MAX (8u << 20)
#define MEASURE_MAX (512 << 10)          /* up to this size the longest line is measured again after every change */
enum { U_TYPE = 1, U_BACK, U_DEL };      /* kinds of change that join the previous undo step */
enum { ED_NEW = 1, ED_OPEN, ED_SAVE, ED_SAVEAS, ED_CLOSE, ED_UNDO, ED_REDO, ED_CUT, ED_COPY, ED_PASTE, ED_DELETE, ED_SELALL,
       ED_FIND, ED_REPLACE, ED_HIDEBAR, ED_NEXT, ED_PREV, ED_REPL1, ED_REPLALL, ED_GOTO, ED_LINES };

/* One undo step: replacing `nins` bytes at `pos` with `text` (`ndel` bytes) takes the document back. Applying a step turns it into its inverse.
   `cb` is where the caret goes when the step is applied and `ca` where it goes when its inverse is; -1 means behind the restored text. */
typedef struct { int pos, ndel, nins, kind; u32 id; char *text; int cb, ca; } urec_t;
typedef struct {
    win_t *w; char path[256];
    char *t; int len, cap;                                  /* the text, NUL-terminated, never containing a NUL */
    int *ls, nl, lcap;                                      /* byte offset at which each line starts */
    int caret, anchor, goal, sx, sy, maxcol, wdirty;
    bool reveal, seal, crlf;                                /* seal: the next change starts a new undo step */
    urec_t undo[UNDO_MAX], redo[UNDO_MAX]; int nundo, nredo; u32 idseq, base_id, saved_id;
    int bar, ffield, mcase; char find[128], repl[128], note[64];
} ed_t;
typedef struct { font_t *m; int lh, cw, gw, vh; rect_t body, tr, f0, f1; bool hbar; } lay_t;
static void ed_frame(win_t *w, ui_t *u);
static void ed_do(ed_t *e, int act);

static u32 c_dim(void) { return col_mix(cfg.win_bg, cfg.win_fg, 150); }
static u32 c_line(void) { return col_mix(cfg.win_bg, cfg.win_fg, 96); }
static const char *ed_name(ed_t *e) { return e->path[0] ? path_base(e->path) : "Untitled"; }
static u32 top_id(ed_t *e) { return e->nundo ? e->undo[e->nundo - 1].id : e->base_id; }
static bool ed_modified(ed_t *e) { return top_id(e) != e->saved_id; }
static int sel_a(ed_t *e) { return MIN(e->caret, e->anchor); }
static int sel_b(ed_t *e) { return MAX(e->caret, e->anchor); }

/* ---- positions ---- */
static int line_of(ed_t *e, int off) {
    int lo = 0, hi = e->nl - 1;
    while (lo < hi) { int mid = (lo + hi + 1) / 2; if (e->ls[mid] <= off) lo = mid; else hi = mid - 1; }
    return lo;
}
static int lend(ed_t *e, int ln) { return ln + 1 < e->nl ? e->ls[ln + 1] - 1 : e->len; }
static int nxt(ed_t *e, int i) { if (i < e->len) i++; while (i < e->len && ((u8)e->t[i] & 0xC0) == 0x80) i++; return i; }
static int prv(ed_t *e, int i) { if (i > 0) i--; while (i > 0 && ((u8)e->t[i] & 0xC0) == 0x80) i--; return i; }
static int col_at(ed_t *e, int ln, int off) {                /* screen column of a byte offset in line ln */
    const char *p = e->t + e->ls[ln], *end = e->t + off; int c = 0;
    while (p < end) c = utf8_dec(&p) == '\t' ? (c / TABW + 1) * TABW : c + 1;
    return c;
}
static int off_at(ed_t *e, int ln, int col) {                /* the offset in line ln nearest to a screen column */
    const char *p = e->t + e->ls[ln], *end = e->t + lend(e, ln); int c = 0;
    while (p < end) {
        const char *q = p; int nc = utf8_dec(&q) == '\t' ? (c / TABW + 1) * TABW : c + 1;
        if (col * 2 < c + nc) break;
        c = nc; p = q;
    }
    return (int)(p - e->t);
}
static bool wordch(char ch) { u8 c = (u8)ch; return c >= 0x80 || c == '_' || (c >= '0' && c <= '9') || ((c | 32) >= 'a' && (c | 32) <= 'z'); }
static int word_left(ed_t *e, int i) { while (i > 0 && !wordch(e->t[i - 1])) i--; while (i > 0 && wordch(e->t[i - 1])) i--; return i; }
static int word_right(ed_t *e, int i) { while (i < e->len && wordch(e->t[i])) i++; while (i < e->len && !wordch(e->t[i])) i++; return i; }
static void ed_measure(ed_t *e) {                            /* width of the longest line, in columns */
    int col = 0, max = 0;
    for (int i = 0; i < e->len; i++) {
        u8 c = (u8)e->t[i];
        if (c == '\n') { if (col > max) max = col; col = 0; }
        else if (c == '\t') col = (col / TABW + 1) * TABW;
        else if ((c & 0xC0) != 0x80) col++;
    }
    e->maxcol = MAX(max, col);
}

/* ---- changing the text ---- */
static bool ed_raw(ed_t *e, int pos, int ndel, const char *ins, int nins) {      /* ins must not point into the document */
    int nlen = e->len - ndel + nins, k = 0;
    for (int i = 0; i < nins; i++) k += ins[i] == '\n';
    if (nlen + 1 > e->cap) {
        int nc = nlen + nlen / 4 + 1024; char *t = kmalloc_try((size_t)nc);
        if (!t) return false;
        memcpy(t, e->t, (size_t)e->len + 1); kfree(e->t); e->t = t; e->cap = nc;
    }
    if (e->nl + k > e->lcap) {
        int nc = e->nl + k + (e->nl + k) / 4 + 256; int *l = kmalloc_try((size_t)nc * sizeof *l);
        if (!l) return false;
        memcpy(l, e->ls, (size_t)e->nl * sizeof *l); kfree(e->ls); e->ls = l; e->lcap = nc;
    }
    int first = line_of(e, pos), last = line_of(e, pos + ndel), d = nins - ndel;   /* the lines that started inside the removed part go away */
    memmove(e->t + pos + nins, e->t + pos + ndel, (size_t)(e->len - pos - ndel) + 1);
    memcpy(e->t + pos, ins, (size_t)nins); e->len = nlen;
    memmove(e->ls + first + 1 + k, e->ls + last + 1, (size_t)(e->nl - last - 1) * sizeof *e->ls);
    for (int i = 0, j = first + 1; i < nins; i++) if (ins[i] == '\n') e->ls[j++] = pos + i + 1;
    e->nl += k - (last - first);
    for (int i = first + 1 + k; i < e->nl; i++) e->ls[i] += d;
    e->wdirty = MAX(e->wdirty, 1);
    return true;
}
static void undo_drop(ed_t *e) {                             /* forget the oldest step */
    e->base_id = e->undo[0].id;
    if (e->undo[0].text) kfree(e->undo[0].text);
    memmove(e->undo, e->undo + 1, (size_t)(--e->nundo) * sizeof e->undo[0]);
}
static void redo_clear(ed_t *e) { while (e->nredo) { urec_t *r = &e->redo[--e->nredo]; if (r->text) kfree(r->text); } }
static void undo_clear(ed_t *e) { while (e->nundo) { urec_t *r = &e->undo[--e->nundo]; if (r->text) kfree(r->text); } redo_clear(e); }
/* Replace ndel bytes at pos with ins and record how to undo it. The caret ends up behind the inserted text. */
static bool ed_edit(ed_t *e, int pos, int ndel, const char *ins, int nins, int kind) {
    urec_t *top = e->nundo ? &e->undo[e->nundo - 1] : NULL; char *save = NULL; int join = 0;
    if (!ndel && !nins) return true;
    if (e->len - ndel + nins > DOC_MAX) { notify("A document cannot be larger than 16 MiB"); return false; }
    if (top && !e->seal && kind && top->kind == kind) {
        if (kind == U_TYPE && !ndel && top->pos + top->nins == pos) join = 1;
        else if (kind == U_BACK && !nins && !top->nins && pos + ndel == top->pos) join = 2;
        else if (kind == U_DEL && !nins && !top->nins && pos == top->pos) join = 3;
    }
    if (join >= 2) {
        if (!(save = kmalloc_try((size_t)(top->ndel + ndel) + 1))) goto oom;
        if (join == 2) { memcpy(save, e->t + pos, (size_t)ndel); memcpy(save + ndel, top->text, (size_t)top->ndel); }
        else { memcpy(save, top->text, (size_t)top->ndel); memcpy(save + top->ndel, e->t + pos, (size_t)ndel); }
    } else if (!join && ndel) {
        if (!(save = kmalloc_try((size_t)ndel + 1))) goto oom;
        memcpy(save, e->t + pos, (size_t)ndel);
    }
    if (!ed_raw(e, pos, ndel, ins, nins)) { if (save) kfree(save); goto oom; }
    redo_clear(e);
    if (join == 1) top->nins += nins;
    else if (join) { kfree(top->text); top->text = save; top->ndel += ndel; top->pos = pos; }
    else {
        if (e->nundo == UNDO_MAX) undo_drop(e);
        e->undo[e->nundo++] = (urec_t){ pos, ndel, nins, kind, ++e->idseq, save, -1, -1 };
        for (;;) {                                           /* keep the memory held for undo within bounds, but always the newest step */
            i64 held = 0;
            for (int i = 0; i < e->nundo; i++) held += e->undo[i].ndel;
            if (held <= UNDO_BYTES || e->nundo < 2) break;
            undo_drop(e);
        }
    }
    e->seal = false; e->caret = e->anchor = pos + nins; e->goal = -1; e->reveal = true; e->note[0] = 0;
    return true;
oom:
    notify("Not enough memory for this change");
    return false;
}
static bool ed_apply(ed_t *e, urec_t *r) {                   /* carry out an undo or redo step and turn it into its inverse */
    char *save = NULL; int n = r->ndel;
    if (r->nins) { if (!(save = kmalloc_try((size_t)r->nins + 1))) goto oom; memcpy(save, e->t + r->pos, (size_t)r->nins); }
    if (!ed_raw(e, r->pos, r->nins, r->text ? r->text : "", r->ndel)) { if (save) kfree(save); goto oom; }
    if (r->text) kfree(r->text);
    r->text = save; r->ndel = r->nins; r->nins = n;
    e->caret = e->anchor = r->cb >= 0 ? MIN(r->cb, e->len) : r->pos + n; e->goal = -1; e->reveal = true; e->seal = true; e->note[0] = 0;
    n = r->cb; r->cb = r->ca; r->ca = n;
    return true;
oom:
    notify("Not enough memory for this change");
    return false;
}

/* ---- files ---- */
static void ed_err(ed_t *e, const char *fmt, const char *path) {
    char m[360];
    ksnprintf(m, sizeof m, fmt, path_base(path));
    dlg_message(e->w, "Text Editor", m, IC_WARN);
}
static bool ed_load(ed_t *e, const char *path) {
    ffs_stat_t st; u32 len = 0; char *d = NULL; int *ls; int nl = 1; bool crlf = false;
    if (vfs_stat(path, &st)) { ed_err(e, "There is no file named \"%s\".", path); return false; }
    if (st.type == FFS_T_DIR) { ed_err(e, "\"%s\" is a folder.", path); return false; }
    if (st.size > OPEN_MAX) { ed_err(e, "\"%s\" is too large to edit here. The limit is 8 MiB.", path); return false; }
    if (!(d = vfs_read_all(path, &len))) { ed_err(e, "\"%s\" could not be read.", path); return false; }
    if (strlen(d) != len) { kfree(d); ed_err(e, "\"%s\" is not a text file.", path); return false; }
    u32 j = 0;
    for (u32 i = 0; i < len; i++) {                          /* Windows line endings are put back when the file is saved */
        if (d[i] == '\r' && d[i + 1] == '\n') { crlf = true; continue; }
        if (d[i] == '\n') nl++;
        d[j++] = d[i];
    }
    d[j] = 0; len = j;
    if (!(ls = kmalloc_try((size_t)(nl + 64) * sizeof *ls))) { kfree(d); ed_err(e, "There is not enough memory to open \"%s\".", path); return false; }
    ls[0] = 0;
    for (u32 i = 0, k = 1; i < len; i++) if (d[i] == '\n') ls[k++] = (int)i + 1;
    undo_clear(e); kfree(e->t); kfree(e->ls);
    e->t = d; e->len = (int)len; e->cap = (int)len + 1; e->ls = ls; e->nl = nl; e->lcap = nl + 64; e->crlf = crlf;
    strlcpy(e->path, path, sizeof e->path);
    e->caret = e->anchor = e->sx = e->sy = 0; e->goal = -1; e->seal = true; e->wdirty = 2; e->note[0] = 0;
    e->base_id = e->saved_id = ++e->idseq;
    return true;
}
static bool ed_write(ed_t *e, const char *path) {
    const char *d = e->t; int n = e->len, r; char *tmp = NULL, m[360];
    if (e->crlf) {
        if (!(tmp = kmalloc_try((size_t)e->len + (size_t)e->nl + 1))) { ed_err(e, "There is not enough memory to save \"%s\".", path); return false; }
        n = 0;
        for (int i = 0; i < e->len; i++) { if (e->t[i] == '\n') tmp[n++] = '\r'; tmp[n++] = e->t[i]; }
        d = tmp;
    }
    r = vfs_write_all(path, d, (u32)n);
    if (tmp) kfree(tmp);
    /* Don't clear the modified flag or close a document until the USB has
       acknowledged the checkpoint. Keep the text open on a failed flush. */
    if (!r) r = vfs_sync();
    if (mounts[0].fs->dev->failed) r = FFS_EIO;
    fs_changed();
    if (r) {
        ksnprintf(m, sizeof m, "Could not save \"%s\": %s. The text is still here; try saving it somewhere else.", path_base(path), ffs_strerror(r));
        dlg_message(e->w, "Text Editor", m, IC_WARN);
        return false;
    }
    strlcpy(e->path, path, sizeof e->path);
    e->saved_id = top_id(e); e->seal = true;
    strlcpy(e->note, mounts[0].fs->dev->mem ? "Saved in RAM only" : "Saved to USB", sizeof e->note);
    return true;
}
static win_t *ed_window_for(const char *path) {
    for (int i = 0; i < wm_count(); i++) {
        win_t *w = wm_get(i);
        if (w->frame == ed_frame && wm_valid(w) && !strcmp(((ed_t *)w->data)->path, path)) return w;
    }
    return NULL;
}
static void ed_dir(ed_t *e, char *out, size_t cap) { if (e->path[0]) vfs_norm(out, cap, e->path, ".."); else strlcpy(out, "/home/Documents", cap); }
static void ed_open_cb(void *ctx, const char *path) {
    ed_t *e = ctx; win_t *o = ed_window_for(path);
    if (o) { if (o != e->w) wm_activate(o); return; }
    if (ed_modified(e)) ed_open(path); else ed_load(e, path);          /* unsaved work is never replaced */
}
static void ed_saveas_cb(void *ctx, const char *path) { ed_write(ctx, path); }
static void ed_goto_cb(void *ctx, const char *text) {
    ed_t *e = ctx;
    while (*text == ' ') text++;
    if (*text < '0' || *text > '9') return;
    long n = atol(text);
    e->caret = e->anchor = e->ls[CLAMP(n, 1, (long)e->nl) - 1]; e->goal = -1; e->seal = true; e->reveal = true;
    e->w->redraw = true;
}
static void ed_discard_cb(void *ctx, bool yes) { ed_t *e = ctx; if (yes) win_close(e->w); }
static bool ed_query(win_t *w) {
    ed_t *e = w->data; char m[200];
    if (!ed_modified(e)) return true;
    ksnprintf(m, sizeof m, "\"%s\" has changes that are not saved. Close it and lose them?", ed_name(e));
    dlg_confirm(w, "Text Editor", m, ed_discard_cb, e);
    return false;
}

/* ---- find and replace ---- */
static int fold(int c) { return (c >= 'A' && c <= 'Z') || (c >= 0x410 && c <= 0x42F) ? c + 32 : c >= 0x400 && c <= 0x40F ? c + 80 : c; }
static bool match_at(ed_t *e, int i, const char *n, int nlen) {
    if (i + nlen > e->len || ((u8)e->t[i] & 0xC0) == 0x80) return false;
    if (e->mcase) return !memcmp(e->t + i, n, (size_t)nlen);
    const char *a = e->t + i, *b = n, *be = n + nlen;
    while (b < be) if (fold(utf8_dec(&a)) != fold(utf8_dec(&b))) return false;
    return a == e->t + i + nlen;
}
static void ed_find(ed_t *e, bool back) {
    int n = (int)strlen(e->find), a = sel_a(e), b = sel_b(e), hit = -1; bool wrapped = false;
    if (!n) return;
    if (!back) {
        for (int i = b; i + n <= e->len && hit < 0; i++) if (match_at(e, i, e->find, n)) hit = i;
        if (hit < 0) { wrapped = true; for (int i = 0; i < b && i + n <= e->len && hit < 0; i++) if (match_at(e, i, e->find, n)) hit = i; }
    } else {
        for (int i = MIN(a - 1, e->len - n); i >= 0 && hit < 0; i--) if (match_at(e, i, e->find, n)) hit = i;
        if (hit < 0) { wrapped = true; for (int i = e->len - n; i >= a && i >= 0 && hit < 0; i--) if (match_at(e, i, e->find, n)) hit = i; }
    }
    if (hit < 0) { strlcpy(e->note, "Not found", sizeof e->note); return; }
    strlcpy(e->note, !wrapped ? "" : hit == a && b - a == n ? "This is the only match" : back ? "Continued from the end" : "Continued from the top", sizeof e->note);
    e->anchor = hit; e->caret = hit + n; e->goal = -1; e->seal = true; e->reveal = true;
}
static void ed_replace1(ed_t *e) {                           /* replace the match that is selected, then go to the next one */
    int n = (int)strlen(e->find), a = sel_a(e);
    if (!n) return;
    if (sel_b(e) - a == n && match_at(e, a, e->find, n) && !ed_edit(e, a, n, e->repl, (int)strlen(e->repl), 0)) return;
    ed_find(e, false);
}
static void ed_replace_all(ed_t *e) {                        /* one change, so one undo step brings everything back */
    int n = (int)strlen(e->find), rl = (int)strlen(e->repl), cnt = 0, ln = line_of(e, e->caret), o = 0, c0 = e->caret;
    if (!n) return;
    for (int i = 0; i + n <= e->len;) if (match_at(e, i, e->find, n)) { cnt++; i += n; } else i++;
    if (!cnt) { strlcpy(e->note, "Not found", sizeof e->note); return; }
    i64 nlen = (i64)e->len + (i64)cnt * (rl - n);
    if (nlen > DOC_MAX) { notify("A document cannot be larger than 16 MiB"); return; }
    char *out = kmalloc_try((size_t)nlen + 1);
    if (!out) { notify("Not enough memory for this change"); return; }
    for (int i = 0; i < e->len;) {
        if (match_at(e, i, e->find, n)) { memcpy(out + o, e->repl, (size_t)rl); o += rl; i += n; }
        else out[o++] = e->t[i++];
    }
    bool ok = ed_edit(e, 0, e->len, out, o, 0);
    kfree(out);
    if (!ok) return;
    e->caret = e->anchor = e->ls[MIN(ln, e->nl - 1)];
    e->undo[e->nundo - 1].cb = c0; e->undo[e->nundo - 1].ca = e->caret;      /* the step spans the whole text: undo and redo return to these places, not to its end */
    ksnprintf(e->note, sizeof e->note, "%d replaced", cnt);
}

/* ---- commands ---- */
static void ed_layout(ed_t *e, int W, int H, lay_t *L) {
    int barh = e->bar ? e->bar * ROW_H + 4 : 0, digits = 1, fy = H - ST_H - barh + 5, fw = MAX(W - 400, 40);
    L->m = font_get(FACE_MONO, false, cfg.ed_size); L->lh = font_h(L->m) + 2; L->cw = MAX(text_wn(L->m, "0", 1), 1);
    for (int n = e->nl; n >= 10; n /= 10) digits++;
    L->gw = cfg.ed_lines ? (MAX(digits, 3) + 1) * L->cw + 6 : 0;
    L->body = R(0, TB_H, W, MAX(H - TB_H - ST_H - barh, 0));
    int tw = MAX(W - L->gw - SBW, 0);
    L->hbar = e->maxcol * L->cw + 2 * PADX + L->cw > tw && L->body.h > 4 * SBW;
    L->vh = L->body.h - (L->hbar ? SBW : 0);
    L->tr = R(L->gw, TB_H, tw, L->vh);
    L->f0 = R(72, fy, fw, 26); L->f1 = R(72, fy + ROW_H, fw, 26);
}
static void ed_do(ed_t *e, int act) {
    win_t *w = e->w; lay_t L; char dir[256], msg[64]; int a = sel_a(e), b = sel_b(e), n;
    switch (act) {
    case ED_NEW: ed_open(NULL); break;
    case ED_OPEN: ed_dir(e, dir, sizeof dir); dlg_file(w, "Open", false, dir, "", ed_open_cb, e); break;
    case ED_SAVE: case ED_SAVEAS:
        if (act == ED_SAVE && e->path[0]) { ed_write(e, e->path); break; }
        ed_dir(e, dir, sizeof dir); dlg_file(w, "Save As", true, dir, e->path[0] ? path_base(e->path) : "Untitled.txt", ed_saveas_cb, e);
        break;
    case ED_CLOSE: wm_request_close(w); break;
    case ED_UNDO: if (e->nundo && ed_apply(e, &e->undo[e->nundo - 1])) { e->redo[e->nredo++] = e->undo[--e->nundo]; } break;
    case ED_REDO: if (e->nredo && ed_apply(e, &e->redo[e->nredo - 1])) { e->undo[e->nundo++] = e->redo[--e->nredo]; } break;
    case ED_CUT: case ED_COPY: if (a != b) { clip_set(e->t + a, b - a); if (act == ED_CUT) ed_edit(e, a, b - a, "", 0, 0); } break;
    case ED_PASTE: {
        const char *p = clip_get(&n); char *tmp; int j = 0;
        if (!n) break;
        if (!(tmp = kmalloc_try((size_t)n + 1))) { notify("Not enough memory for this change"); break; }
        for (int i = 0; i < n && p[i]; i++) if (!(p[i] == '\r' && p[i + 1] == '\n')) tmp[j++] = p[i];
        ed_edit(e, a, b - a, tmp, j, 0);
        kfree(tmp);
        break;
    }
    case ED_DELETE: if (a != b) ed_edit(e, a, b - a, "", 0, 0); break;
    case ED_SELALL: e->anchor = 0; e->caret = e->len; e->goal = -1; e->seal = true; break;
    case ED_FIND: case ED_REPLACE:
        if (a != b && b - a < (int)sizeof e->find && line_of(e, a) == line_of(e, b)) { memcpy(e->find, e->t + a, (size_t)(b - a)); e->find[b - a] = 0; }
        e->bar = act == ED_REPLACE ? 2 : MAX(e->bar, 1);
        ed_layout(e, w->r.w, w->r.h, &L); ui_focus(w, L.f0); e->ffield = 1; e->reveal = true;
        break;
    case ED_HIDEBAR: e->bar = 0; e->ffield = 0; w->focus = 0; e->note[0] = 0; e->reveal = true; break;
    case ED_NEXT: case ED_PREV: if (e->find[0]) ed_find(e, act == ED_PREV); else ed_do(e, ED_FIND); break;
    case ED_REPL1: ed_replace1(e); break;
    case ED_REPLALL: ed_replace_all(e); break;
    case ED_GOTO: ksnprintf(msg, sizeof msg, "Line number (1 to %d):", e->nl); dlg_input(w, "Go to Line", msg, "", ed_goto_cb, e); break;
    case ED_LINES:
        cfg.ed_lines = !cfg.ed_lines; set_refresh();
        for (int i = 0; i < wm_count(); i++) if (wm_get(i)->frame == ed_frame) wm_get(i)->redraw = true;
        break;
    }
}
#define SEP { NULL, -1, 0, NULL, 0, MI_SEP }
static mitem_t ed_items[16];
static void ed_menu_cb(int id, void *ctx) {
    for (int i = 0; i < wm_count(); i++) {
        win_t *w = wm_get(i);
        if (w->id == (int)(intptr_t)ctx && w->frame == ed_frame && wm_valid(w)) { ed_do(w->data, id); if (wm_valid(w)) w->redraw = true; return; }
    }
}
static void ed_menu(ed_t *e, int x, int y) {
    int n = 0, cn, sel = e->caret != e->anchor ? 0 : MI_DISABLED;
    clip_get(&cn);
    ed_items[n++] = (mitem_t){ "Undo", -1, ED_UNDO, NULL, 0, e->nundo ? 0 : MI_DISABLED };
    ed_items[n++] = (mitem_t){ "Redo", -1, ED_REDO, NULL, 0, e->nredo ? 0 : MI_DISABLED };
    ed_items[n++] = (mitem_t)SEP;
    ed_items[n++] = (mitem_t){ "Cut", -1, ED_CUT, NULL, 0, sel };
    ed_items[n++] = (mitem_t){ "Copy", -1, ED_COPY, NULL, 0, sel };
    ed_items[n++] = (mitem_t){ "Paste", -1, ED_PASTE, NULL, 0, cn ? 0 : MI_DISABLED };
    ed_items[n++] = (mitem_t){ "Delete", IC_DELETE, ED_DELETE, NULL, 0, sel };
    ed_items[n++] = (mitem_t)SEP;
    ed_items[n++] = (mitem_t){ "Select All", -1, ED_SELALL };
    ed_items[n++] = (mitem_t)SEP;
    ed_items[n++] = (mitem_t){ "Find\xE2\x80\xA6", IC_SEARCH, ED_FIND };
    ed_items[n++] = (mitem_t){ "Find and Replace\xE2\x80\xA6", -1, ED_REPLACE };
    ed_items[n++] = (mitem_t){ "Go to Line\xE2\x80\xA6", -1, ED_GOTO };
    ed_items[n++] = (mitem_t)SEP;
    ed_items[n++] = (mitem_t){ "Line Numbers", -1, ED_LINES, NULL, 0, cfg.ed_lines ? MI_CHECKED : 0 };
    menu_popup(x, y, ed_items, n, ed_menu_cb, (void *)(intptr_t)e->w->id);
}

/* ---- window ---- */
static bool ed_key(ui_t *u, u16 key, u8 mods) {                    /* mods: exactly these of Ctrl, Alt and Super */
    if (u->ev.type != EV_KEY || u->used || u->ev.key != key || (u->ev.mods & (MOD_CTRL | MOD_ALT | MOD_SUPER)) != mods) return false;
    u->used = true; return true;
}
static void ed_textkey(ed_t *e, ui_t *u, lay_t *L) {               /* a key for the text itself */
    u16 k = u->ev.key; u8 m = u->ev.mods; bool ctrl = m & MOD_CTRL, shift = m & MOD_SHIFT, move = true, vert = false;
    int a = sel_a(e), b = sel_b(e), c = e->caret, page = MAX(L->vh / L->lh - 1, 1);
    if (u->ev.type != EV_KEY || u->used || (m & (MOD_ALT | MOD_SUPER))) return;
    u->used = true;
    switch (k) {
    case K_LEFT: c = ctrl ? word_left(e, c) : a != b && !shift ? a : prv(e, c); break;
    case K_RIGHT: c = ctrl ? word_right(e, c) : a != b && !shift ? b : nxt(e, c); break;
    case K_UP: case K_DOWN: case K_PGUP: case K_PGDN: {
        int ln = line_of(e, c), d = k == K_UP ? -1 : k == K_DOWN ? 1 : k == K_PGUP ? -page : page;
        if (e->goal < 0) e->goal = col_at(e, ln, c);
        ln += d; c = ln < 0 ? 0 : ln >= e->nl ? e->len : off_at(e, ln, e->goal); vert = true;
        if (k == K_PGUP || k == K_PGDN) e->sy += d * L->lh;
        break;
    }
    case K_HOME: c = ctrl ? 0 : e->ls[line_of(e, c)]; break;
    case K_END: c = ctrl ? e->len : lend(e, line_of(e, c)); break;
    default: move = false;
    }
    if (move) {
        e->caret = c; if (!shift) e->anchor = c;
        if (!vert) e->goal = -1;
        e->seal = true; e->reveal = true; e->note[0] = 0;
        return;
    }
    if (ctrl) {
        switch (k) {
        case 'a': ed_do(e, ED_SELALL); break;   case 'c': ed_do(e, ED_COPY); break;
        case 'x': ed_do(e, ED_CUT); break;      case 'v': ed_do(e, ED_PASTE); break;
        case 'z': ed_do(e, shift ? ED_REDO : ED_UNDO); break;
        case 'y': ed_do(e, ED_REDO); break;
        case '\b': if (a != b) ed_edit(e, a, b - a, "", 0, 0); else { int p = word_left(e, c); ed_edit(e, p, c - p, "", 0, 0); } break;
        case K_DEL: if (a != b) ed_edit(e, a, b - a, "", 0, 0); else ed_edit(e, c, word_right(e, c) - c, "", 0, 0); break;
        default: u->used = false;
        }
        return;
    }
    switch (k) {
    case '\b': if (a != b) ed_edit(e, a, b - a, "", 0, 0); else if (c > 0) { int p = prv(e, c); ed_edit(e, p, c - p, "", 0, U_BACK); } break;
    case K_DEL: if (a != b) ed_edit(e, a, b - a, "", 0, 0); else if (c < e->len) ed_edit(e, c, nxt(e, c) - c, "", 0, U_DEL); break;
    case '\n': {                                                    /* the new line starts with the indentation of the old one */
        char buf[96]; int n = 0;
        buf[n++] = '\n';
        for (int i = e->ls[line_of(e, a)]; i < a && n < (int)sizeof buf && (e->t[i] == ' ' || e->t[i] == '\t'); i++) buf[n++] = e->t[i];
        ed_edit(e, a, b - a, buf, n, 0);
        break;
    }
    case '\t': if (!shift) ed_edit(e, a, b - a, "\t", 1, 0); break;
    default:
        if (k >= 32 && k < 0xE000 && k != 127) {
            char enc[4]; int n = utf8_enc(enc, k);
            if (ed_edit(e, a, b - a, enc, n, a == b ? U_TYPE : 0) && k == ' ') e->seal = true;      /* undo goes back a word at a time */
        } else u->used = false;
    }
}
static int pos_at(ed_t *e, lay_t *L, int mx, int my) {
    int ln = CLAMP((my - L->tr.y - PADY + e->sy) / L->lh, 0, e->nl - 1);
    if (my - L->tr.y - PADY + e->sy < 0) return 0;
    if (mx < L->tr.x) return e->ls[ln];                             /* in the line numbers */
    return off_at(e, ln, MAX((mx - L->tr.x - PADX + e->sx + L->cw / 2) / L->cw, 0));
}
static int hs_grab;
static void ed_hscroll(ui_t *u, rect_t r, int *pos, int total, int page) {
    win_t *w = u->w; int max = MAX(total - page, 0);
    *pos = CLAMP(*pos, 0, max);
    gfx_fill(u->s, r, col_light(cfg.win_bg, -18));
    if (max <= 0 || r.w <= 12) return;
    int thumb = CLAMP((int)((i64)r.w * page / total), MIN(24, r.w), r.w), span = r.w - thumb, tx = r.x + (int)((i64)*pos * span / max);
    if (u->ev.type == EV_DOWN && u->ev.btn == 1 && !u->used && rect_has(r, u->mx, u->my)) {
        u->used = true; w->active = HS_ID;
        hs_grab = u->mx >= tx && u->mx < tx + thumb ? u->mx - tx : thumb / 2;
    }
    if (w->active == HS_ID && span > 0 && (u->ev.type == EV_MOVE || u->ev.type == EV_DOWN)) {
        *pos = (int)((i64)(CLAMP(u->mx - hs_grab, r.x, r.x + span) - r.x) * max / span);
        tx = r.x + (int)((i64)*pos * span / max);
    }
    bool hot = w->active == HS_ID || (!w->active && u->hover && rect_has(r, u->mx, u->my)); u32 c = hot ? cfg.accent : col_mix(cfg.win_bg, cfg.win_fg, 140);
    gfx_rrect(u->s, R(tx + 1, r.y + 2, thumb - 2, r.h - 4), MIN(cfg.widget_radius, (r.h - 4) / 2), c, c);
}
static void ed_frame(win_t *w, ui_t *u) {
    static const struct { int icon, act; } tb[4] = { { IC_NEWFILE, ED_NEW }, { IC_OPEN, ED_OPEN }, { IC_SAVE, ED_SAVE }, { IC_SEARCH, ED_FIND } };
    ed_t *e = w->data; int W = u->W, H = u->H, act = 0; lay_t L; char buf[200];
    bool shift = u->ev.type == EV_KEY && (u->ev.mods & MOD_SHIFT), popup = false;

    if (e->wdirty) { if (e->wdirty > 1 || e->len <= MEASURE_MAX) ed_measure(e); e->wdirty = 0; }
    if (e->reveal) { int ln = line_of(e, e->caret); e->maxcol = MAX(e->maxcol, col_at(e, ln, lend(e, ln))); }
    ed_layout(e, W, H, &L);
    ksnprintf(buf, sizeof buf, "%s%s - Text Editor", ed_modified(e) ? "*" : "", ed_name(e));
    win_set_title(w, buf);
    if (w->focus && !(e->bar && ui_focused(w, L.f0)) && !(e->bar == 2 && ui_focused(w, L.f1))) {     /* the window was resized: the field has moved */
        if (e->bar && e->ffield) ui_focus(w, e->ffield == 2 && e->bar == 2 ? L.f1 : L.f0); else w->focus = 0;
    }

    for (int i = 0; i < 4; i++) if (ui_icon_button(u, R(6 + i * 30 + (i == 3 ? 10 : 0), 4, 28, 26), tb[i].icon, NULL)) act = tb[i].act;
    ui_label_c(u, R(150, 4, W - 160, 26), e->path, 1, c_dim(), u->f);
    gfx_fill(u->s, R(0, TB_H - 1, W, 1), c_line());
    if (e->bar) {
        int y = L.f0.y, x = L.f0.x + L.f0.w + 6;
        gfx_fill(u->s, R(0, y - 5, W, 1), c_line());
        ui_label(u, R(10, y, 60, 26), "Find:", -1);
        if (ui_text(u, L.f0, e->find, sizeof e->find)) act = shift ? ED_PREV : ED_NEXT;
        if (ui_button(u, R(x, y, 80, 26), "Next")) act = ED_NEXT;
        if (ui_button(u, R(x + 86, y, 90, 26), "Previous")) act = ED_PREV;
        ui_check(u, R(x + 186, y, 104, 26), "Match case", &e->mcase);
        if (ui_button(u, R(W - 30, y + 1, 24, 24), "\xC3\x97")) act = ED_HIDEBAR;
        if (e->bar == 2) {
            y += ROW_H;
            ui_label(u, R(10, y, 60, 26), "Replace:", -1);
            if (ui_text(u, L.f1, e->repl, sizeof e->repl)) act = ED_REPL1;
            if (ui_button(u, R(x, y, 80, 26), "Replace")) act = ED_REPL1;
            if (ui_button(u, R(x + 86, y, 90, 26), "Replace All")) act = ED_REPLALL;
        }
    }

    if (!act) {
        if (ed_key(u, 's', MOD_CTRL)) act = shift ? ED_SAVEAS : ED_SAVE;
        else if (ed_key(u, 'o', MOD_CTRL)) act = ED_OPEN;
        else if (ed_key(u, 'n', MOD_CTRL)) act = ED_NEW;
        else if (ed_key(u, 'f', MOD_CTRL)) act = ED_FIND;
        else if (ed_key(u, 'h', MOD_CTRL)) act = ED_REPLACE;
        else if (ed_key(u, 'g', MOD_CTRL)) act = ED_GOTO;
        else if (ed_key(u, 'w', MOD_CTRL)) act = ED_CLOSE;
        else if (ed_key(u, K_F3, 0)) act = shift ? ED_PREV : ED_NEXT;
        else if (ed_key(u, '=', MOD_CTRL) || ed_key(u, '-', MOD_CTRL) || ed_key(u, '0', MOD_CTRL)) {       /* text size */
            cfg.ed_size = u->ev.key == '0' ? 13 : CLAMP(cfg.ed_size + (u->ev.key == '=' ? 1 : -1), 10, 20);
            for (int i = 0; i < wm_count(); i++) if (wm_get(i)->frame == ed_frame) wm_get(i)->redraw = true;
            ed_layout(e, W, H, &L); e->reveal = true; set_refresh();
        }
        else if (e->bar && ed_key(u, 27, 0)) act = ED_HIDEBAR;
        else if (!w->focus) ed_textkey(e, u, &L);
    }

    /* pointer */
    rect_t hit = R(0, L.tr.y, L.tr.x + L.tr.w, L.tr.h); int maxsy = MAX(e->nl * L.lh + 2 * PADY - L.vh, 0);
    if (w->active == TEXT_ID || (!w->active && u->hover && rect_has(L.tr, u->mx, u->my))) u->cursor = CUR_IBEAM;
    if (u->ev.type == EV_WHEEL && !u->used && rect_has(L.body, u->mx, u->my)) {
        if (kbd_mods & MOD_SHIFT) e->sx += u->ev.wheel * L.cw * 6; else e->sy += u->ev.wheel * L.lh * 3;
        u->used = true;
    }
    if (u->ev.type == EV_DOWN && !u->used && (u->ev.btn == 1 || u->ev.btn == 2) && rect_has(hit, u->mx, u->my)) {
        int p = pos_at(e, &L, u->mx, u->my);
        u->used = true; w->focus = 0; e->seal = true; e->goal = -1; e->note[0] = 0;
        if (u->ev.btn == 2) { if (p < sel_a(e) || p > sel_b(e)) e->caret = e->anchor = p; popup = true; }
        else if (u->ev.clicks == 2) {                               /* the word under the pointer */
            int a = p, b = p;
            while (a > 0 && wordch(e->t[a - 1])) a--;
            while (b < e->len && wordch(e->t[b])) b++;
            e->anchor = a; e->caret = b;
        } else {
            e->caret = p; if (!(kbd_mods & MOD_SHIFT)) e->anchor = p;
            w->active = TEXT_ID; w->next_tick = 0;
        }
    }
    if (w->active == TEXT_ID && (u->ev.type == EV_MOVE || u->ev.type == EV_TICK)) {      /* dragging; outside the text the view follows */
        if (u->my < L.tr.y) e->sy -= L.lh; else if (u->my >= L.tr.y + L.tr.h) e->sy += L.lh;
        if (u->mx < L.tr.x) e->sx -= 2 * L.cw; else if (u->mx >= L.tr.x + L.tr.w) e->sx += 2 * L.cw;
        e->sy = CLAMP(e->sy, 0, maxsy); e->sx = MAX(e->sx, 0);
        e->caret = pos_at(e, &L, MAX(u->mx, L.tr.x), u->my); e->goal = -1;
    }
    bool focused = wm_focus() == w && !w->focus;
    w->tick_ms = wm_focus() == w && w->active == TEXT_ID ? 60 : 0;                       /* only a drag needs frames with no input: the view follows the pointer */
    if (popup) ed_menu(e, mouse_x, mouse_y);

    /* scrolling */
    int total = e->nl * L.lh + 2 * PADY, tot_w = e->maxcol * L.cw + 2 * PADX + L.cw;
    if (e->reveal) {
        int ln = line_of(e, e->caret), cx = col_at(e, ln, e->caret) * L.cw;
        if (ln * L.lh < e->sy) e->sy = ln * L.lh;
        if ((ln + 1) * L.lh + 2 * PADY > e->sy + L.vh) e->sy = (ln + 1) * L.lh + 2 * PADY - L.vh;
        if (cx < e->sx) e->sx = MAX(cx - 6 * L.cw, 0);
        if (cx + L.cw + 2 * PADX > e->sx + L.tr.w) e->sx = cx + 6 * L.cw + 2 * PADX - L.tr.w;
        if (u->ev.type == EV_PAINT || u->ev.type == EV_MOVE || u->ev.type == EV_TICK) e->reveal = false;   /* other events are followed by a paint with the final layout */
    }
    ui_vscroll(u, R(W - SBW, L.body.y, SBW, L.vh), &e->sy, total, L.vh);
    if (L.hbar) {
        ed_hscroll(u, R(0, L.body.y + L.vh, W - SBW, SBW), &e->sx, tot_w, L.tr.w);
        gfx_fill(u->s, R(W - SBW, L.body.y + L.vh, SBW, SBW), col_light(cfg.win_bg, -18));
    } else e->sx = 0;

    /* text */
    int a = sel_a(e), b = sel_b(e), cl = line_of(e, e->caret), ccol = col_at(e, cl, e->caret), tx = L.tr.x + PADX;
    int first = MAX(e->sy - PADY, 0) / L.lh; u32 selfg = ui_sel_fg();
    rect_t save = u->s->clip;
    gfx_fill(u->s, R(0, L.tr.y, W - SBW, L.vh), cfg.base_bg);
    u->s->clip = rect_isect(save, L.tr);
    for (int ln = first; ln < e->nl; ln++) {
        int y = L.tr.y + PADY + ln * L.lh - e->sy, ls = e->ls[ln], le = lend(e, ln), col = 0;
        if (y >= L.tr.y + L.vh) break;
        if (e->len > MEASURE_MAX) e->maxcol = MAX(e->maxcol, col_at(e, ln, le));
        if (ln == cl && a == b && focused) gfx_fill(u->s, R(L.tr.x, y, L.tr.w, L.lh), col_mix(cfg.base_bg, cfg.base_fg, 12));
        if (a != b && a <= le && b > ls) {
            int x0 = tx + col_at(e, ln, MAX(a, ls)) * L.cw - e->sx, x1 = tx + col_at(e, ln, MIN(b, le)) * L.cw - e->sx + (b > le ? L.cw / 2 + 1 : 0);
            gfx_fill(u->s, R(x0, y, x1 - x0, L.lh), cfg.accent);
        }
        for (const char *p = e->t + ls, *end = e->t + le; p < end;) {
            int off = (int)(p - e->t), cp = utf8_dec(&p), x = tx + col * L.cw - e->sx;
            if (cp == '\t') { col = (col / TABW + 1) * TABW; continue; }
            if (x >= L.tr.x + L.tr.w) break;
            if (x + L.cw > L.tr.x) gfx_glyph(u->s, x, y + 1, cp, L.m, off >= a && off < b ? selfg : cfg.base_fg);
            col++;
        }
        if (ln == cl && focused) ui_caret(u, R(tx + ccol * L.cw - e->sx, y, cfg.ed_size >= 16 ? 2 : 1, L.lh), cfg.base_fg);
    }
    if (L.gw) {
        u->s->clip = rect_isect(save, R(0, L.tr.y, L.gw, L.vh));
        gfx_fill(u->s, R(0, L.tr.y, L.gw - 1, L.vh), col_mix(cfg.base_bg, cfg.base_fg, 14));
        gfx_fill(u->s, R(L.gw - 1, L.tr.y, 1, L.vh), col_mix(cfg.base_bg, cfg.base_fg, 40));
        for (int ln = first; ln < e->nl; ln++) {
            int y = L.tr.y + PADY + ln * L.lh - e->sy;
            if (y >= L.tr.y + L.vh) break;
            ksnprintf(buf, sizeof buf, "%d", ln + 1);
            gfx_text_in(u->s, R(0, y, L.gw - 6, L.lh), buf, L.m, col_mix(cfg.base_bg, cfg.base_fg, ln == cl ? 230 : 120), 1);
        }
    }
    u->s->clip = save;

    /* status line */
    int n = 0, sy0 = H - ST_H;
    for (int i = a; i < b; i++) n += ((u8)e->t[i] & 0xC0) != 0x80;
    if (n) ksnprintf(buf, sizeof buf, "Line %d, Column %d      %d character%s selected", cl + 1, ccol + 1, n, n == 1 ? "" : "s");
    else ksnprintf(buf, sizeof buf, "Line %d, Column %d", cl + 1, ccol + 1);
    char rb[96];                                                    /* the right part is as wide as its text; the left part gets the rest */
    if (e->note[0]) strlcpy(rb, e->note, sizeof rb);
    else ksnprintf(rb, sizeof rb, "%d line%s%s", e->nl, e->nl == 1 ? "" : "s", e->crlf ? ", Windows line endings" : "");
    int rw = MIN(text_wn(u->f, rb, (int)strlen(rb)) + 4, MAX(W - 20, 0));
    gfx_fill(u->s, R(0, sy0, W, 1), c_line());
    ui_label(u, R(10, sy0 + 1, MAX(W - rw - 34, 0), ST_H - 1), buf, -1);
    ui_label_c(u, R(W - rw - 10, sy0 + 1, rw, ST_H - 1), rb, 1, e->note[0] ? cfg.win_fg : c_dim(), u->f);

    if (act) ed_do(e, act);                                         /* last: it may open a dialog or close the window */
    ed_layout(e, W, H, &L);
    e->ffield = e->bar && ui_focused(w, L.f0) ? 1 : e->bar == 2 && ui_focused(w, L.f1) ? 2 : 0;
}
static void ed_closed(win_t *w) { ed_t *e = w->data; undo_clear(e); kfree(e->t); kfree(e->ls); kfree(e); }
void ed_open(const char *arg) {
    char p[256] = ""; win_t *o; ffs_stat_t st;
    if (arg && *arg) {
        vfs_norm(p, sizeof p, "/home", arg);
        if ((o = ed_window_for(p))) { wm_activate(o); return; }     /* one window per file */
    }
    ed_t *e = kzalloc(sizeof *e);
    e->cap = 1024; e->t = kzalloc((size_t)e->cap); e->lcap = 256; e->ls = kzalloc((size_t)e->lcap * sizeof *e->ls); e->nl = 1;
    e->goal = -1;
    win_t *w = win_create("Text Editor", IC_EDITOR, 780, 520, ed_frame, e);
    if (!w) { kfree(e->t); kfree(e->ls); kfree(e); return; }
    e->w = w; w->on_close = ed_closed; w->query_close = ed_query; w->min_w = 540; w->min_h = 240;
    if (!p[0]) return;
    if (vfs_stat(p, &st)) strlcpy(e->path, p, sizeof e->path);      /* a new file: the first save creates it */
    else ed_load(e, p);
}
