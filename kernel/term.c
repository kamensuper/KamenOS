/* KamenOS - the Terminal: a window on a command shell (sh.c). It keeps what was printed (tty.c), edits the line being typed,
   and runs shell jobs cooperatively between desktop input and paint passes. */
#include "sh.h"
#include "tty.h"
#include "web.h"

#define SBW 14
#define PAD 6
#define TEXT_ID 0x7E57
#define KEEP_LINES 5000
typedef struct { int l, k; } tpos_t;             /* l counts from the first line ever printed, so it survives lines being forgotten */
typedef struct {
    win_t *w; sh_t sh; tty_t tty; ledit_t ed;
    int scroll, hpos; bool follow; char *draft;  /* hpos: the history entry shown, sh.nhist for the line that was being typed (kept in draft) */
    tpos_t sa, sb;                               /* selection: where it was started and where it ends now */
    char *line; u64 *stack, *sp; u64 deadline, resume_at;
    bool cancel, close_after, done;
} term_t;
static void term_frame(win_t *w, ui_t *u);

/* ---- colours ---- */
static const char *const scheme_names[4] = { "Dark", "Light", "Green on black", "Follow the theme" };
static void term_cols(u32 *bg, u32 *fg) {
    switch (cfg.term_scheme) {
    case 0: *bg = RGB(24, 26, 30); *fg = RGB(214, 218, 224); break;
    case 1: *bg = RGB(252, 252, 250); *fg = RGB(30, 32, 36); break;
    case 2: *bg = RGB(0, 14, 0); *fg = RGB(84, 226, 104); break;
    default: *bg = cfg.base_bg; *fg = cfg.base_fg;
    }
}
static u32 ansi_col(int c, bool dark_bg, u32 fg) {    /* c: 1..8 the ANSI colours, 9..16 their bright forms */
    static const u32 on_dark[16] = { RGB(110, 114, 122), RGB(232, 96, 96), RGB(104, 200, 104), RGB(222, 190, 84), RGB(104, 160, 250), RGB(200, 134, 232), RGB(90, 200, 210), RGB(214, 218, 224),
        RGB(150, 154, 162), RGB(255, 130, 130), RGB(140, 230, 140), RGB(246, 220, 120), RGB(140, 190, 255), RGB(226, 166, 250), RGB(130, 230, 238), RGB(255, 255, 255) };
    static const u32 on_light[16] = { RGB(30, 32, 36), RGB(184, 36, 36), RGB(24, 124, 40), RGB(140, 104, 0), RGB(28, 84, 190), RGB(136, 48, 168), RGB(0, 120, 134), RGB(110, 114, 122),
        RGB(80, 84, 92), RGB(214, 56, 56), RGB(36, 150, 56), RGB(170, 128, 0), RGB(44, 108, 226), RGB(164, 70, 198), RGB(0, 146, 160), RGB(140, 144, 152) };
    return c < 1 || c > 16 ? fg : dark_bg ? on_dark[c - 1] : on_light[c - 1];
}

/* ---- the commands the shell cannot have on its own ---- */
static void xerr(sh_io_t *io, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
static void xerr(sh_io_t *io, const char *fmt, ...) { char b[400]; va_list ap; va_start(ap, fmt); kvsnprintf(b, sizeof b, fmt, ap); va_end(ap); sb_puts(io->err, b); }
static int x_uname(sh_t *s, int argc, char **argv, sh_io_t *io) {
    if (argc > 1 && !strcmp(argv[1], "-a")) sb_printf(io->out, "KamenOS %s %s x86_64 %s\n", KAMENOS_VERSION, cfg.hostname, cpu_brand[0] ? cpu_brand : cpu_vendor);
    else if (argc > 1) { xerr(io, "usage: uname [-a]\n"); return 2; }
    else sb_puts(io->out, "KamenOS\n");
    return 0;
}
static int x_date(sh_t *s, int argc, char **argv, sh_io_t *io) {
    static const char wd[] = "SunMonTueWedThuFriSat", mo[] = "JanFebMarAprMayJunJulAugSepOctNovDec";
    struct datetime d; epoch_to_date(clock_epoch(), &d);
    sb_printf(io->out, "%.3s %.3s %2d %02d:%02d:%02d %d\n", wd + 3 * CLAMP(d.wday, 0, 6), mo + 3 * CLAMP(d.mon - 1, 0, 11), d.day, d.hour, d.min, d.sec, d.year);
    return 0;
}
static int x_uptime(sh_t *s, int argc, char **argv, sh_io_t *io) {
    char b[64]; fmt_duration(b, sizeof b, time_ms() / 1000);
    sb_printf(io->out, "running for %s\n", b);
    return 0;
}
static int x_free(sh_t *s, int argc, char **argv, sh_io_t *io) {
    char a[24], b[24], c[24], d[24];
    fmt_size(a, sizeof a, mm_ram_bytes); fmt_size(b, sizeof b, mm_heap_bytes); fmt_size(c, sizeof c, mm_used_bytes); fmt_size(d, sizeof d, mm_heap_bytes - MIN(mm_used_bytes, mm_heap_bytes));
    sb_printf(io->out, "installed  %s\nusable     %s\nin use     %s\nfree       %s\n", a, b, c, d);
    return 0;
}
static int x_ps(sh_t *s, int argc, char **argv, sh_io_t *io) {
    sb_puts(io->out, " ID  WORKSPACE  WINDOW\n");
    for (int id = 0, next; ; id = next) {                           /* in the order they were opened */
        win_t *best = NULL;
        for (int i = 0; i < wm_count(); i++) { win_t *w = wm_get(i); if (wm_valid(w) && !w->parent && !(w->flags & WF_NODECOR) && w->id > id && (!best || w->id < best->id)) best = w; }
        if (!best) break;
        next = best->id;
        if (best->flags & WF_ALLWS) sb_printf(io->out, "%3d  all        %s\n", best->id, best->title);
        else sb_printf(io->out, "%3d  %-9d  %s%s\n", best->id, best->ws + 1, best->title, best->minimized ? " (minimized)" : "");
    }
    return 0;
}
static int x_dmesg(sh_t *s, int argc, char **argv, sh_io_t *io) { sb_put(io->out, klog_buf, (int)klog_len); return 0; }
static int x_lspci(sh_t *s, int argc, char **argv, sh_io_t *io) {
    for (int i = 0; i < pci_ndevs; i++) {
        struct pcidev *d = &pci_devs[i];
        sb_printf(io->out, "%02x:%02x.%d  %04x:%04x  %s %s\n", d->bus, d->dev, d->fn, d->vendor, d->device, pci_vendor_name(d->vendor), pci_class_name(d->cls, d->sub));
    }
    return 0;
}
static int x_open(sh_t *s, int argc, char **argv, sh_io_t *io) {
    char p[256]; ffs_stat_t st; int bad = 0;
    if (argc < 2) { app_launch(APP_FILES, s->cwd); return 0; }
    for (int i = 1; i < argc; i++) {
        vfs_norm(p, sizeof p, s->cwd, argv[i]);
        if (vfs_stat(p, &st)) { xerr(io, "open: %s: there is no such file or folder\n", argv[i]); bad = 1; } else app_open(p);
    }
    return bad;
}
static int x_edit(sh_t *s, int argc, char **argv, sh_io_t *io) {
    char p[256]; ffs_stat_t st; int bad = 0;
    if (argc < 2) { ed_open(NULL); return 0; }
    for (int i = 1; i < argc; i++) {
        vfs_norm(p, sizeof p, s->cwd, argv[i]);
        if (!vfs_stat(p, &st) && st.type == FFS_T_DIR) { xerr(io, "edit: %s is a folder\n", argv[i]); bad = 1; } else ed_open(p);
    }
    return bad;
}
static int x_power(sh_t *s, int argc, char **argv, sh_io_t *io) {
    bool off = !strcmp(argv[0], "poweroff");
    if (storage_sync()) { xerr(io, "Could not save changes. Use Shut Down in the System menu to review.\n"); return 1; }
    if (!strcmp(argv[0], "sync")) { sb_printf(io->out, "%s\n", storage_status()); return 0; }
    klog("power: %s requested from a terminal", off ? "shutdown" : "restart");
    if (off) sys_poweroff(); else sys_reboot();
    return 1;
}
static int x_curl(sh_t *s, int argc, char **argv, sh_io_t *io);
static int x_net(sh_t *s, int argc, char **argv, sh_io_t *io) {
    char buf[512]; net_info(buf, sizeof buf); sb_printf(io->out, "%s\n", buf); return 0;
}
static int x_web(sh_t *s, int argc, char **argv, sh_io_t *io) {
    if (argc > 2) { xerr(io, "usage: web [URL or quoted search]\n"); return 2; }
    app_launch(APP_BROWSER, argc == 2 ? argv[1] : NULL); return 0;
}
static const sh_cmd_t term_cmds[] = {
    { "curl", "curl [-fsSLiI] [-m SEC] [-o FILE] URL", "Fetch HTTP or HTTPS. -L follows redirects, -f fails on HTTP errors, -i includes headers, -I requests headers only.", x_curl },
    { "date", "date", "Show the date and time.", x_date },
    { "dmesg", "dmesg", "Print the system log.", x_dmesg },
    { "edit", "edit [FILE...]", "Open files in the Text Editor. A file that does not exist yet is created when it is saved.", x_edit },
    { "free", "free", "Show how much memory is installed and in use.", x_free },
    { "lspci", "lspci", "List the devices on the PCI bus.", x_lspci },
    { "net", "net", "Show the Ethernet link, DHCP lease, gateway and DNS server.", x_net },
    { "open", "open [FILE...]", "Open files and folders with their applications. With no name, the current folder in the File Manager.", x_open },
    { "poweroff", "poweroff", "Shut the computer down at once. Unsaved work in open windows is lost.", x_power },
    { "ps", "ps", "List the open windows. Everything in KamenOS runs inside the kernel, so there are no separate processes to list.", x_ps },
    { "reboot", "reboot", "Restart the computer at once. Unsaved work in open windows is lost.", x_power },
    { "sync", "sync", "Flush pending settings and files and show the storage status.", x_power },
    { "uname", "uname [-a]", "Print the name of the system. With -a also its version, the computer's name and the processor.", x_uname },
    { "uptime", "uptime", "Show how long the computer has been running.", x_uptime },
    { "web", "web [URL or quoted search]", "Open the browser or search with FrogFind.", x_web },
};

/* ---- shell and text ---- */
static char *dup_str(const char *s) { char *d = kmalloc(strlen(s) + 1); strcpy(d, s); return d; }
static void term_prompt(term_t *t) {
    char dir[260], b[400];
    if (t->tty.l[t->tty.n - 1].n) tty_write(&t->tty, "\n", 1);    /* what the command printed did not end its last line */
    strlcpy(t->sh.host, cfg.hostname[0] ? cfg.hostname : "kamenos", sizeof t->sh.host);
    sh_tilde(&t->sh, dir, sizeof dir);
    int n = ksnprintf(b, sizeof b, "\x1b[0m\x1b[1;32m%s@%s\x1b[0m:\x1b[1;34m%s\x1b[0m$ ", t->sh.user, t->sh.host, dir);
    tty_write(&t->tty, b, MIN(n, (int)sizeof b - 1));
    ksnprintf(b, sizeof b, "%s - Terminal", dir); win_set_title(t->w, b);
}
/* The main loop runs one slice at a time. Yield only at explicit checkpoints,
   never inside an allocator, filesystem mutation, USB transaction or GUI frame. */
extern void term_switch(u64 **save, u64 *restore);
static u64 *desktop_sp;
static term_t *running;
static int x_curl(sh_t *s, int argc, char **argv, sh_io_t *io) {
    bool head = false, headers = false, follow = false, fail = false, silent = false, show = false;
    const char *url = NULL, *file = NULL; int timeout = 30;
    io->skip_output = true;
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (*a != '-') { if (url) goto usage; url = a; continue; }
        if (!strcmp(a, "--head")) head = true;
        else if (!strcmp(a, "--include")) headers = true;
        else if (!strcmp(a, "--location")) follow = true;
        else if (!strcmp(a, "--silent")) silent = true;
        else if (!strcmp(a, "--show-error")) show = true;
        else if (!strcmp(a, "--fail")) fail = true;
        else if (!strcmp(a, "--output") || !strcmp(a, "-o")) { if (++i >= argc) goto usage; file = argv[i]; }
        else if (!strcmp(a, "--max-time") || !strcmp(a, "-m")) {
            if (++i >= argc || !*argv[i] || strlen(argv[i]) > 3) goto usage;
            for (const char *p = argv[i]; *p; p++) if (*p < '0' || *p > '9') goto usage;
            timeout = atol(argv[i]); if (!timeout || timeout > 300) goto usage;
        } else for (a++; *a; a++) switch (*a) {
            case 'f': fail = true; break; case 's': silent = true; break; case 'S': show = true; break;
            case 'L': follow = true; break; case 'i': headers = true; break; case 'I': head = true; break;
            default: goto usage;
        }
    }
    if (!url) goto usage;
    char full[URL_MAX];
    if (!strstr(url, "://")) {
        if (ksnprintf(full, sizeof full, "http://%s", url) >= URL_MAX) goto usage;
        url = full;
    }
    web_t *w = web_start(url, head, follow, timeout);
    if (!w) { xerr(io, "curl: out of memory\n"); return 27; }
    term_t *t = s->ctx;
    while (!w->done && !t->cancel) {
        t->resume_at = time_ms() + 5;
        term_switch(&t->sp, desktop_sp);
    }
    int result = w->error;
    if (t->cancel) { s->cancelled = true; result = 130; }
    else if (result) { if (!silent || show) xerr(io, "curl: (%d) %s\n", result, w->state); }
    else if (fail && w->response.status >= 400) {
        result = 22; if (!silent || show) xerr(io, "curl: (22) HTTP %d\n", w->response.status);
    } else {
        u32 n = w->response.length + (headers || head ? w->response.header : 0);
        const char *p = w->data + (headers || head ? 0 : w->response.header);
        if (file && strcmp(file, "-")) {
            char path[256]; vfs_norm(path, sizeof path, s->cwd, file);
            int r = vfs_write_all(path, p, n);
            if (r) { result = 23; if (!silent || show) xerr(io, "curl: (23) %s: %s\n", file, ffs_strerror(r)); }
            else s->fs_dirty = true;
        } else {
            sb_put(io->out, p, n); io->skip_output = false;
            if (io->out->full) result = 23;
        }
    }
    web_free(w); return result;
usage:
    xerr(io, "usage: curl [-fsSLiI] [-m SEC] [-o FILE] URL\n"); return 2;
}
static bool term_yield(void *ctx) {
    term_t *t = ctx;
    if (!t->cancel && time_ms() >= t->deadline) term_switch(&t->sp, desktop_sp);
    return t->cancel;
}
static void term_flush(term_t *t) {              /* take what the shell printed */
    sbuf_t *o = &t->sh.term;
    if (t->sh.want_clear) { tty_clear(&t->tty); t->sh.want_clear = false; t->sa = t->sb; }
    for (u32 off = 0; off < o->len && !term_yield(t); off += 8192) {
        tty_write(&t->tty, o->p + off, MIN(8192u, o->len - off));
        t->w->redraw = true;
    }
    if (t->cancel) {
        t->tty.need = t->tty.esc = 0; t->tty.attr = 0; t->sh.status = 130;
        tty_write(&t->tty, "^C\n", 3);
    } else if (o->full) tty_write(&t->tty, "\n\x1b[0m\x1b[31m(the rest of the output was left out)\x1b[0m\n", -1 + (int)sizeof "\n\x1b[0m\x1b[31m(the rest of the output was left out)\x1b[0m\n");
    o->len = 0; o->full = false; if (o->p) o->p[0] = 0;
}
static void term_commit(term_t *t, const char *after) {       /* the typed line becomes part of what was printed */
    tty_tail(&t->tty, "", 0);
    tty_write(&t->tty, "\x1b[0m", 4); tty_write(&t->tty, t->ed.t, t->ed.len); tty_write(&t->tty, after, (int)strlen(after));
}
static void job_entry(void) {
    term_t *t = running;
    sh_hist_add(&t->sh, t->line);
    sh_run(&t->sh, t->line);
    term_flush(t);
    t->done = true;
    term_switch(&t->sp, desktop_sp);
    __builtin_unreachable();
}
static void term_enter(term_t *t) {
    enum { WORDS = 512 * 1024 / sizeof(u64) };
    t->stack = kmalloc_try(WORDS * sizeof(u64));
    if (!t->stack) { notify("Not enough memory to run the command"); return; }
    t->line = dup_str(t->ed.t);
    term_commit(t, "\n"); le_set(&t->ed, "");
    t->cancel = t->done = t->sh.cancelled = false;
    /* Six saved registers and a return address; entry RSP is 8 mod 16. */
    t->sp = t->stack + WORDS - 8;
    memset(t->sp, 0, 8 * sizeof(u64)); t->sp[6] = (u64)job_entry;
}
static bool term_may_close(win_t *w) {
    term_t *t = w->data;
    if (!t->stack) return true;
    t->close_after = t->cancel = true;
    return false;
}
bool term_schedule(void) {
    static int cursor;
    int count = wm_count();
    for (int i = 0; i < count; i++) {
        cursor %= count;
        win_t *w = wm_get(cursor++);
        if (w->closing || w->frame != term_frame) continue;
        term_t *t = w->data;
        if (!t->stack || (!t->cancel && time_ms() < t->resume_at)) continue;
        t->resume_at = 0;
        running = t; t->deadline = time_ms() + 4;
        term_switch(&desktop_sp, t->sp);
        running = NULL;
        if (!t->done) { win_set_title(w, "Terminal - running (Ctrl+C to stop)"); return true; }
        kfree(t->stack); t->stack = NULL; kfree(t->line); t->line = NULL;
        t->hpos = t->sh.nhist; kfree(t->draft); t->draft = NULL;
        if (t->sh.fs_dirty) { t->sh.fs_dirty = false; fs_changed(); }
        if (t->sh.want_exit || t->close_after) win_close(w);
        else { term_prompt(t); w->redraw = true; }
        return true;
    }
    return false;
}
static void term_complete(term_t *t) {
    char ins[512]; sbuf_t list = { 0 };
    sh_complete(&t->sh, t->ed.t, t->ed.caret, ins, sizeof ins, &list);
    le_ins(&t->ed, ins, (int)strlen(ins));
    if (list.len) {                                                 /* several names fit: show them, in columns, and ask again */
        int n = 0, wmax = 1, i = 0;
        for (const char *p = list.p, *nl; (nl = strchr(p, '\n')); p = nl + 1) { n++; wmax = MAX(wmax, sh_u8width(p, (int)(nl - p))); }
        int nc = MAX(t->sh.cols / (wmax + 2), 1);
        term_commit(t, "\n");
        for (const char *p = list.p, *nl; (nl = strchr(p, '\n')); p = nl + 1, i++) {
            tty_write(&t->tty, p, (int)(nl - p));
            if (i % nc == nc - 1 || i == n - 1) tty_write(&t->tty, "\n", 1);
            else for (int k = sh_u8width(p, (int)(nl - p)); k < wmax + 2; k++) tty_write(&t->tty, " ", 1);
        }
        term_prompt(t);
    }
    sb_free(&list);
}
static void term_hist(term_t *t, int d) {
    int to = CLAMP(t->hpos + d, 0, t->sh.nhist);
    if (to == t->hpos) return;
    if (t->hpos == t->sh.nhist) { kfree(t->draft); t->draft = dup_str(t->ed.t); }
    t->hpos = to;
    le_set(&t->ed, to == t->sh.nhist ? (t->draft ? t->draft : "") : t->sh.hist[to]);
}
static bool pos_lt(tpos_t a, tpos_t b) { return a.l < b.l || (a.l == b.l && a.k < b.k); }
static bool term_has_sel(term_t *t) { return t->sa.l != t->sb.l || t->sa.k != t->sb.k; }
static void term_copy(term_t *t) {
    tpos_t a = pos_lt(t->sa, t->sb) ? t->sa : t->sb, b = pos_lt(t->sa, t->sb) ? t->sb : t->sa; int len;
    a.l -= t->tty.dropped; b.l -= t->tty.dropped;
    if (!term_has_sel(t) || b.l < 0) return;                        /* nothing selected, or it has been forgotten */
    if (a.l < 0) { a.l = 0; a.k = 0; }
    char *s = tty_text(&t->tty, a.l, a.k, b.l, b.k, &len);
    if (len) clip_set(s, len);
    kfree(s);
}
static void term_paste(term_t *t) {
    int n; const char *p = clip_get(&n);
    while (n > 0 && (p[n - 1] == '\n' || p[n - 1] == '\r')) n--;    /* a copied line does not run by being pasted */
    if (p && n > 0) le_ins(&t->ed, p, n);
}
static void term_select_all(term_t *t) {
    t->sa = (tpos_t){ t->tty.dropped, 0 }; t->sb = (tpos_t){ t->tty.dropped + t->tty.n - 1, tty_len(&t->tty, t->tty.n - 1) };
}
static void term_wipe(term_t *t) { tty_clear(&t->tty); t->sa = t->sb; term_prompt(t); }
static void term_restyle(void) {                 /* the size or the colours changed: every terminal shows it, and it is kept */
    for (int i = 0; i < wm_count(); i++) if (wm_get(i)->frame == term_frame) wm_get(i)->redraw = true;
    if (cfg_save()) notify("The terminal setting could not be saved");
    set_refresh();
}

/* ---- menu ---- */
enum { TM_COPY = 1, TM_PASTE, TM_ALL, TM_CLEAR, TM_BIGGER, TM_SMALLER, TM_SCHEME };
#define SEP { NULL, -1, 0, NULL, 0, MI_SEP }
static mitem_t tm_items[10], tm_schemes[4];
static void term_do(term_t *t, int id) {
    if (t->stack && (id == TM_CLEAR || id == TM_PASTE)) return;
    switch (id) {
    case TM_COPY: term_copy(t); break;
    case TM_PASTE: term_paste(t); t->follow = true; break;
    case TM_ALL: term_select_all(t); break;
    case TM_CLEAR: term_wipe(t); break;
    case TM_BIGGER: case TM_SMALLER: cfg.term_size = CLAMP(cfg.term_size + (id == TM_BIGGER ? 1 : -1), 10, 20); term_restyle(); break;
    default: if (id >= TM_SCHEME && id < TM_SCHEME + 4) { cfg.term_scheme = id - TM_SCHEME; term_restyle(); }
    }
}
static void term_menu_cb(int id, void *ctx) {
    for (int i = 0; i < wm_count(); i++) {
        win_t *w = wm_get(i);
        if (w->id == (int)(intptr_t)ctx && w->frame == term_frame && wm_valid(w)) { term_do(w->data, id); w->redraw = true; return; }
    }
}
static void term_menu(term_t *t, int x, int y) {
    int n = 0, cn;
    clip_get(&cn);
    for (int i = 0; i < 4; i++) tm_schemes[i] = (mitem_t){ scheme_names[i], -1, TM_SCHEME + i, NULL, 0, cfg.term_scheme == i ? MI_CHECKED : 0 };
    tm_items[n++] = (mitem_t){ "Copy", -1, TM_COPY, NULL, 0, term_has_sel(t) ? 0 : MI_DISABLED };
    tm_items[n++] = (mitem_t){ "Paste", -1, TM_PASTE, NULL, 0, cn && !t->stack ? 0 : MI_DISABLED };
    tm_items[n++] = (mitem_t)SEP;
    tm_items[n++] = (mitem_t){ "Select All", -1, TM_ALL };
    tm_items[n++] = (mitem_t){ "Clear", -1, TM_CLEAR, NULL, 0, t->stack ? MI_DISABLED : 0 };
    tm_items[n++] = (mitem_t)SEP;
    tm_items[n++] = (mitem_t){ "Larger Text", -1, TM_BIGGER, NULL, 0, cfg.term_size < 20 ? 0 : MI_DISABLED };
    tm_items[n++] = (mitem_t){ "Smaller Text", -1, TM_SMALLER, NULL, 0, cfg.term_size > 10 ? 0 : MI_DISABLED };
    tm_items[n++] = (mitem_t){ "Colours", IC_PALETTE, 0, tm_schemes, 4 };
    menu_popup(x, y, tm_items, n, term_menu_cb, (void *)(intptr_t)t->w->id);
}

/* ---- window ---- */
static void term_key(term_t *t, ui_t *u, int page) {
    ledit_t *e = &t->ed; u16 k = u->ev.key; u8 m = u->ev.mods; bool ctrl = m & MOD_CTRL, shift = m & MOD_SHIFT;
    if (u->ev.type != EV_KEY || u->used || (m & (MOD_ALT | MOD_SUPER))) return;
    u->used = true;
    if (k == K_PGUP || k == K_PGDN) { t->scroll += k == K_PGUP ? -page : page; t->follow = false; return; }
    if (ctrl && k >= 'A' && k <= 'Z') k += 32;
    if (t->stack) {
        if (ctrl && k == 'c') { if (shift) term_copy(t); else t->cancel = true; }
        return;
    }
    if (ctrl && shift && (k == 'c' || k == 'v')) { if (k == 'c') term_copy(t); else { term_paste(t); t->follow = true; } return; }
    t->follow = true;
    if (ctrl) switch (k) {
    case 'c': term_commit(t, "^C\n"); le_set(e, ""); t->hpos = t->sh.nhist; term_prompt(t); return;
    case 'd': if (!e->len) { win_close(t->w); return; } le_del(e, e->caret, le_next(e, e->caret)); return;
    case 'l': term_wipe(t); return;
    case 'a': e->caret = 0; return;
    case 'e': e->caret = e->len; return;
    case 'u': le_del(e, 0, e->caret); return;
    case 'k': le_del(e, e->caret, e->len); return;
    case 'w': case 8: le_del(e, le_wleft(e, e->caret), e->caret); return;
    case K_LEFT: e->caret = le_wleft(e, e->caret); return;
    case K_RIGHT: e->caret = le_wright(e, e->caret); return;
    case K_DEL: le_del(e, e->caret, le_wright(e, e->caret)); return;
    case '=': case '-': term_do(t, k == '=' ? TM_BIGGER : TM_SMALLER); return;
    case '0': cfg.term_size = 13; term_restyle(); return;
    default: u->used = false; return;
    }
    switch (k) {
    case '\n': term_enter(t); break;
    case '\t': term_complete(t); break;
    case 8: le_del(e, le_prev(e, e->caret), e->caret); break;
    case K_DEL: le_del(e, e->caret, le_next(e, e->caret)); break;
    case K_LEFT: e->caret = le_prev(e, e->caret); break;
    case K_RIGHT: e->caret = le_next(e, e->caret); break;
    case K_HOME: e->caret = 0; break;
    case K_END: e->caret = e->len; break;
    case K_UP: term_hist(t, -1); break;
    case K_DOWN: term_hist(t, 1); break;
    default:
        if (k >= 32 && k < 0xE000 && k != 127) { char enc[4]; le_ins(e, enc, utf8_enc(enc, k)); }
        else u->used = false;
    }
}
static tpos_t term_pos_at(term_t *t, int cols, int lh, int cw, int mx, int my) {
    int line, off, y = my - PAD + t->scroll;
    if (y < 0) return (tpos_t){ t->tty.dropped, 0 };
    if (!tty_at(&t->tty, cols, y / lh, &line, &off)) return (tpos_t){ t->tty.dropped + t->tty.n - 1, tty_len(&t->tty, t->tty.n - 1) };
    return (tpos_t){ t->tty.dropped + line, MIN(off + CLAMP((mx - PAD + cw / 2) / cw, 0, cols), tty_len(&t->tty, line)) };
}
static void term_frame(win_t *w, ui_t *u) {
    term_t *t = w->data; font_t *f = font_get(FACE_MONO, false, cfg.term_size), *fb = font_get(FACE_MONO, true, cfg.term_size);
    int W = u->W, H = u->H, lh = font_h(f) + 2, cw = MAX(text_wn(f, "0", 1), 1);
    rect_t tr = R(0, 0, MAX(W - SBW, 0), H);
    int cols = MAX((tr.w - 2 * PAD) / cw, 8), page = MAX((H - 2 * PAD) / lh - 1, 1) * lh; u32 bg, fg; bool popup = false;
    term_cols(&bg, &fg);
    t->sh.cols = cols;

    term_key(t, u, page);
    tty_tail(&t->tty, t->ed.t, t->ed.len);
    int total = tty_rows(&t->tty, cols) * lh + 2 * PAD, maxs = MAX(total - H, 0);

    /* pointer */
    if (w->active == TEXT_ID || (!w->active && u->hover && rect_has(tr, u->mx, u->my))) u->cursor = CUR_IBEAM;
    if (u->ev.type == EV_WHEEL && !u->used) { t->scroll += u->ev.wheel * lh * 3; t->follow = false; u->used = true; }
    if (t->follow) t->scroll = maxs;
    t->scroll = CLAMP(t->scroll, 0, maxs);
    if (u->ev.type == EV_DOWN && !u->used && (u->ev.btn == 1 || u->ev.btn == 2) && rect_has(tr, u->mx, u->my)) {
        tpos_t p = term_pos_at(t, cols, lh, cw, u->mx, u->my);
        u->used = true;
        if (u->ev.btn == 2) popup = true;
        else if (u->ev.clicks == 2) {                               /* the word under the pointer */
            int l = p.l - t->tty.dropped, a = p.k, b = p.k, n = tty_len(&t->tty, l);
            while (a > 0 && TC_CP(tty_cell(&t->tty, l, a - 1)) != ' ') a--;
            while (b < n && TC_CP(tty_cell(&t->tty, l, b)) != ' ') b++;
            t->sa = (tpos_t){ p.l, a }; t->sb = (tpos_t){ p.l, b };
        } else {
            t->sb = p; if (!(kbd_mods & MOD_SHIFT)) t->sa = p;
            w->active = TEXT_ID; w->next_tick = 0;
        }
    }
    if (w->active == TEXT_ID && (u->ev.type == EV_MOVE || u->ev.type == EV_TICK)) {      /* dragging; outside the window the view follows */
        if (u->my < 0) { t->scroll -= lh; t->follow = false; } else if (u->my >= H) t->scroll += lh;
        t->scroll = CLAMP(t->scroll, 0, maxs);
        t->sb = term_pos_at(t, cols, lh, cw, u->mx, u->my);
    }
    w->tick_ms = wm_focus() == w && w->active == TEXT_ID ? 60 : 0;
    ui_vscroll(u, R(W - SBW, 0, SBW, H), &t->scroll, total, H);
    t->follow = t->scroll >= maxs;

    /* text */
    tpos_t lo = pos_lt(t->sa, t->sb) ? t->sa : t->sb, hi = pos_lt(t->sa, t->sb) ? t->sb : t->sa;
    bool dark = col_luma(bg) < 128; u32 selfg = ui_sel_fg(); rect_t save = u->s->clip;
    gfx_fill(u->s, tr, bg);
    u->s->clip = rect_isect(save, tr);
    /* Find the first visible row once; don't scan the entire scrollback for each row. */
    int first = MAX(t->scroll - PAD, 0) / lh, line, off;
    if (!tty_at(&t->tty, cols, first, &line, &off)) line = t->tty.n;
    for (int y = PAD + first * lh - t->scroll; y < H && line < t->tty.n; y += lh) {
        int n = tty_len(&t->tty, line);
        for (int c = 0; c < cols && off + c < n; c++) {
            u32 cell = tty_cell(&t->tty, line, off + c); tpos_t here = { line + t->tty.dropped, off + c };
            bool sel = !pos_lt(here, lo) && pos_lt(here, hi); int x = PAD + c * cw;
            if (sel) gfx_fill(u->s, R(x, y, cw, lh), cfg.accent);
            if (TC_CP(cell) != ' ') gfx_glyph(u->s, x, y + 1, TC_CP(cell), TC_BOLD(cell) ? fb : f, sel ? selfg : ansi_col(TC_FG(cell), dark, fg));
        }
        off += cols;
        if (off >= n) { off = 0; line++; }
    }
    if (wm_focus() == w && !t->stack) {
        int last = t->tty.n - 1, ck = t->tty.l[last].n + le_cells(&t->ed, t->ed.caret);
        int y = PAD + tty_row_of(&t->tty, cols, last, ck) * lh - t->scroll;
        ui_caret(u, R(PAD + ck % cols * cw, y, cfg.term_size >= 16 ? 2 : 1, lh), fg);
    }
    u->s->clip = save;
    if (popup) term_menu(t, mouse_x, mouse_y);
}
static void term_closed(win_t *w) { term_t *t = w->data; sh_free(&t->sh); tty_free(&t->tty); le_free(&t->ed); kfree(t->draft); kfree(t); }
void term_open(const char *arg) {
    term_t *t = kzalloc(sizeof *t);
    win_t *w = win_create("Terminal", IC_TERM, 720, 440, term_frame, t);
    if (!w) { kfree(t); return; }
    t->w = w; w->on_close = term_closed; w->query_close = term_may_close; w->min_w = 240; w->min_h = 120;
    sh_init(&t->sh, arg);
    t->sh.extra = term_cmds; t->sh.nextra = ARRAY_LEN(term_cmds); t->sh.ctx = t; t->sh.yield = term_yield;
    sh_hist_load(&t->sh); t->hpos = t->sh.nhist;
    tty_init(&t->tty, KEEP_LINES); le_init(&t->ed); t->follow = true;
    term_prompt(t);
}
