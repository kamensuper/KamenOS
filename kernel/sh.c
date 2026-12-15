/* KamenOS - the command shell: lexing, parsing, expansion, pipes and redirection, and the commands that work on files
   and text. Commands that need the desktop or the hardware are added by the Terminal (term.c) through sh_t.extra. */
#include "sh.h"

#define C_DIR "\x1b[1;34m"
#define C_ERR "\x1b[31m"
#define C_HI "\x1b[35m"
#define C_OFF "\x1b[0m"
#define PATHN 256
#define OB(c) ((c) >= 'a' ? (c) - 'a' + 36 : (c) >= 'A' ? (c) - 'A' + 10 : (c) - '0')
#define O(c) (1ull << OB(c))

static bool interrupted(sh_t *s) {
    if (s->yield && !s->cancelled) s->cancelled = s->yield(s->ctx);
    return s->cancelled;
}

/* ---- buffers, string vectors, sorting ---- */
void sb_put(sbuf_t *b, const char *s, int n) {
    if (n <= 0 || b->full) return;
    bool cut = b->len + (u32)n > SH_OUT_MAX;
    if (cut) n = (int)(SH_OUT_MAX - b->len);
    if (b->len + (u32)n + 1 > b->cap) {
        u32 cap = MAX(b->cap * 2, 256u);
        while (cap < b->len + (u32)n + 1) cap *= 2;
        cap = MIN(cap, SH_OUT_MAX + 1);
        char *p = kmalloc_try(cap);
        if (!p) { b->full = true; return; }
        if (b->len) memcpy(p, b->p, b->len);
        kfree(b->p); b->p = p; b->cap = cap;
    }
    memcpy(b->p + b->len, s, (size_t)n); b->len += (u32)n; b->p[b->len] = 0;
    if (cut) b->full = true;
}
void sb_puts(sbuf_t *b, const char *s) { sb_put(b, s, (int)strlen(s)); }
void sb_printf(sbuf_t *b, const char *fmt, ...) {
    char t[512]; va_list ap; va_start(ap, fmt); int n = kvsnprintf(t, sizeof t, fmt, ap); va_end(ap);
    sb_put(b, t, MIN(n, (int)sizeof t - 1));
}
void sb_free(sbuf_t *b) { kfree(b->p); *b = (sbuf_t){ 0 }; }
static void sb_clear(sbuf_t *b) { b->len = 0; b->full = false; if (b->p) b->p[0] = 0; }
static const char *sbs(const sbuf_t *b) { return b->p ? b->p : ""; }
int sh_u8width(const char *s, int n) { int w = 0; for (int i = 0; i < n; i++) if (((u8)s[i] & 0xC0) != 0x80) w++; return w; }

typedef struct { char **v; int n, cap; } sv_t;
static char *sdupn(const char *s, size_t n) { char *p = kmalloc(n + 1); memcpy(p, s, n); p[n] = 0; return p; }
static char *sdup(const char *s) { return sdupn(s, strlen(s)); }
static void sv_push(sv_t *a, char *s) {
    if (a->n + 2 > a->cap) { a->cap = MAX(a->cap * 2, 16); a->v = krealloc(a->v, sizeof(char *) * (size_t)a->cap); }
    a->v[a->n++] = s; a->v[a->n] = NULL;
}
static void sv_free(sv_t *a) { for (int i = 0; i < a->n; i++) kfree(a->v[i]); kfree(a->v); *a = (sv_t){ 0 }; }

typedef int (*cmp_fn)(const void *a, const void *b, int fl);
static void sort_work(void **v, int n, cmp_fn cmp, int fl, sh_t *s) {          /* stable */
    if (n < 2) return;
    void **t = kmalloc(sizeof *t * (size_t)n);
    for (int w = 1; w < n; w *= 2) {
        for (int i = 0; i < n; i += 2 * w) {
            int a = i, m = MIN(i + w, n), b = m, e = MIN(i + 2 * w, n), k = i;
            while (a < m && b < e) {
                if (s && !(k & 2047) && interrupted(s)) { kfree(t); return; }
                t[k++] = cmp(v[b], v[a], fl) < 0 ? v[b++] : v[a++];
            }
            while (a < m) t[k++] = v[a++];
            while (b < e) t[k++] = v[b++];
        }
        memcpy(v, t, sizeof *t * (size_t)n);
    }
    kfree(t);
}
static void msort(void **v, int n, cmp_fn cmp, int fl) { sort_work(v, n, cmp, fl, NULL); }
static int str_cmp(const void *a, const void *b, int fl) { return strcmp(a, b); }

typedef struct { const char *d; u32 n, pos; } lines_t;
static bool ln_next(lines_t *it, const char **l, u32 *len) {
    if (it->pos >= it->n) return false;
    const char *s = it->d + it->pos; u32 i = 0, rem = it->n - it->pos;
    while (i < rem && s[i] != '\n') i++;
    *l = s; *len = i; it->pos += i + (i < rem);
    return true;
}
/* splits b in place at its line ends; a gets pointers into b, which it does not own */
static void to_lines(sbuf_t *b, sv_t *a) {
    char *d = b->p; u32 n = b->len, i = 0;
    while (d && i < n) { char *l = d + i; while (i < n && d[i] != '\n') i++; d[i++] = 0; sv_push(a, l); }
}

/* ---- paths ---- */
static void join(char *out, size_t cap, const char *base, const char *name) { ksnprintf(out, cap, "%s/%s", strcmp(base, "/") ? base : "", name); }
static void absp(sh_t *s, const char *p, char *out) { vfs_norm(out, PATHN, s->cwd, p); }
static bool is_int(const char *v) { if (*v == '-' || *v == '+') v++; if (!*v) return false; for (; *v; v++) if (*v < '0' || *v > '9') return false; return true; }
static bool is_mount(const char *p) { for (int i = 0; i < nmounts; i++) if (!strcmp(mounts[i].prefix, p)) return true; return false; }
static void hsize(char *o, size_t cap, u64 b) {
    static const char u[] = "KMGT";
    if (b < 1024) { ksnprintf(o, cap, "%lu", b); return; }
    int k = 0; u64 d = 1024;
    while (k < 3 && b >= d * 1024) { d *= 1024; k++; }
    u64 t = (b * 10 + d / 2) / d;
    if (t < 100) ksnprintf(o, cap, "%lu.%lu%c", t / 10, t % 10, u[k]); else ksnprintf(o, cap, "%lu%c", (t + 5) / 10, u[k]);
}
static void fmt_date(char *o, size_t cap, u64 t) { struct datetime d; epoch_to_date(t, &d); ksnprintf(o, cap, "%04d-%02d-%02d %02d:%02d", d.year, d.mon, d.day, d.hour, d.min); }

/* ---- messages ---- */
static const sh_cmd_t *find_cmd(sh_t *s, const char *name);
static void eprint(sh_t *s, sh_io_t *io, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void eprint(sh_t *s, sh_io_t *io, const char *fmt, ...) {
    char b[512]; va_list ap; va_start(ap, fmt); kvsnprintf(b, sizeof b, fmt, ap); va_end(ap);
    bool tty = io->err == &s->term;
    if (tty) sb_puts(io->err, C_ERR);
    sb_puts(io->err, b);
    if (tty) sb_puts(io->err, C_OFF);
}
static int ferr(sh_t *s, sh_io_t *io, const char *cmd, const char *name, int e) { eprint(s, io, "%s: %s: %s\n", cmd, name, ffs_strerror(e)); return 1; }
static int usage(sh_t *s, sh_io_t *io, const char *cmd) { const sh_cmd_t *c = find_cmd(s, cmd); eprint(s, io, "usage: %s\n", c ? c->usage : cmd); return 2; }
static void put_hi(sh_io_t *io, const char *t, const char *col) {
    if (io->tty) sb_puts(io->out, col);
    sb_puts(io->out, t);
    if (io->tty) sb_puts(io->out, C_OFF);
}

/* leading options: letters from `flags`, and letters from `vals` that take a value (the rest of the word, or the next one) */
static int opts(sh_t *s, sh_io_t *io, int argc, char **argv, const char *flags, const char *vals, u64 *set, char **val, int *first) {
    int i = 1; *set = 0;
    for (; i < argc; i++) {
        char *a = argv[i];
        if (a[0] != '-' || !a[1]) break;
        if (!strcmp(a, "--")) { i++; break; }
        for (int j = 1; a[j]; j++) {
            char c = a[j];
            bool alnum = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
            if (alnum && strchr(vals, c)) {
                char *v = a[j + 1] ? a + j + 1 : i + 1 < argc ? argv[++i] : NULL;
                if (!v) { eprint(s, io, "%s: -%c needs a value\n", argv[0], c); return 2; }
                *set |= O(c); val[OB(c)] = v;
                break;
            }
            if (!alnum || !strchr(flags, c)) { eprint(s, io, "%s: there is no option -%c (type help %s)\n", argv[0], c, argv[0]); return 2; }
            *set |= O(c);
        }
    }
    *first = i;
    return 0;
}

static char *read_file(sh_t *s, sh_io_t *io, const char *cmd, const char *name, u32 *n) {
    char p[PATHN]; ffs_stat_t st; absp(s, name, p);
    int r = vfs_stat(p, &st);
    if (!r && st.type == FFS_T_DIR) r = FFS_EISDIR;
    char *d = r ? NULL : vfs_read_all(p, n);
    if (!d) ferr(s, io, cmd, name, r ? r : FFS_EIO);
    return d;
}
/* what a filter reads: the files named from argv[first] on, or else what came through the pipe or from <.
   Returns the number of files that could not be read, or -1 when there was nothing to read at all. */
static int input(sh_t *s, sh_io_t *io, const char *cmd, int argc, char **argv, int first, sbuf_t *b) {
    int bad = 0;
    if (first >= argc) {
        if (!io->has_in) { eprint(s, io, "%s: nothing to read: name a file, or send it text with a pipe (|) or <\n", cmd); return -1; }
        sb_put(b, io->in, (int)io->inlen);
        return 0;
    }
    for (int i = first; i < argc; i++) {
        if (!strcmp(argv[i], "-")) { if (io->has_in) sb_put(b, io->in, (int)io->inlen); continue; }
        u32 n; char *d = read_file(s, io, cmd, argv[i], &n);
        if (!d) { bad++; continue; }
        sb_put(b, d, (int)n); kfree(d);
    }
    return bad;
}

/* ---- patterns: globs (* ? [a-z] \x) and the small regular expressions grep takes (. [] * + ? ^ $ \x) ---- */
static int lc(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static int cls(const char *p, int c, bool ic, int *len) {         /* a [...] class at p: 1 match, 0 no match, -1 not a class */
    const char *q = p + 1; bool neg = false, hit = false;
    if (*q == '!' || *q == '^') { neg = true; q++; }
    const char *start = q;
    while (*q && (*q != ']' || q == start)) {
        int lo, hi;
        if (*q == '\\' && q[1]) q++;
        lo = hi = (u8)*q++;
        if (q[0] == '-' && q[1] && q[1] != ']') { hi = (u8)q[1]; q += 2; }
        if ((c >= lo && c <= hi) || (ic && lc(c) >= lc(lo) && lc(c) <= lc(hi))) hit = true;
    }
    if (*q != ']') return -1;
    *len = (int)(q - p) + 1;
    return hit != neg;
}
static bool gmatch(const char *p, const char *s, bool ic) {
    const char *sp = NULL, *ss = NULL;
    while (*s) {
        int len = 1, m;
        if (*p == '*') { sp = ++p; ss = s; continue; }
        if (*p == '[' && (m = cls(p, (u8)*s, ic, &len)) >= 0) { if (m) { p += len; s++; continue; } }
        else if (*p == '?') { p++; s++; while ((*s & 0xC0) == 0x80) s++; continue; }
        else {
            int pc = (u8)*p;
            if (*p == '\\' && p[1]) { pc = (u8)p[1]; len = 2; }
            if (*p && (pc == (u8)*s || (ic && lc(pc) == lc((u8)*s)))) { p += len; s++; continue; }
        }
        if (!sp) return false;
        p = sp; s = ++ss;
    }
    while (*p == '*') p++;
    return !*p;
}
static int re_atom(const char *re) { int len; if (*re == '\\' && re[1]) return 2; if (*re == '[' && cls(re, 0, false, &len) >= 0) return len; return 1; }
static bool re_one(const char *re, int c, bool ic) {
    int len, m;
    if (*re == '.') return true;
    if (*re == '\\' && re[1]) re++;
    else if (*re == '[' && (m = cls(re, c, ic, &len)) >= 0) return m;
    return (u8)*re == c || (ic && lc((u8)*re) == lc(c));
}
static bool re_here(const char *re, const char *t, bool ic) {
    for (;;) {
        if (!*re) return true;
        if (re[0] == '$' && !re[1]) return !*t;
        int al = re_atom(re); char q = re[al];
        if (q == '*' || q == '+' || q == '?') {
            int k = 0, min = q == '+', max = q == '?' ? 1 : 1 << 30;
            while (t[k] && k < max && re_one(re, (u8)t[k], ic)) k++;
            for (; k >= min; k--) if (re_here(re + al + 1, t + k, ic)) return true;
            return false;
        }
        if (!*t || !re_one(re, (u8)*t, ic)) return false;
        re += al; t++;
    }
}
static bool re_find(const char *re, const char *t, bool ic) {
    if (*re == '^') return re_here(re + 1, t, ic);
    for (;; t++) { if (re_here(re, t, ic)) return true; if (!*t) return false; }
}

/* ---- variables ---- */
static bool var_name_ok(const char *n, int len) {
    if (len <= 0 || len > 23) return false;
    for (int i = 0; i < len; i++) {
        char c = n[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_' || (i && c >= '0' && c <= '9'))) return false;
    }
    return true;
}
const char *sh_var(sh_t *s, const char *n) {
    if (!strcmp(n, "HOME")) return s->home;
    if (!strcmp(n, "PWD")) return s->cwd;
    if (!strcmp(n, "OLDPWD")) return s->oldpwd;
    if (!strcmp(n, "USER")) return s->user;
    if (!strcmp(n, "HOSTNAME")) return s->host;
    for (int i = 0; i < s->nvars; i++) if (!strcmp(s->vars[i].name, n)) return s->vars[i].val;
    return NULL;
}
static int var_set(sh_t *s, const char *n, int nl, const char *v) {
    char name[24]; int i;
    if (!var_name_ok(n, nl)) return -1;
    memcpy(name, n, (size_t)nl); name[nl] = 0;
    for (i = 0; i < s->nvars && strcmp(s->vars[i].name, name); i++) {}
    if (i == s->nvars) { if (s->nvars == SH_VARS) return -2; s->nvars++; }
    strlcpy(s->vars[i].name, name, sizeof s->vars[i].name); strlcpy(s->vars[i].val, v, sizeof s->vars[i].val);
    return 0;
}

/* ---- lexing and parsing ---- */
enum { T_WORD, T_PIPE, T_AND, T_OR, T_SEMI, T_IN, T_OUT, T_APP, T_ERR, T_ERRAPP, T_ERROUT, T_OUTERR, T_BOTH, T_BANG };
typedef struct { int type; char *raw; } tok_t;            /* raw: a word as typed, quotes and $ still in it */
typedef struct { tok_t *v; int n, cap; } toks_t;
static const char *op_name(int t) {
    static const char *const n[] = { "", "|", "&&", "||", ";", "<", ">", ">>", "2>", "2>>", "2>&1", ">&2", "&>", "!" };
    return n[t];
}
static void tok_push(toks_t *t, int type, const char *raw, size_t n) {
    if (t->n == t->cap) { t->cap = MAX(t->cap * 2, 16); t->v = krealloc(t->v, sizeof(tok_t) * (size_t)t->cap); }
    t->v[t->n].type = type; t->v[t->n].raw = raw ? sdupn(raw, n) : NULL; t->n++;
}
static void toks_free(toks_t *t) { for (int i = 0; i < t->n; i++) kfree(t->v[i].raw); kfree(t->v); *t = (toks_t){ 0 }; }
static const char *word_end(const char *p, char *why, size_t cap) {
    while (*p && !strchr(" \t\r\n|&;<>", *p)) {
        if (*p == '\\') { p += p[1] ? 2 : 1; continue; }
        if (*p == '\'' || *p == '"') {
            char q = *p++;
            while (*p && *p != q) { if (q == '"' && *p == '\\' && p[1]) p++; p++; }
            if (!*p) { ksnprintf(why, cap, "a %c quote is not closed", q); return NULL; }
            p++; continue;
        }
        if (*p == '$' && p[1] == '{') {
            const char *e = strchr(p, '}');
            if (!e) { strlcpy(why, "a ${ is not closed with }", cap); return NULL; }
            p = e + 1; continue;
        }
        p++;
    }
    return p;
}
static int lex(const char *p, toks_t *t, char *why, size_t cap) {
    static const struct { const char *s; int type; } ops[] = {
        { "2>&1", T_ERROUT }, { "2>>", T_ERRAPP }, { "2>", T_ERR }, { ">&2", T_OUTERR }, { "1>>", T_APP }, { "1>", T_OUT }, { "&>", T_BOTH },
        { "&&", T_AND }, { "||", T_OR }, { ">>", T_APP }, { "|", T_PIPE }, { ";", T_SEMI }, { "\n", T_SEMI }, { ">", T_OUT }, { "<", T_IN } };
    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        if (!*p || *p == '#') return 0;
        int k = 0;
        while (k < ARRAY_LEN(ops) && strncmp(p, ops[k].s, strlen(ops[k].s))) k++;
        if (k < ARRAY_LEN(ops)) { tok_push(t, ops[k].type, NULL, 0); p += strlen(ops[k].s); continue; }
        if (*p == '&') { strlcpy(why, "running a command in the background (&) is not supported; use ; to run commands one after another", cap); return -1; }
        int last = t->n ? t->v[t->n - 1].type : T_SEMI;
        if (*p == '!' && (!p[1] || p[1] == ' ' || p[1] == '\t') && (last == T_PIPE || last == T_AND || last == T_OR || last == T_SEMI || last == T_BANG)) {
            tok_push(t, T_BANG, NULL, 0); p++; continue;
        }
        const char *e = word_end(p, why, cap);
        if (!e) return -1;
        tok_push(t, T_WORD, p, (size_t)(e - p)); p = e;
    }
}

typedef struct { int w0, nw; const char *in, *out, *err; bool app, errapp, err2out, out2err; } cmd_t;
typedef struct { int c0, nc, op; bool neg; } pl_t;             /* op: how it follows the one before (T_SEMI, T_AND, T_OR) */
typedef struct { tok_t **w; cmd_t *c; pl_t *p; int nw, nc, np; } prog_t;
static void prog_free(prog_t *g) { kfree(g->w); kfree(g->c); kfree(g->p); }
static bool cmd_empty(const cmd_t *c) { return !c->nw && !c->in && !c->out && !c->err; }
static int parse(toks_t *t, prog_t *g, char *why, size_t cap) {
    g->w = kmalloc(sizeof(tok_t *) * (size_t)(t->n + 1)); g->c = kzalloc(sizeof(cmd_t) * (size_t)(t->n + 1)); g->p = kzalloc(sizeof(pl_t) * (size_t)(t->n + 1));
    g->nw = 0; g->nc = 1; g->np = 1;
    pl_t *pl = &g->p[0]; cmd_t *c = &g->c[0];
    pl->op = T_SEMI; pl->nc = 1;
    for (int i = 0; i < t->n; i++) {
        int ty = t->v[i].type;
        switch (ty) {
        case T_WORD: g->w[g->nw++] = &t->v[i]; c->nw++; break;
        case T_BANG: pl->neg = !pl->neg; break;
        case T_ERROUT: c->err2out = true; break;
        case T_OUTERR: c->out2err = true; break;
        case T_IN: case T_OUT: case T_APP: case T_ERR: case T_ERRAPP: case T_BOTH: {
            if (i + 1 >= t->n || t->v[i + 1].type != T_WORD) { ksnprintf(why, cap, "%s needs a file name after it", op_name(ty)); return -1; }
            const char *f = t->v[++i].raw;
            if (ty == T_IN) c->in = f;
            else if (ty == T_OUT || ty == T_APP) { c->out = f; c->app = ty == T_APP; }
            else if (ty == T_BOTH) { c->out = f; c->app = false; c->err2out = true; }
            else { c->err = f; c->errapp = ty == T_ERRAPP; }
            break;
        }
        default:                                               /* | && || ; */
            if (cmd_empty(c)) {
                if (pl->nc > 1) { strlcpy(why, "| needs a command after it", cap); return -1; }
                if (pl->op != T_SEMI) { ksnprintf(why, cap, "%s needs a command after it", op_name(pl->op)); return -1; }
                if (ty == T_SEMI) break;                       /* an empty command: ;; or a leading ; */
                ksnprintf(why, cap, "%s needs a command before it", op_name(ty)); return -1;
            }
            if (ty != T_PIPE) { pl = &g->p[g->np++]; pl->op = ty; pl->c0 = g->nc; pl->nc = 0; }
            c = &g->c[g->nc++]; c->w0 = g->nw; pl->nc++;
        }
    }
    if (cmd_empty(c)) {
        if (pl->nc > 1) { strlcpy(why, "| needs a command after it", cap); return -1; }
        if (pl->op != T_SEMI) { ksnprintf(why, cap, "%s needs a command after it", op_name(pl->op)); return -1; }
        g->np--; g->nc--;                                      /* the empty command after a trailing ; */
    }
    return 0;
}

/* ---- expansion: quotes, $NAME ${NAME} $?, a leading ~, then globs ---- */
static void addq(sbuf_t *lit, sbuf_t *pat, char c) {          /* a character that stands for itself */
    sb_put(lit, &c, 1);
    if (strchr("*?[]\\", c)) sb_put(pat, "\\", 1);
    sb_put(pat, &c, 1);
}
static void addq_s(sbuf_t *lit, sbuf_t *pat, const char *s) { while (*s) addq(lit, pat, *s++); }
static const char *expand_var(sh_t *s, const char *p, sbuf_t *lit, sbuf_t *pat) {
    char name[24]; int n = 0; const char *q = p + 1;
    if (*q == '?') { char b[12]; ksnprintf(b, sizeof b, "%d", s->status); addq_s(lit, pat, b); return q + 1; }
    bool brace = *q == '{';
    if (brace) q++;
    while (n < 23 && ((*q >= 'A' && *q <= 'Z') || (*q >= 'a' && *q <= 'z') || *q == '_' || (n && *q >= '0' && *q <= '9'))) name[n++] = *q++;
    name[n] = 0;
    if (!n || (brace && *q != '}')) { addq(lit, pat, '$'); return p + 1; }
    if (brace) q++;
    const char *v = sh_var(s, name);
    if (v) addq_s(lit, pat, v);
    return q;
}
/* false: the word was nothing but an empty, unquoted expansion, and so is not a word at all */
static bool expand_word(sh_t *s, const char *p, sbuf_t *lit, sbuf_t *pat, bool *glob) {
    bool quoted = false, expanded = false;
    *glob = false; sb_clear(lit); sb_clear(pat);
    if (p[0] == '~' && (!p[1] || p[1] == '/')) { addq_s(lit, pat, s->home); p++; }
    while (*p) {
        char c = *p;
        if (c == '\\') { quoted = true; if (p[1]) { addq(lit, pat, p[1]); p += 2; } else p++; continue; }
        if (c == '\'') { quoted = true; for (p++; *p && *p != '\''; p++) addq(lit, pat, *p); if (*p) p++; continue; }
        if (c == '"') {
            quoted = true;
            for (p++; *p && *p != '"';) {
                if (*p == '\\' && p[1] && strchr("\"\\$", p[1])) { addq(lit, pat, p[1]); p += 2; }
                else if (*p == '$') p = expand_var(s, p, lit, pat);
                else addq(lit, pat, *p++);
            }
            if (*p) p++;
            continue;
        }
        if (c == '$') { expanded = true; p = expand_var(s, p, lit, pat); continue; }
        if (c == '*' || c == '?' || c == '[') *glob = true;
        sb_put(lit, &c, 1); sb_put(pat, &c, 1); p++;
    }
    return lit->len || quoted || !expanded;
}
static bool magic(const char *p, int n) {
    for (int i = 0; i < n; i++) { if (p[i] == '\\') { i++; continue; } if (p[i] == '*' || p[i] == '?' || p[i] == '[') return true; }
    return false;
}
static void gstep(char *sh2, char *ab2, const char *shown, const char *abs, const char *name) {
    size_t l = strlen(shown);
    if (ksnprintf(sh2, PATHN, "%s%s%s", shown, l && shown[l - 1] != '/' ? "/" : "", name) >= PATHN) { ab2[0] = 0; return; }
    vfs_norm(ab2, PATHN, abs, name);
}
static void gwalk(sh_t *s, const char *shown, const char *abs, const char *rest, sv_t *out, int depth);
static void gdone(sh_t *s, char *sh2, const char *ab2, const char *next, sv_t *out, int depth) {
    ffs_stat_t st;
    if (vfs_stat(ab2, &st)) return;
    if (!next) { sv_push(out, sdup(sh2)); return; }
    if (st.type != FFS_T_DIR) return;
    if (!*next) { strlcat(sh2, "/", PATHN); sv_push(out, sdup(sh2)); return; }
    gwalk(s, sh2, ab2, next, out, depth + 1);
}
static void gwalk(sh_t *s, const char *shown, const char *abs, const char *rest, sv_t *out, int depth) {
    const char *sl = strchr(rest, '/'), *next = sl;
    int n = sl ? (int)(sl - rest) : (int)strlen(rest);
    char sh2[PATHN], ab2[PATHN], comp[PATHN];
    if (next) while (*next == '/') next++;
    if (out->n >= 10000 || depth > 32 || n >= PATHN) return;
    if (!magic(rest, n)) {
        int k = 0;
        for (int i = 0; i < n; i++) { if (rest[i] == '\\' && i + 1 < n) i++; comp[k++] = rest[i]; }
        comp[k] = 0;
        gstep(sh2, ab2, shown, abs, comp); gdone(s, sh2, ab2, next, out, depth);
        return;
    }
    memcpy(comp, rest, (size_t)n); comp[n] = 0;
    u32 cur = 0; struct ffs_dirent de;
    while (vfs_readdir(abs, &cur, &de) == 1 && out->n < 10000) {
        if (de.name[0] == '.' && comp[0] != '.') continue;
        if (!gmatch(comp, de.name, false)) continue;
        gstep(sh2, ab2, shown, abs, de.name); gdone(s, sh2, ab2, next, out, depth);
    }
}
static void glob_word(sh_t *s, const char *pat, sv_t *out) {
    int before = out->n;
    if (pat[0] == '/') { while (*pat == '/') pat++; gwalk(s, "/", "/", pat, out, 0); }
    else gwalk(s, "", s->cwd, pat, out, 0);
    msort((void **)out->v + before, out->n - before, str_cmp, 0);
}
static void expand(sh_t *s, prog_t *g, cmd_t *c, sv_t *av) {
    sbuf_t lit = { 0 }, pat = { 0 }; bool glob;
    for (int i = 0; i < c->nw; i++) {
        if (!expand_word(s, g->w[c->w0 + i]->raw, &lit, &pat, &glob)) continue;
        int before = av->n;
        if (glob) glob_word(s, sbs(&pat), av);
        if (av->n == before) sv_push(av, sdup(sbs(&lit)));      /* a glob that matches nothing stays as typed */
    }
    sb_free(&lit); sb_free(&pat);
}
static void target(sh_t *s, const char *raw, char *out) {
    sbuf_t lit = { 0 }, pat = { 0 }; bool glob;
    expand_word(s, raw, &lit, &pat, &glob); absp(s, sbs(&lit), out);
    sb_free(&lit); sb_free(&pat);
}

/* ---- running ---- */
static int run_cmd(sh_t *s, sv_t *a, sh_io_t *io);
/* Output is buffered, but resolve and check its destination before running the command. */
static int prepare_out(sh_t *s, const char *raw, char *p, sh_io_t *io) {
    ffs_stat_t st;
    target(s, raw, p);
    if (!strcmp(p, "/dev/null")) return 0;
    if (!*p) return ferr(s, io, "redirect", raw, FFS_EINVAL);
    int r = vfs_stat(p, &st);
    if (!r && st.type == FFS_T_DIR) { eprint(s, io, "%s: is a folder; give the name of a file to write to\n", p); return 1; }
    if (r == FFS_ENOENT) {
        if (!name_ok(path_base(p))) return ferr(s, io, "redirect", p, FFS_EINVAL);
        char parent[PATHN]; vfs_norm(parent, sizeof parent, p, "..");
        r = vfs_stat(parent, &st);
        if (!r && st.type != FFS_T_DIR) r = FFS_ENOTDIR;
    }
    return r ? ferr(s, io, "redirect", p, r) : 0;
}
static int write_out(sh_t *s, const char *p, sbuf_t *b, bool app, int st, sh_io_t *eio) {
    if (!strcmp(p, "/dev/null")) return st;
    if (b->full) { eprint(s, eio, "%s: output buffer full (4 MiB limit); file left unchanged\n", p); return 1; }
    int r = app ? vfs_append(p, sbs(b), b->len) : vfs_write_all(p, sbs(b), b->len);
    s->fs_dirty = true;
    if (r) { eprint(s, eio, "cannot write %s: %s\n", p, ffs_strerror(r)); return 1; }
    return st;
}
static int run_pipe(sh_t *s, prog_t *g, pl_t *pl) {
    sbuf_t prev = { 0 }, none = { 0 }; bool has_prev = false; int st = 0;
    sh_io_t tio = { .out = &s->term, .err = &s->term, .tty = true };
    for (int i = 0; i < pl->nc && !interrupted(s); i++) {
        cmd_t *c = &g->c[pl->c0 + i]; bool last = i == pl->nc - 1, run = true;
        sbuf_t out = { 0 }, err = { 0 }; sv_t av = { 0 }; char *inbuf = NULL; u32 inlen = 0; sh_io_t io = { 0 };
        expand(s, g, c, &av);
        if (c->in) {
            char p[PATHN]; ffs_stat_t fst; target(s, c->in, p);
            int r = strcmp(p, "/dev/null") ? vfs_stat(p, &fst) : 0;
            if (!r && strcmp(p, "/dev/null") && fst.type == FFS_T_DIR) r = FFS_EISDIR;
            if (!r && strcmp(p, "/dev/null") && !(inbuf = vfs_read_all(p, &inlen))) r = FFS_EIO;
            if (r) { eprint(s, &tio, "%s: %s\n", p, ffs_strerror(r)); st = 1; run = false; }
            else { io.in = inbuf ? inbuf : ""; io.inlen = inlen; io.has_in = true; }
        } else if (has_prev) { io.in = sbs(&prev); io.inlen = prev.len; io.has_in = true; }
        io.out = last && !c->out ? &s->term : &out;
        io.err = c->err ? &err : &s->term;
        if (c->err2out) io.err = io.out;
        if (c->out2err) io.out = io.err;
        io.tty = io.out == &s->term;
        char op[PATHN], ep[PATHN];
        bool redirect_err = c->err && !c->err2out;
        if (run && ((redirect_err && prepare_out(s, c->err, ep, &tio)) ||
                    (c->out && prepare_out(s, c->out, op, &tio)))) { st = 1; run = false; }
        if (run) {
            st = av.n ? run_cmd(s, &av, &io) : 0;
            if (!interrupted(s)) {
                if (redirect_err) st = write_out(s, ep, &err, c->errapp, st, &tio);
                if (c->out && !io.skip_output) st = write_out(s, op, c->out2err ? &none : &out, c->app, st, &tio);
            }
        }
        sb_free(&prev);
        if (!last && !c->out && !c->out2err) {
            if (out.full) eprint(s, &tio, "%s: only the first 4 MiB went through the pipe\n", av.n ? av.v[0] : "");
            prev = out; out = (sbuf_t){ 0 };
        }
        has_prev = true;
        sb_free(&out); sb_free(&err); kfree(inbuf); sv_free(&av);
        if (s->want_exit) break;
    }
    sb_free(&prev);
    return s->cancelled ? 130 : pl->neg ? !st : st;
}
int sh_run(sh_t *s, const char *line) {
    toks_t t = { 0 }; prog_t g = { 0 }; char why[200]; int st = s->status;
    sh_io_t tio = { .out = &s->term, .err = &s->term, .tty = true };
    if (lex(line, &t, why, sizeof why) || parse(&t, &g, why, sizeof why)) {
        eprint(s, &tio, "kamenos: %s\n", why);
        toks_free(&t); prog_free(&g);
        return s->status = 2;
    }
    for (int i = 0; i < g.np && !s->want_exit && !s->cancelled; i++) {
        if ((g.p[i].op == T_AND && st) || (g.p[i].op == T_OR && !st)) continue;
        st = s->status = run_pipe(s, &g, &g.p[i]);
    }
    toks_free(&t); prog_free(&g);
    return st;
}
static int run_into(sh_t *s, const char *line, sh_io_t *io) {     /* a line run on behalf of a command, printing where it prints */
    if (io->out == &s->term) return sh_run(s, line);
    sbuf_t save = s->term; s->term = (sbuf_t){ 0 };
    int st = sh_run(s, line);
    sb_put(io->out, sbs(&s->term), (int)s->term.len); sb_free(&s->term); s->term = save;
    return st;
}
static int run_script(sh_t *s, sh_io_t *io, const char *path, const char *shown) {
    u32 n; char *d; int st = 0;
    if (s->depth >= 8) { eprint(s, io, "%s: scripts may run each other only 8 deep\n", shown); return 1; }
    if (!(d = vfs_read_all(path, &n))) { eprint(s, io, "%s: cannot be read\n", shown); return 1; }
    lines_t it = { d, n, 0 }; const char *l; u32 ll;
    s->depth++;
    while (!s->want_exit && !s->cancelled && ln_next(&it, &l, &ll)) {
        char *line = sdupn(l, ll);
        if (ll && line[ll - 1] == '\r') line[ll - 1] = 0;
        st = run_into(s, line, io); kfree(line);
    }
    s->depth--; s->want_exit = false;                          /* exit in a script ends the script */
    kfree(d);
    return st;
}
static int run_cmd(sh_t *s, sv_t *a, sh_io_t *io) {
    const char *name = a->v[0], *eq = strchr(name, '=');
    if (eq && a->n == 1 && var_name_ok(name, (int)(eq - name))) {
        if (var_set(s, name, (int)(eq - name), eq + 1)) { eprint(s, io, "kamenos: no room for more variables\n"); return 1; }
        return 0;
    }
    const sh_cmd_t *c = find_cmd(s, name);
    if (c) return c->fn(s, a->n, a->v, io);
    if (strchr(name, '/')) {
        char p[PATHN]; ffs_stat_t st; absp(s, name, p);
        if (!vfs_stat(p, &st) && st.type == FFS_T_FILE) return run_script(s, io, p, name);
        if (!vfs_stat(p, &st)) { eprint(s, io, "%s: is a folder\n", name); return 126; }
    }
    eprint(s, io, "%s: command not found (type help to see the commands)\n", name);
    return 127;
}

/* ---- commands: the shell itself ---- */
static int c_true(sh_t *s, int argc, char **argv, sh_io_t *io) { return 0; }
static int c_false(sh_t *s, int argc, char **argv, sh_io_t *io) { return 1; }
static int c_echo(sh_t *s, int argc, char **argv, sh_io_t *io) {
    bool nl = true, esc = false; int i = 1;
    for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        const char *q = argv[i] + 1;
        while (*q == 'n' || *q == 'e') q++;
        if (*q) break;
        for (q = argv[i] + 1; *q; q++) { if (*q == 'n') nl = false; else esc = true; }
    }
    for (int j = i; j < argc; j++) {
        if (j > i) sb_put(io->out, " ", 1);
        if (!esc) { sb_puts(io->out, argv[j]); continue; }
        for (const char *q = argv[j]; *q; q++) {
            char c = *q;
            if (c == '\\' && q[1]) {
                switch (*++q) {
                case 'n': c = '\n'; break; case 't': c = '\t'; break; case 'e': c = 27; break; case '\\': c = '\\'; break;
                case 'c': return 0;
                default: sb_put(io->out, "\\", 1); c = *q;
                }
            }
            sb_put(io->out, &c, 1);
        }
    }
    if (nl) sb_put(io->out, "\n", 1);
    return 0;
}
static int c_pwd(sh_t *s, int argc, char **argv, sh_io_t *io) { sb_puts(io->out, s->cwd); sb_put(io->out, "\n", 1); return 0; }
static int c_cd(sh_t *s, int argc, char **argv, sh_io_t *io) {
    const char *t = argc > 1 ? argv[1] : s->home; char p[PATHN]; ffs_stat_t st;
    if (argc > 2) return usage(s, io, argv[0]);
    if (!strcmp(t, "-")) { t = s->oldpwd; sb_puts(io->out, t); sb_put(io->out, "\n", 1); }
    absp(s, t, p);
    int r = vfs_stat(p, &st);
    if (!r && st.type != FFS_T_DIR) r = FFS_ENOTDIR;
    if (r) return ferr(s, io, "cd", t, r);
    strlcpy(s->oldpwd, s->cwd, sizeof s->oldpwd); strlcpy(s->cwd, p, sizeof s->cwd);
    return 0;
}
static int c_clear(sh_t *s, int argc, char **argv, sh_io_t *io) { s->want_clear = true; sb_clear(&s->term); return 0; }
static int c_exit(sh_t *s, int argc, char **argv, sh_io_t *io) { s->want_exit = true; return argc > 1 ? (int)atol(argv[1]) : s->status; }
static int c_export(sh_t *s, int argc, char **argv, sh_io_t *io) {
    int st = 0;
    for (int i = 1; i < argc; i++) {
        const char *eq = strchr(argv[i], '=');
        int r = eq ? var_set(s, argv[i], (int)(eq - argv[i]), eq + 1) : var_name_ok(argv[i], (int)strlen(argv[i])) ? 0 : -1;
        if (r == -1) { eprint(s, io, "%s: %s is not a name a variable can have\n", argv[0], argv[i]); st = 1; }
        if (r == -2) { eprint(s, io, "%s: no room for more variables\n", argv[0]); st = 1; }
    }
    return st;
}
static int c_unset(sh_t *s, int argc, char **argv, sh_io_t *io) {
    for (int i = 1; i < argc; i++)
        for (int k = 0; k < s->nvars; k++)
            if (!strcmp(s->vars[k].name, argv[i])) { s->vars[k] = s->vars[--s->nvars]; break; }
    return 0;
}
static int c_env(sh_t *s, int argc, char **argv, sh_io_t *io) {
    static const char *const sp[] = { "HOME", "HOSTNAME", "OLDPWD", "PWD", "USER" };
    for (int i = 0; i < ARRAY_LEN(sp); i++) { sb_printf(io->out, "%s=", sp[i]); sb_puts(io->out, sh_var(s, sp[i])); sb_put(io->out, "\n", 1); }
    for (int i = 0; i < s->nvars; i++) { sb_printf(io->out, "%s=", s->vars[i].name); sb_puts(io->out, s->vars[i].val); sb_put(io->out, "\n", 1); }
    return 0;
}
static int c_history(sh_t *s, int argc, char **argv, sh_io_t *io) {
    if (argc > 1 && !strcmp(argv[1], "-c")) { for (int i = 0; i < s->nhist; i++) kfree(s->hist[i]); s->nhist = 0; return 0; }
    for (int i = 0; i < s->nhist; i++) { sb_printf(io->out, "%5d  ", i + 1); sb_puts(io->out, s->hist[i]); sb_put(io->out, "\n", 1); }
    return 0;
}
static int c_type(sh_t *s, int argc, char **argv, sh_io_t *io) {
    int st = 0;
    for (int i = 1; i < argc; i++) {
        if (find_cmd(s, argv[i])) sb_printf(io->out, "%s is a command of this shell\n", argv[i]);
        else { eprint(s, io, "%s: not found\n", argv[i]); st = 1; }
    }
    return argc < 2 ? usage(s, io, argv[0]) : st;
}
static int c_sh(sh_t *s, int argc, char **argv, sh_io_t *io) {
    if (argc == 3 && !strcmp(argv[1], "-c")) {
        if (s->depth >= 8) { eprint(s, io, "%s: commands may run each other only 8 deep\n", argv[0]); return 1; }
        s->depth++; int st = run_into(s, argv[2], io); s->depth--;
        s->want_exit = false;                                  /* exit in it ends only that line */
        return st;
    }
    if (argc != 2) return usage(s, io, argv[0]);
    char p[PATHN]; ffs_stat_t st; absp(s, argv[1], p);
    int r = vfs_stat(p, &st);
    if (!r && st.type != FFS_T_FILE) r = FFS_EISDIR;
    if (r) return ferr(s, io, argv[0], argv[1], r);
    return run_script(s, io, p, argv[1]);
}
static int c_xargs(sh_t *s, int argc, char **argv, sh_io_t *io) {
    if (!io->has_in) { eprint(s, io, "xargs: give it the words to add with a pipe (|) or <\n"); return 2; }
    sv_t a = { 0 }; const char *d = io->in; u32 i = 0, n = io->inlen; int st;
    if (argc > 1) for (int k = 1; k < argc; k++) sv_push(&a, sdup(argv[k]));
    else sv_push(&a, sdup("echo"));
    while (i < n && a.n < 4096) {
        while (i < n && (d[i] == ' ' || d[i] == '\n' || d[i] == '\t' || d[i] == '\r')) i++;
        u32 b = i;
        while (i < n && !(d[i] == ' ' || d[i] == '\n' || d[i] == '\t' || d[i] == '\r')) i++;
        if (i > b) sv_push(&a, sdupn(d + b, i - b));
    }
    sh_io_t sub = { .out = io->out, .err = io->err, .tty = io->tty };
    if (s->depth >= 8) { sv_free(&a); eprint(s, io, "xargs: commands may run each other only 8 deep\n"); return 1; }
    s->depth++; st = run_cmd(s, &a, &sub); s->depth--;
    sv_free(&a);
    return st;
}
static int c_help(sh_t *s, int argc, char **argv, sh_io_t *io);

/* ---- commands: files and folders ---- */
typedef struct { char name[PATHN]; u8 type; u64 size, mtime; } ent_t;
static int ent_cmp(const void *a, const void *b, int fl) { return strcmp(((const ent_t *)a)->name, ((const ent_t *)b)->name); }
static void ents_free(ent_t **v, int n) { for (int i = 0; i < n; i++) kfree(v[i]); kfree(v); }
static ent_t *ent_new(const char *name, const char *abs) {
    ent_t *e = kzalloc(sizeof *e); ffs_stat_t st;
    strlcpy(e->name, name, sizeof e->name);
    if (!vfs_stat(abs, &st)) { e->type = (u8)st.type; e->size = st.size; e->mtime = st.mtime; }
    return e;
}
static int read_dir(const char *abs, bool all, ent_t ***out) {     /* sorted by name; the count, or an FFS_E* error */
    u32 cur = 0; struct ffs_dirent de; int n = 0, cap = 0, r; ent_t **v = NULL; char p[PATHN];
    while ((r = vfs_readdir(abs, &cur, &de)) == 1) {
        if (!all && de.name[0] == '.') continue;
        if (n == cap) { cap = MAX(cap * 2, 32); v = krealloc(v, sizeof *v * (size_t)cap); }
        join(p, sizeof p, abs, de.name); v[n++] = ent_new(de.name, p);
    }
    if (r < 0) { ents_free(v, n); return r; }
    msort((void **)v, n, ent_cmp, 0);
    *out = v;
    return n;
}
static void put_name(sh_io_t *io, const ent_t *e) { if (e->type == FFS_T_DIR) put_hi(io, e->name, C_DIR); else sb_puts(io->out, e->name); }
/* the most columns (filled top to bottom) whose own widths, two spaces apart, fit in cols; cw gets each column's width */
static int ls_fit(const int *w, int n, int cols, int *cw) {
    for (int nc = n; nc > 1; nc--) {
        int rows = (n + nc - 1) / nc, used = (nc - 1) * 2;
        for (int c = 0; c < nc && used <= cols; c++) {
            cw[c] = 0;
            for (int r = 0; r < rows && c * rows + r < n; r++) cw[c] = MAX(cw[c], w[c * rows + r]);
            used += cw[c];
        }
        if (used <= cols) return nc;
    }
    cw[0] = 0; for (int i = 0; i < n; i++) cw[0] = MAX(cw[0], w[i]);
    return 1;
}
static void ls_cols(sh_t *s, sh_io_t *io, ent_t **v, int n, bool one) {
    if (one || !io->tty) { for (int i = 0; i < n; i++) { put_name(io, v[i]); sb_put(io->out, "\n", 1); } return; }
    int *w = kmalloc(sizeof(int) * (size_t)n * 2), *cw = w + n;
    for (int i = 0; i < n; i++) w[i] = sh_u8width(v[i]->name, (int)strlen(v[i]->name));
    int nc = ls_fit(w, n, s->cols, cw), rows = (n + nc - 1) / nc;
    for (int r = 0; r < rows; r++) {
        for (int c = 0; c < nc; c++) {
            int i = c * rows + r;
            if (i >= n) continue;
            put_name(io, v[i]);
            if ((c + 1) * rows + r < n) for (int k = w[i]; k < cw[c] + 2; k++) sb_put(io->out, " ", 1);
        }
        sb_put(io->out, "\n", 1);
    }
    kfree(w);
}
static void ls_long(sh_io_t *io, ent_t **v, int n, bool hum) {
    for (int i = 0; i < n; i++) {
        char sz[24], dt[24];
        if (hum) hsize(sz, sizeof sz, v[i]->size); else ksnprintf(sz, sizeof sz, "%lu", v[i]->size);
        fmt_date(dt, sizeof dt, v[i]->mtime);
        sb_printf(io->out, "%c %9s  %s  ", v[i]->type == FFS_T_DIR ? 'd' : '-', sz, dt);
        put_name(io, v[i]); sb_put(io->out, "\n", 1);
    }
}
static int c_ls(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, st = 0, nf = 0, cap = 0; char p[PATHN]; ffs_stat_t fst;
    if (opts(s, io, argc, argv, "lah1d", "", &o, val, &first)) return 2;
    bool lng = o & O('l'), all = o & O('a'), hum = o & O('h'), one = o & O('1'), self = o & O('d');
    char *dot[] = { ".", NULL }; char **args = first < argc ? argv + first : dot; int na = first < argc ? argc - first : 1;
    ent_t **files = NULL; sv_t dirs = { 0 };
    for (int i = 0; i < na; i++) {
        absp(s, args[i], p);
        int r = vfs_stat(p, &fst);
        if (r) { st = ferr(s, io, "ls", args[i], r); continue; }
        if (fst.type == FFS_T_DIR && !self) { sv_push(&dirs, sdup(args[i])); continue; }
        if (nf == cap) { cap = MAX(cap * 2, 16); files = krealloc(files, sizeof *files * (size_t)cap); }
        files[nf++] = ent_new(args[i], p);
    }
    msort((void **)files, nf, ent_cmp, 0);
    if (nf) { if (lng) ls_long(io, files, nf, hum); else ls_cols(s, io, files, nf, one); }
    for (int j = 0; j < dirs.n; j++) {
        ent_t **v; absp(s, dirs.v[j], p);
        if (na > 1) { if (nf || j) sb_put(io->out, "\n", 1); sb_puts(io->out, dirs.v[j]); sb_puts(io->out, ":\n"); }
        int n = read_dir(p, all, &v);
        if (n < 0) { st = ferr(s, io, "ls", dirs.v[j], n); continue; }
        if (lng) ls_long(io, v, n, hum); else ls_cols(s, io, v, n, one);
        ents_free(v, n);
    }
    ents_free(files, nf); sv_free(&dirs);
    return st;
}
static int mkdir_p(const char *abs) {
    char p[PATHN]; ffs_stat_t st;
    if (!*abs) return FFS_EINVAL;
    if (!strcmp(abs, "/")) return 0;
    strlcpy(p, abs, sizeof p);
    for (char *q = p + 1;; q++) {
        if (*q && *q != '/') continue;
        char c = *q; *q = 0;
        int r = vfs_mkdir(p);
        if (r == FFS_EEXIST) r = vfs_stat(p, &st) ? FFS_EIO : st.type == FFS_T_DIR ? 0 : FFS_ENOTDIR;
        if (r) return r;
        *q = c;
        if (!c) return 0;
    }
}
static int c_mkdir(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, st = 0; char p[PATHN];
    if (opts(s, io, argc, argv, "p", "", &o, val, &first)) return 2;
    if (first >= argc) return usage(s, io, argv[0]);
    for (int i = first; i < argc; i++) {
        absp(s, argv[i], p);
        int r = o & O('p') ? mkdir_p(p) : vfs_mkdir(p);
        if (r) st = ferr(s, io, "mkdir", argv[i], r); else s->fs_dirty = true;
    }
    return st;
}
static int c_rmdir(sh_t *s, int argc, char **argv, sh_io_t *io) {
    int st = 0; char p[PATHN]; ffs_stat_t fst;
    if (argc < 2) return usage(s, io, argv[0]);
    for (int i = 1; i < argc; i++) {
        absp(s, argv[i], p);
        int r = vfs_stat(p, &fst);
        if (!r && fst.type != FFS_T_DIR) r = FFS_ENOTDIR;
        if (!r && is_mount(p)) { eprint(s, io, "rmdir: %s: a volume is mounted there\n", argv[i]); st = 1; continue; }
        if (!r) r = vfs_unlink(p);
        if (r) st = ferr(s, io, "rmdir", argv[i], r); else s->fs_dirty = true;
    }
    return st;
}
static int c_rm(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, st = 0; char p[PATHN]; ffs_stat_t fst;
    if (opts(s, io, argc, argv, "rRf", "", &o, val, &first)) return 2;
    bool rec = o & (O('r') | O('R')), force = o & O('f');
    if (first >= argc && !force) return usage(s, io, argv[0]);
    for (int i = first; i < argc; i++) {
        absp(s, argv[i], p);
        int r = vfs_stat(p, &fst);
        if (r) { if (!(force && r == FFS_ENOENT)) st = ferr(s, io, "rm", argv[i], r); continue; }
        if (fst.type == FFS_T_DIR) {
            if (!rec) { eprint(s, io, "rm: %s: is a folder; rm -r removes it with everything in it\n", argv[i]); st = 1; continue; }
            if (vfs_holds_mount(p)) { eprint(s, io, "rm: %s: a volume is mounted %s; it is left alone\n", argv[i], is_mount(p) ? "there" : "inside it"); st = 1; continue; }
            r = vfs_rm_r(p);
        } else r = vfs_unlink(p);
        s->fs_dirty = true;
        if (r) st = ferr(s, io, "rm", argv[i], r);
    }
    return st;
}
/* cp and mv: the last name is where to; when it is a folder, everything goes into it */
static int copy_move(sh_t *s, int argc, char **argv, sh_io_t *io, bool move) {
    u64 o = 0; char *val[62] = { 0 }; int first = 1, st = 0; char dst[PATHN], src[PATHN], to[PATHN]; ffs_stat_t fst, tst;
    const char *cmd = argv[0];
    if (!move && opts(s, io, argc, argv, "rR", "", &o, val, &first)) return 2;
    if (argc - first < 2) return usage(s, io, cmd);
    bool rec = o & (O('r') | O('R'));
    absp(s, argv[argc - 1], dst);
    if (!*dst) return ferr(s, io, cmd, argv[argc - 1], FFS_EINVAL);
    bool into = !vfs_stat(dst, &fst) && fst.type == FFS_T_DIR;
    if (argc - first > 2 && !into) { eprint(s, io, "%s: %s is not a folder, so it cannot take more than one item\n", cmd, argv[argc - 1]); return 1; }
    for (int i = first; i < argc - 1; i++) {
        absp(s, argv[i], src);
        int r = vfs_stat(src, &fst);
        if (r) { st = ferr(s, io, cmd, argv[i], r); continue; }
        if (fst.type == FFS_T_DIR && !move && !rec) { eprint(s, io, "%s: %s is a folder; cp -r copies it with everything in it\n", cmd, argv[i]); st = 1; continue; }
        if (into) vfs_norm(to, sizeof to, dst, path_base(src)); else strlcpy(to, dst, sizeof to);
        if (!*to) { st = ferr(s, io, cmd, argv[i], FFS_EINVAL); continue; }
        size_t l = strlen(src);
        if (!strcmp(to, src)) { eprint(s, io, "%s: %s and %s are the same\n", cmd, argv[i], to); st = 1; continue; }
        if (fst.type == FFS_T_DIR && !strncmp(to, src, l) && to[l] == '/') { eprint(s, io, "%s: cannot put the folder %s inside itself\n", cmd, argv[i]); st = 1; continue; }
        if (move && vfs_holds_mount(src)) { eprint(s, io, "mv: %s: a volume is mounted there\n", argv[i]); st = 1; continue; }
        bool over = !vfs_stat(to, &tst);
        if (over && tst.type == FFS_T_DIR && fst.type != FFS_T_DIR) { eprint(s, io, "%s: %s: is a folder\n", cmd, to); st = 1; continue; }
        if (!move) r = vfs_copy(src, to);
        else if (over && tst.type == FFS_T_FILE) { r = vfs_copy(src, to); if (!r) r = vfs_unlink(src); }   /* the old file is only replaced once the new one is whole */
        else r = vfs_rename(src, to);
        s->fs_dirty = true;
        if (r) st = ferr(s, io, cmd, argv[i], r);
    }
    return st;
}
static int c_cp(sh_t *s, int argc, char **argv, sh_io_t *io) { return copy_move(s, argc, argv, io, false); }
static int c_mv(sh_t *s, int argc, char **argv, sh_io_t *io) { return copy_move(s, argc, argv, io, true); }
static int c_touch(sh_t *s, int argc, char **argv, sh_io_t *io) {
    int st = 0; char p[PATHN]; ffs_stat_t fst;
    if (argc < 2) return usage(s, io, argv[0]);
    for (int i = 1; i < argc; i++) {
        absp(s, argv[i], p);
        int r = vfs_stat(p, &fst);
        if (r == FFS_ENOENT) r = vfs_write_all(p, "", 0);
        else if (!r && fst.type == FFS_T_FILE) r = vfs_append(p, "", 0);
        if (r) st = ferr(s, io, "touch", argv[i], r); else s->fs_dirty = true;
    }
    return st;
}
static int c_stat(sh_t *s, int argc, char **argv, sh_io_t *io) {
    int st = 0; char p[PATHN], sz[24], dt[24]; ffs_stat_t f;
    if (argc < 2) return usage(s, io, argv[0]);
    for (int i = 1; i < argc; i++) {
        absp(s, argv[i], p);
        int r = vfs_stat(p, &f);
        if (r) { st = ferr(s, io, "stat", argv[i], r); continue; }
        hsize(sz, sizeof sz, f.size); fmt_date(dt, sizeof dt, f.mtime);
        sb_puts(io->out, "    Name: "); sb_puts(io->out, p);
        sb_printf(io->out, "\n    Type: %s%s\n    Size: %lu bytes (%s)\n   Inode: %u\nModified: %s\n", f.type == FFS_T_DIR ? "folder" : "file",
                  is_mount(p) ? ", a volume is mounted here" : "", f.size, sz, f.ino, dt);
    }
    return st;
}
typedef struct { const char *name; bool ic; int type, maxd; } fnd_t;
static void find_walk(sh_t *s, sh_io_t *io, fnd_t *f, const char *shown, const char *abs, int depth) {
    ffs_stat_t st;
    if (vfs_stat(abs, &st)) return;
    bool ok = (!f->name || gmatch(f->name, path_base(shown), f->ic)) && (!f->type || (f->type == 'd') == (st.type == FFS_T_DIR));
    if (ok) { sb_puts(io->out, shown); sb_put(io->out, "\n", 1); }
    if (st.type != FFS_T_DIR || depth >= f->maxd || depth >= 32 || io->out->full) return;
    ent_t **v; int n = read_dir(abs, true, &v);
    if (n < 0) return;
    for (int i = 0; i < n; i++) { char sh2[PATHN], ab2[PATHN]; gstep(sh2, ab2, shown, abs, v[i]->name); find_walk(s, io, f, sh2, ab2, depth + 1); }
    ents_free(v, n);
}
static int c_find(sh_t *s, int argc, char **argv, sh_io_t *io) {
    fnd_t f = { .maxd = 1 << 20 }; int i = 1, st = 0; sv_t roots = { 0 }; char p[PATHN]; ffs_stat_t fst;
    for (; i < argc && argv[i][0] != '-'; i++) sv_push(&roots, sdup(argv[i]));
    for (; i < argc; i += 2) {
        const char *k = argv[i], *v = i + 1 < argc ? argv[i + 1] : NULL;
        if (!v) { sv_free(&roots); return usage(s, io, argv[0]); }
        if (!strcmp(k, "-name") || !strcmp(k, "-iname")) { f.name = v; f.ic = k[1] == 'i'; }
        else if (!strcmp(k, "-type") && (!strcmp(v, "f") || !strcmp(v, "d"))) f.type = v[0];
        else if (!strcmp(k, "-maxdepth") && is_int(v)) f.maxd = (int)atol(v);
        else { sv_free(&roots); return usage(s, io, argv[0]); }
    }
    if (!roots.n) sv_push(&roots, sdup("."));
    for (int r = 0; r < roots.n; r++) {
        absp(s, roots.v[r], p);
        int e = vfs_stat(p, &fst);
        if (e) { st = ferr(s, io, "find", roots.v[r], e); continue; }
        find_walk(s, io, &f, roots.v[r], p, 0);
    }
    sv_free(&roots);
    return st;
}
static void tree_walk(sh_t *s, sh_io_t *io, const char *abs, char *pre, int depth, bool all, int *nd, int *nf) {
    ent_t **v; int n = read_dir(abs, all, &v); size_t pl = strlen(pre);
    if (n < 0) return;
    for (int i = 0; i < n && !io->out->full; i++) {
        bool last = i == n - 1;
        sb_puts(io->out, pre); sb_puts(io->out, last ? "\xE2\x94\x94\xE2\x94\x80\xE2\x94\x80 " : "\xE2\x94\x9C\xE2\x94\x80\xE2\x94\x80 ");
        put_name(io, v[i]); sb_put(io->out, "\n", 1);
        if (v[i]->type != FFS_T_DIR) { (*nf)++; continue; }
        (*nd)++;
        if (depth >= 24) continue;
        char c[PATHN]; join(c, sizeof c, abs, v[i]->name);
        strlcat(pre, last ? "    " : "\xE2\x94\x82   ", 256);
        tree_walk(s, io, c, pre, depth + 1, all, nd, nf);
        pre[pl] = 0;
    }
    ents_free(v, n);
}
static int c_tree(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, nd = 0, nf = 0; char p[PATHN], pre[256] = ""; ffs_stat_t fst;
    if (opts(s, io, argc, argv, "a", "", &o, val, &first)) return 2;
    const char *root = first < argc ? argv[first] : ".";
    absp(s, root, p);
    int r = vfs_stat(p, &fst);
    if (!r && fst.type != FFS_T_DIR) r = FFS_ENOTDIR;
    if (r) return ferr(s, io, "tree", root, r);
    put_hi(io, root, C_DIR); sb_put(io->out, "\n", 1);
    tree_walk(s, io, p, pre, 0, o & O('a'), &nd, &nf);
    sb_printf(io->out, "\n%d folder%s, %d file%s\n", nd, nd == 1 ? "" : "s", nf, nf == 1 ? "" : "s");
    return 0;
}
static void du_put(sh_io_t *io, u64 t, bool hum, const char *shown) {
    char b[24];
    if (hum) hsize(b, sizeof b, t); else ksnprintf(b, sizeof b, "%lu", (t + 1023) / 1024);
    sb_printf(io->out, "%s\t", b); sb_puts(io->out, shown); sb_put(io->out, "\n", 1);
}
static u64 du_walk(sh_t *s, sh_io_t *io, const char *shown, const char *abs, bool sum, bool hum, int depth) {
    ffs_stat_t st; u64 t;
    if (vfs_stat(abs, &st)) return 0;
    t = st.type == FFS_T_FILE ? st.size : 0;
    if (st.type == FFS_T_DIR && depth < 32) {
        ent_t **v; int n = read_dir(abs, true, &v);
        for (int i = 0; i < n; i++) { char sh2[PATHN], ab2[PATHN]; gstep(sh2, ab2, shown, abs, v[i]->name); t += du_walk(s, io, sh2, ab2, sum, hum, depth + 1); }
        if (n >= 0) ents_free(v, n);
    }
    if (!depth || (!sum && st.type == FFS_T_DIR)) du_put(io, t, hum, shown);
    return t;
}
static int c_du(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, st = 0; char p[PATHN]; ffs_stat_t fst;
    if (opts(s, io, argc, argv, "sh", "", &o, val, &first)) return 2;
    char *dot[] = { ".", NULL }; char **args = first < argc ? argv + first : dot; int na = first < argc ? argc - first : 1;
    for (int i = 0; i < na; i++) {
        absp(s, args[i], p);
        int r = vfs_stat(p, &fst);
        if (r) { st = ferr(s, io, "du", args[i], r); continue; }
        du_walk(s, io, args[i], p, o & O('s'), o & O('h'), 0);
    }
    return st;
}
static int c_df(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first;
    if (opts(s, io, argc, argv, "h", "", &o, val, &first)) return 2;
    sb_puts(io->out, "Volume           Size       Used       Free  Use%  Mounted on\n");
    for (int i = 0; i < nmounts; i++) {
        ffs_t *f = mounts[i].fs; char a[24], b[24], c[24];
        if (!f) continue;
        u64 tot = f->sb.total_blocks * FFS_BS, fr = f->sb.free_blocks * FFS_BS, used = tot - fr;
        if (o & O('h')) { hsize(a, sizeof a, tot); hsize(b, sizeof b, used); hsize(c, sizeof c, fr); }
        else { ksnprintf(a, sizeof a, "%lu", tot / 1024); ksnprintf(b, sizeof b, "%lu", used / 1024); ksnprintf(c, sizeof c, "%lu", fr / 1024); }
        sb_printf(io->out, "%-12.31s %8s   %8s   %8s  %3lu%%  %s\n", f->sb.label[0] ? f->sb.label : "-", a, b, c, tot ? (used * 100 + tot / 2) / tot : 0, mounts[i].prefix);
    }
    return 0;
}
static int c_basename(sh_t *s, int argc, char **argv, sh_io_t *io) {
    char b[PATHN];
    if (argc < 2 || argc > 3) return usage(s, io, argv[0]);
    strlcpy(b, argv[1], sizeof b);
    for (size_t n = strlen(b); n > 1 && b[n - 1] == '/'; n--) b[n - 1] = 0;
    const char *base = strcmp(b, "/") ? path_base(b) : "/";
    size_t bl = strlen(base), sl = argc == 3 ? strlen(argv[2]) : 0;
    if (sl && sl < bl && !strcmp(base + bl - sl, argv[2])) bl -= sl;
    sb_put(io->out, base, (int)bl); sb_put(io->out, "\n", 1);
    return 0;
}
static int c_dirname(sh_t *s, int argc, char **argv, sh_io_t *io) {
    char b[PATHN];
    if (argc != 2) return usage(s, io, argv[0]);
    strlcpy(b, argv[1], sizeof b);
    size_t n = strlen(b);
    while (n > 1 && b[n - 1] == '/') b[--n] = 0;
    char *sl = strrchr(b, '/');
    if (!sl) strlcpy(b, ".", sizeof b); else if (sl == b) b[1] = 0; else *sl = 0;
    sb_puts(io->out, b); sb_put(io->out, "\n", 1);
    return 0;
}
static int c_realpath(sh_t *s, int argc, char **argv, sh_io_t *io) {
    char p[PATHN];
    if (argc < 2) return usage(s, io, argv[0]);
    for (int i = 1; i < argc; i++) {
        absp(s, argv[i], p);
        if (!*p) return ferr(s, io, argv[0], argv[i], FFS_EINVAL);
        sb_puts(io->out, p); sb_put(io->out, "\n", 1);
    }
    return 0;
}

/* ---- commands: text ---- */
static int c_cat(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first; sbuf_t b = { 0 };
    if (opts(s, io, argc, argv, "n", "", &o, val, &first)) return 2;
    int bad = input(s, io, argv[0], argc, argv, first, &b);
    if (bad < 0) return 2;
    if (o & O('n')) {
        lines_t it = { sbs(&b), b.len, 0 }; const char *l; u32 n; int k = 0;
        while (ln_next(&it, &l, &n)) { sb_printf(io->out, "%6d  ", ++k); sb_put(io->out, l, (int)n); sb_put(io->out, "\n", 1); }
    } else sb_put(io->out, sbs(&b), (int)b.len);
    if (b.full) eprint(s, io, "cat: only the first 4 MiB were read\n");
    sb_free(&b);
    return bad ? 1 : 0;
}
static int num_opt(sh_t *s, sh_io_t *io, int argc, char **argv, int *first, long *n) {
    int i = 1; *n = 10;
    for (; i < argc && argv[i][0] == '-' && argv[i][1]; i++) {
        const char *a = argv[i];
        if (!strcmp(a, "--")) { i++; break; }
        if (a[1] == 'n') {
            const char *v = a[2] ? a + 2 : i + 1 < argc ? argv[++i] : NULL;
            if (!v || !is_int(v)) return usage(s, io, argv[0]);
            *n = atol(v);
        } else if (is_int(a + 1)) *n = atol(a + 1);
        else return usage(s, io, argv[0]);
    }
    if (*n < 0) *n = -*n;
    *first = i;
    return 0;
}
static int c_headtail(sh_t *s, int argc, char **argv, sh_io_t *io) {
    long n; int first, r; sbuf_t b = { 0 };
    if ((r = num_opt(s, io, argc, argv, &first, &n))) return r;
    int bad = input(s, io, argv[0], argc, argv, first, &b);
    if (bad < 0) return 2;
    const char *d = sbs(&b); u32 len = b.len, start = 0, end = len;
    if (argv[0][0] == 'h') { u32 i = 0; long k = 0; while (i < len && k < n) if (d[i++] == '\n') k++; end = i; }
    else {
        u32 i = len; long k = 0;
        if (i && d[i - 1] == '\n') i--;
        while (i > 0) { if (d[i - 1] == '\n' && ++k == n) break; i--; }
        start = n ? i : len;
    }
    sb_put(io->out, d + start, (int)(end - start));
    sb_free(&b);
    return bad ? 1 : 0;
}
static void wc_count(const char *d, u32 n, u64 *c) {
    bool in = false;
    for (u32 i = 0; i < n; i++) {
        char ch = d[i]; bool sp = ch == ' ' || ch == '\n' || ch == '\t' || ch == '\r';
        if (ch == '\n') c[0]++;
        if (!sp && !in) c[1]++;
        in = !sp;
    }
    c[2] += n;
}
static void wc_put(sh_io_t *io, const u64 *c, u64 o, const char *name) {
    bool any = o & (O('l') | O('w') | O('c'));
    bool want[3] = { !any || (o & O('l')), !any || (o & O('w')), !any || (o & O('c')) };
    int nw = want[0] + want[1] + want[2], shown = 0;
    for (int k = 0; k < 3; k++) {
        if (!want[k]) continue;
        if (nw == 1 && !name) sb_printf(io->out, "%lu", c[k]); else sb_printf(io->out, shown ? " %7lu" : "%7lu", c[k]);
        shown++;
    }
    if (name) { sb_put(io->out, " ", 1); sb_puts(io->out, name); }
    sb_put(io->out, "\n", 1);
}
static int c_wc(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o, tot[3] = { 0 }; char *val[62] = { 0 }; int first, bad = 0;
    if (opts(s, io, argc, argv, "lwc", "", &o, val, &first)) return 2;
    if (first >= argc) {
        u64 c[3] = { 0 };
        if (!io->has_in) { eprint(s, io, "wc: nothing to read: name a file, or send it text with a pipe (|) or <\n"); return 2; }
        wc_count(io->in, io->inlen, c); wc_put(io, c, o, NULL);
        return 0;
    }
    for (int i = first; i < argc; i++) {
        u32 n; u64 c[3] = { 0 }; char *d = read_file(s, io, "wc", argv[i], &n);
        if (!d) { bad++; continue; }
        wc_count(d, n, c); kfree(d); wc_put(io, c, o, argv[i]);
        for (int k = 0; k < 3; k++) tot[k] += c[k];
    }
    if (argc - first > 1) wc_put(io, tot, o, "total");
    return bad ? 1 : 0;
}
typedef struct { const char *re; bool ic, inv, num, cnt, names, list; long hits; } grep_t;
static void grep_blob(sh_t *s, sh_io_t *io, grep_t *g, const char *name, const char *d, u32 n) {
    char *t = kmalloc_try(n + 1); bool bin = false; long cnt = 0; u32 pos = 0; int ln = 0;
    if (!t) { eprint(s, io, "grep: %s: too big to search\n", name ? name : "(input)"); return; }
    memcpy(t, d, n); t[n] = 0;
    for (u32 i = 0; i < n; i++) if (!t[i]) { bin = true; t[i] = ' '; }
    while (pos < n) {
        char *l = t + pos; u32 k = pos;
        while (k < n && t[k] != '\n') k++;
        t[k] = 0; ln++;
        if (re_find(g->re, l, g->ic) != g->inv) {
            cnt++;
            if (!g->cnt && !g->list && !bin) {
                if (g->names) { put_hi(io, name, C_HI); sb_put(io->out, ":", 1); }
                if (g->num) sb_printf(io->out, "%d:", ln);
                sb_puts(io->out, l); sb_put(io->out, "\n", 1);
            }
        }
        pos = k + 1;
    }
    if (g->cnt) { if (g->names) { put_hi(io, name, C_HI); sb_put(io->out, ":", 1); } sb_printf(io->out, "%ld\n", cnt); }
    else if (cnt && g->list) { sb_puts(io->out, name ? name : "(input)"); sb_put(io->out, "\n", 1); }
    else if (cnt && bin) { sb_puts(io->out, "binary file "); sb_puts(io->out, name ? name : "(input)"); sb_puts(io->out, " matches\n"); }
    g->hits += cnt;
    kfree(t);
}
static void grep_path(sh_t *s, sh_io_t *io, grep_t *g, const char *shown, int depth, int *bad, bool rec) {
    char p[PATHN]; ffs_stat_t st; absp(s, shown, p);
    int r = vfs_stat(p, &st);
    if (r) { ferr(s, io, "grep", shown, r); (*bad)++; return; }
    if (st.type == FFS_T_DIR) {
        if (!rec) { eprint(s, io, "grep: %s: is a folder (grep -r searches in it)\n", shown); (*bad)++; return; }
        ent_t **v; int n = depth < 32 ? read_dir(p, true, &v) : 0;
        if (n < 0) { ferr(s, io, "grep", shown, n); (*bad)++; return; }
        for (int i = 0; i < n; i++) {
            char c[PATHN]; size_t l = strlen(shown);
            ksnprintf(c, sizeof c, "%s%s%s", shown, l && shown[l - 1] == '/' ? "" : "/", v[i]->name);
            grep_path(s, io, g, c, depth + 1, bad, rec);
        }
        if (n > 0) ents_free(v, n);
        return;
    }
    u32 n; char *d = vfs_read_all(p, &n);
    if (!d) { ferr(s, io, "grep", shown, FFS_EIO); (*bad)++; return; }
    grep_blob(s, io, g, shown, d, n); kfree(d);
}
static int c_grep(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, bad = 0;
    if (opts(s, io, argc, argv, "ivncrl", "", &o, val, &first)) return 2;
    if (first >= argc) return usage(s, io, argv[0]);
    grep_t g = { .re = argv[first], .ic = o & O('i'), .inv = o & O('v'), .num = o & O('n'), .cnt = o & O('c'), .list = o & O('l') };
    bool rec = o & O('r'); int nf = argc - first - 1;
    g.names = nf > 1 || rec;
    if (!nf && rec) grep_path(s, io, &g, ".", 0, &bad, true);
    else if (!nf) {
        if (!io->has_in) { eprint(s, io, "grep: nothing to search: name a file, or send it text with a pipe (|) or <\n"); return 2; }
        grep_blob(s, io, &g, NULL, io->in, io->inlen);
    }
    for (int i = first + 1; i < argc; i++) grep_path(s, io, &g, argv[i], 0, &bad, rec);
    return bad ? 2 : g.hits ? 0 : 1;
}
static int sort_cmp(const void *a, const void *b, int fl) {
    const char *x = a, *y = b; int r = 0;
    if (fl & 2) { long u = atol(x), v = atol(y); r = u < v ? -1 : u > v; }
    if (!r) r = fl & 4 ? strcasecmp(x, y) : strcmp(x, y);
    return fl & 1 ? -r : r;
}
static int c_sort(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first; sbuf_t b = { 0 }; sv_t l = { 0 };
    if (opts(s, io, argc, argv, "rnuf", "", &o, val, &first)) return 2;
    int bad = input(s, io, argv[0], argc, argv, first, &b);
    if (bad < 0) return 2;
    int fl = (o & O('r') ? 1 : 0) | (o & O('n') ? 2 : 0) | (o & O('f') ? 4 : 0);
    to_lines(&b, &l);
    sort_work((void **)l.v, l.n, sort_cmp, fl, s);
    for (int i = 0; i < l.n; i++) {
        if (!(i & 1023) && interrupted(s)) break;
        if ((o & O('u')) && i && !sort_cmp(l.v[i - 1], l.v[i], fl & ~1)) continue;
        sb_puts(io->out, l.v[i]); sb_put(io->out, "\n", 1);
    }
    kfree(l.v); sb_free(&b);
    return bad ? 1 : 0;
}
static int c_uniq(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first; sbuf_t b = { 0 }; sv_t l = { 0 };
    if (opts(s, io, argc, argv, "cdi", "", &o, val, &first)) return 2;
    int bad = input(s, io, argv[0], argc, argv, first, &b);
    if (bad < 0) return 2;
    to_lines(&b, &l);
    for (int i = 0; i < l.n;) {
        int j = i + 1;
        while (j < l.n && !(o & O('i') ? strcasecmp(l.v[i], l.v[j]) : strcmp(l.v[i], l.v[j]))) j++;
        if (!(o & O('d')) || j - i > 1) {
            if (o & O('c')) sb_printf(io->out, "%7d ", j - i);
            sb_puts(io->out, l.v[i]); sb_put(io->out, "\n", 1);
        }
        i = j;
    }
    kfree(l.v); sb_free(&b);
    return bad ? 1 : 0;
}
static bool list_ok(const char *l) {
    if (!*l) return false;
    for (; *l; l++) if (!((*l >= '0' && *l <= '9') || *l == ',' || *l == '-')) return false;
    return true;
}
static bool in_list(const char *l, int k) {                   /* k (from 1) is in a list such as 1,3-5,7- */
    while (*l) {
        long a = 0, b; bool lo = false;
        while (*l >= '0' && *l <= '9') { a = a * 10 + (*l++ - '0'); lo = true; }
        if (!lo) a = 1;
        b = a;
        if (*l == '-') { l++; b = 0; bool hi = false; while (*l >= '0' && *l <= '9') { b = b * 10 + (*l++ - '0'); hi = true; } if (!hi) b = 1L << 30; }
        if (k >= a && k <= b) return true;
        if (*l == ',') l++;
    }
    return false;
}
static int c_cut(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first; sbuf_t b = { 0 };
    if (opts(s, io, argc, argv, "", "dfc", &o, val, &first)) return 2;
    const char *f = val[OB('f')], *c = val[OB('c')];
    if (!f == !c || !list_ok(f ? f : c)) return usage(s, io, argv[0]);
    char dl = val[OB('d')] ? val[OB('d')][0] : '\t';
    int bad = input(s, io, argv[0], argc, argv, first, &b);
    if (bad < 0) return 2;
    lines_t it = { sbs(&b), b.len, 0 }; const char *l; u32 n;
    while (ln_next(&it, &l, &n)) {
        if (f) {
            u32 i = 0; int k = 1; bool any = false, has = false;
            for (u32 q = 0; q < n; q++) if (l[q] == dl) has = true;
            if (!has) { sb_put(io->out, l, (int)n); sb_put(io->out, "\n", 1); continue; }
            while (i <= n) {
                u32 e = i;
                while (e < n && l[e] != dl) e++;
                if (in_list(f, k)) { if (any) sb_put(io->out, &dl, 1); sb_put(io->out, l + i, (int)(e - i)); any = true; }
                i = e + 1; k++;
            }
        } else {
            int k = 0;
            for (u32 i = 0; i < n;) {
                u32 e = i + 1;
                while (e < n && ((u8)l[e] & 0xC0) == 0x80) e++;
                if (in_list(c, ++k)) sb_put(io->out, l + i, (int)(e - i));
                i = e;
            }
        }
        sb_put(io->out, "\n", 1);
    }
    sb_free(&b);
    return bad ? 1 : 0;
}
static int tr_set(const char *s, u8 *out) {
    int n = 0;
    while (*s && n < 256) {
        int c = (u8)*s++;
        if (c == '\\' && *s) { c = *s == 'n' ? '\n' : *s == 't' ? '\t' : (u8)*s; s++; }
        if (*s == '-' && s[1]) { int e = (u8)s[1]; s += 2; for (int x = c; x <= e && n < 256; x++) out[n++] = (u8)x; }
        else out[n++] = (u8)c;
    }
    return n;
}
static int c_tr(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first; u8 a[256], b[256], map[256]; bool del[256] = { 0 };
    if (opts(s, io, argc, argv, "d", "", &o, val, &first)) return 2;
    bool d = o & O('d');
    if (argc - first != (d ? 1 : 2)) return usage(s, io, argv[0]);
    if (!io->has_in) { eprint(s, io, "tr: send it text with a pipe (|) or <\n"); return 2; }
    int na = tr_set(argv[first], a), nb = d ? 0 : tr_set(argv[first + 1], b);
    for (int i = 0; i < 256; i++) map[i] = (u8)i;
    for (int i = 0; i < na; i++) { if (d) del[a[i]] = true; else if (nb) map[a[i]] = b[MIN(i, nb - 1)]; else del[a[i]] = true; }
    char buf[512]; int k = 0;
    for (u32 i = 0; i < io->inlen; i++) {
        u8 c = (u8)io->in[i];
        if (del[c]) continue;
        buf[k++] = (char)map[c];
        if (k == (int)sizeof buf) { sb_put(io->out, buf, k); k = 0; }
    }
    sb_put(io->out, buf, k);
    return 0;
}
static int c_rev(sh_t *s, int argc, char **argv, sh_io_t *io) {
    sbuf_t b = { 0 };
    int bad = input(s, io, argv[0], argc, argv, 1, &b);
    if (bad < 0) return 2;
    lines_t it = { sbs(&b), b.len, 0 }; const char *l; u32 n;
    while (ln_next(&it, &l, &n)) {
        u32 e = n;
        while (e > 0) {
            u32 i = e - 1;
            while (i > 0 && ((u8)l[i] & 0xC0) == 0x80) i--;
            sb_put(io->out, l + i, (int)(e - i)); e = i;
        }
        sb_put(io->out, "\n", 1);
    }
    sb_free(&b);
    return bad ? 1 : 0;
}
static int c_tee(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, st = 0; char p[PATHN];
    if (opts(s, io, argc, argv, "a", "", &o, val, &first)) return 2;
    if (!io->has_in) { eprint(s, io, "tee: send it text with a pipe (|) or <\n"); return 2; }
    for (int i = first; i < argc; i++) {
        absp(s, argv[i], p);
        int r = o & O('a') ? vfs_append(p, io->in, io->inlen) : vfs_write_all(p, io->in, io->inlen);
        s->fs_dirty = true;
        if (r) st = ferr(s, io, "tee", argv[i], r);
    }
    sb_put(io->out, io->in, (int)io->inlen);
    return st;
}
static int c_seq(sh_t *s, int argc, char **argv, sh_io_t *io) {
    long a = 1, inc = 1, b;
    for (int i = 1; i < argc; i++) if (!is_int(argv[i])) return usage(s, io, argv[0]);
    if (argc == 2) b = atol(argv[1]);
    else if (argc == 3) { a = atol(argv[1]); b = atol(argv[2]); }
    else if (argc == 4) { a = atol(argv[1]); inc = atol(argv[2]); b = atol(argv[3]); }
    else return usage(s, io, argv[0]);
    if (!inc) { eprint(s, io, "seq: the step cannot be 0\n"); return 1; }
    for (long v = a, k = 0; (inc > 0 ? v <= b : v >= b) && k < 1000000 && !io->out->full; k++) {
        if (!(k & 1023) && interrupted(s)) return 130;
        sb_printf(io->out, "%ld\n", v);
        if (__builtin_add_overflow(v, inc, &v)) break;
    }
    return 0;
}
static int c_hexdump(sh_t *s, int argc, char **argv, sh_io_t *io) {
    sbuf_t b = { 0 };
    int bad = input(s, io, argv[0], argc, argv, 1, &b);
    if (bad < 0) return 2;
    const u8 *d = (const u8 *)sbs(&b); u32 n = MIN(b.len, 1u << 18);
    for (u32 o = 0; o < n; o += 16) {
        char line[96]; int k = ksnprintf(line, sizeof line, "%08x  ", o);
        for (u32 i = 0; i < 16; i++) {
            if (o + i < n) k += ksnprintf(line + k, sizeof line - (size_t)k, "%02x ", d[o + i]); else { memcpy(line + k, "   ", 3); k += 3; }
            if (i == 7) line[k++] = ' ';
        }
        line[k++] = ' '; line[k++] = '|';
        for (u32 i = 0; i < 16 && o + i < n; i++) line[k++] = d[o + i] >= 32 && d[o + i] < 127 ? (char)d[o + i] : '.';
        line[k++] = '|'; line[k++] = '\n';
        sb_put(io->out, line, k);
    }
    if (b.len > n) eprint(s, io, "hexdump: only the first 256 KiB are shown\n");
    sb_free(&b);
    return bad ? 1 : 0;
}
/* test and [: -e -f -d -s FILE, -z -n TEXT, = !=, -eq -ne -lt -le -gt -ge, and ! in front */
static int t_unary(sh_t *s, const char *op, const char *a) {
    char p[PATHN]; ffs_stat_t st;
    if (!strcmp(op, "-z")) return !*a;
    if (!strcmp(op, "-n")) return *a != 0;
    if (strcmp(op, "-e") && strcmp(op, "-f") && strcmp(op, "-d") && strcmp(op, "-s")) return -1;
    absp(s, a, p);
    if (vfs_stat(p, &st)) return 0;
    return op[1] == 'e' || (op[1] == 'f' && st.type == FFS_T_FILE) || (op[1] == 'd' && st.type == FFS_T_DIR) || (op[1] == 's' && st.type == FFS_T_FILE && st.size);
}
static int t_binary(const char *a, const char *op, const char *b) {
    static const char *const ops[] = { "-eq", "-ne", "-lt", "-le", "-gt", "-ge" };
    if (!strcmp(op, "=") || !strcmp(op, "==")) return !strcmp(a, b);
    if (!strcmp(op, "!=")) return strcmp(a, b) != 0;
    for (int i = 0; i < ARRAY_LEN(ops); i++) {
        if (strcmp(op, ops[i])) continue;
        if (!is_int(a) || !is_int(b)) return -2;
        long x = atol(a), y = atol(b);
        switch (i) { case 0: return x == y; case 1: return x != y; case 2: return x < y; case 3: return x <= y; case 4: return x > y; default: return x >= y; }
    }
    return -1;
}
static int c_test(sh_t *s, int argc, char **argv, sh_io_t *io) {
    int n = argc - 1, r; char **a = argv + 1; bool neg = false;
    if (!strcmp(argv[0], "[")) { if (n < 1 || strcmp(a[n - 1], "]")) { eprint(s, io, "[: the last word must be ]\n"); return 2; } n--; }
    if (n > 1 && !strcmp(a[0], "!")) { neg = true; a++; n--; }
    if (n == 0) r = 0;
    else if (n == 1) r = a[0][0] != 0;
    else if (n == 2) r = t_unary(s, a[0], a[1]);
    else if (n == 3) r = t_binary(a[0], a[1], a[2]);
    else r = -1;
    if (r == -2) { eprint(s, io, "%s: %s needs two whole numbers\n", argv[0], a[1]); return 2; }
    if (r < 0) { eprint(s, io, "%s: this is not something it can test (type help test)\n", argv[0]); return 2; }
    return (neg ? !r : r) ? 0 : 1;
}

/* ---- more text and file commands ---- */
static int slurp(sh_t *s, sh_io_t *io, const char *cmd, const char *name, sbuf_t *b) {      /* a file, or the input for - */
    if (!strcmp(name, "-")) { if (io->has_in) sb_put(b, io->in, (int)io->inlen); return 0; }
    u32 n; char *d = read_file(s, io, cmd, name, &n);
    if (!d) return 1;
    sb_put(b, d, (int)n); kfree(d);
    return 0;
}
static int c_tac(sh_t *s, int argc, char **argv, sh_io_t *io) {
    sbuf_t b = { 0 }; sv_t l = { 0 };
    int bad = input(s, io, argv[0], argc, argv, 1, &b);
    if (bad < 0) return 2;
    to_lines(&b, &l);
    for (int i = l.n - 1; i >= 0; i--) { sb_puts(io->out, l.v[i]); sb_put(io->out, "\n", 1); }
    kfree(l.v); sb_free(&b);
    return bad ? 1 : 0;
}
static int c_nl(sh_t *s, int argc, char **argv, sh_io_t *io) {
    sbuf_t b = { 0 }; int k = 0;
    int bad = input(s, io, argv[0], argc, argv, 1, &b);
    if (bad < 0) return 2;
    lines_t it = { sbs(&b), b.len, 0 }; const char *l; u32 n;
    while (ln_next(&it, &l, &n)) {
        if (n) sb_printf(io->out, "%6d\t", ++k); else sb_puts(io->out, "       ");
        sb_put(io->out, l, (int)n); sb_put(io->out, "\n", 1);
    }
    sb_free(&b);
    return bad ? 1 : 0;
}
static int c_fold(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first; long w = 80; sbuf_t b = { 0 };
    if (opts(s, io, argc, argv, "", "w", &o, val, &first)) return 2;
    if (o & O('w')) { if (!is_int(val[OB('w')]) || (w = atol(val[OB('w')])) < 1) return usage(s, io, argv[0]); }
    int bad = input(s, io, argv[0], argc, argv, first, &b);
    if (bad < 0) return 2;
    lines_t it = { sbs(&b), b.len, 0 }; const char *l; u32 n;
    while (ln_next(&it, &l, &n)) {
        long col = 0;
        for (u32 i = 0; i < n; ) {
            u32 j = i + 1;
            while (j < n && ((u8)l[j] & 0xC0) == 0x80) j++;
            if (col == w) { sb_put(io->out, "\n", 1); col = 0; }
            sb_put(io->out, l + i, (int)(j - i)); col++; i = j;
        }
        sb_put(io->out, "\n", 1);
    }
    sb_free(&b);
    return bad ? 1 : 0;
}
static int c_expand(sh_t *s, int argc, char **argv, sh_io_t *io) {
    sbuf_t b = { 0 }; int col = 0;
    int bad = input(s, io, argv[0], argc, argv, 1, &b);
    if (bad < 0) return 2;
    const char *d = sbs(&b);
    for (u32 i = 0; i < b.len; i++) {
        if (d[i] == '\t') { do { sb_put(io->out, " ", 1); col++; } while (col % 8); continue; }
        sb_put(io->out, d + i, 1);
        if (d[i] == '\n') col = 0; else if (((u8)d[i] & 0xC0) != 0x80) col++;
    }
    sb_free(&b);
    return bad ? 1 : 0;
}
#define PASTE_MAX 16
static int c_paste(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, bad = 0; sbuf_t b[PASTE_MAX] = { { 0 } }; lines_t it[PASTE_MAX];
    if (opts(s, io, argc, argv, "", "d", &o, val, &first)) return 2;
    const char *sep = (o & O('d')) && val[OB('d')][0] ? val[OB('d')] : "\t";
    int nf = argc - first;
    if (nf < 1) return usage(s, io, argv[0]);
    if (nf > PASTE_MAX) { eprint(s, io, "paste: it takes %d files at most\n", PASTE_MAX); return 2; }
    for (int k = 0; k < nf; k++) { bad += slurp(s, io, "paste", argv[first + k], &b[k]); it[k] = (lines_t){ sbs(&b[k]), b[k].len, 0 }; }
    for (;;) {
        const char *l[PASTE_MAX]; u32 n[PASTE_MAX]; bool ok[PASTE_MAX], got = false;
        for (int k = 0; k < nf; k++) { ok[k] = ln_next(&it[k], &l[k], &n[k]); got |= ok[k]; }
        if (!got) break;
        for (int k = 0; k < nf; k++) { if (k) sb_put(io->out, sep, 1); if (ok[k]) sb_put(io->out, l[k], (int)n[k]); }
        sb_put(io->out, "\n", 1);
    }
    for (int k = 0; k < nf; k++) sb_free(&b[k]);
    return bad ? 1 : 0;
}
static int c_comm(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first; sbuf_t a = { 0 }, b = { 0 }; sv_t la = { 0 }, lb = { 0 };
    if (opts(s, io, argc, argv, "123", "", &o, val, &first)) return 2;
    if (argc - first != 2) return usage(s, io, argv[0]);
    int bad = slurp(s, io, "comm", argv[first], &a) + slurp(s, io, "comm", argv[first + 1], &b);
    bool h1 = o & O('1'), h2 = o & O('2'), h3 = o & O('3');
    to_lines(&a, &la); to_lines(&b, &lb);
    for (int i = 0, j = 0; !bad && (i < la.n || j < lb.n); ) {
        int r = i >= la.n ? 1 : j >= lb.n ? -1 : strcmp(la.v[i], lb.v[j]);
        const char *t = r > 0 ? lb.v[j] : la.v[i];
        bool show = r < 0 ? !h1 : r > 0 ? !h2 : !h3;
        if (show) {
            if (r >= 0 && !h1) sb_put(io->out, "\t", 1);
            if (r == 0 && !h2) sb_put(io->out, "\t", 1);
            sb_puts(io->out, t); sb_put(io->out, "\n", 1);
        }
        if (r <= 0) i++;
        if (r >= 0) j++;
    }
    kfree(la.v); kfree(lb.v); sb_free(&a); sb_free(&b);
    return bad ? 2 : 0;
}
static int c_strings(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first; long min = 4; sbuf_t b = { 0 };
    if (opts(s, io, argc, argv, "", "n", &o, val, &first)) return 2;
    if (o & O('n')) { if (!is_int(val[OB('n')]) || (min = atol(val[OB('n')])) < 1) return usage(s, io, argv[0]); }
    int bad = input(s, io, argv[0], argc, argv, first, &b);
    if (bad < 0) return 2;
    const char *d = sbs(&b);
    for (u32 i = 0, st = 0; i <= b.len; i++) {
        bool pr = i < b.len && ((d[i] >= 32 && d[i] < 127) || d[i] == '\t');
        if (pr) continue;
        if ((long)(i - st) >= min) { sb_put(io->out, d + st, (int)(i - st)); sb_put(io->out, "\n", 1); }
        st = i + 1;
    }
    sb_free(&b);
    return bad ? 1 : 0;
}
static const char *pf_esc(const char *p, sbuf_t *o) {            /* p is at a backslash */
    char r;
    switch (p[1]) {
    case 'n': r = '\n'; break; case 't': r = '\t'; break; case 'r': r = '\r'; break; case 'e': r = 27; break;
    case 'a': r = 7; break; case '\\': r = '\\'; break; case '"': r = '"'; break; case '\'': r = '\''; break;
    case 0: sb_put(o, p, 1); return p + 1;
    default: sb_put(o, p, 2); return p + 2;
    }
    sb_put(o, &r, 1);
    return p + 2;
}
static int c_printf(sh_t *s, int argc, char **argv, sh_io_t *io) {
    int ai = 2, st = 0;
    if (argc < 2) return usage(s, io, argv[0]);
    for (;;) {
        int start = ai;
        for (const char *p = argv[1]; *p; ) {
            if (*p == '\\') { p = pf_esc(p, io->out); continue; }
            if (*p != '%') { sb_put(io->out, p++, 1); continue; }
            if (p[1] == '%') { sb_put(io->out, "%", 1); p += 2; continue; }
            char f[40]; int k = 0; const char *q = p + 1;
            f[k++] = '%';
            while ((*q == '-' || *q == '.' || (*q >= '0' && *q <= '9')) && k < 30) f[k++] = *q++;
            const char *a = ai < argc ? argv[ai++] : NULL;
            if (*q == 's') {
                if (k == 1) sb_puts(io->out, a ? a : "");
                else { f[k++] = 's'; f[k] = 0; sb_printf(io->out, f, a ? a : ""); }
            } else if (*q == 'c') { if (a && *a) sb_put(io->out, a, 1); }
            else if (*q && strchr("diuxX", *q)) {
                long v = 0;
                if (a && is_int(a)) v = atol(a);
                else if (a) { eprint(s, io, "printf: %s is not a whole number\n", a); st = 1; }
                f[k++] = 'l'; f[k++] = *q == 'i' ? 'd' : *q; f[k] = 0;
                sb_printf(io->out, f, v);
            } else { eprint(s, io, "printf: it knows %%s %%d %%u %%x %%X %%c and %%%%, with a width as in %%5d or %%-8s\n"); return 2; }
            p = q + 1;
        }
        if (ai >= argc || ai == start) break;
    }
    return st;
}
typedef struct { const char *p; bool bad, div0; int depth; } ex_t;
static i64 ex_cmp(ex_t *e);
static void ex_ws(ex_t *e) { while (*e->p == ' ') e->p++; }
static i64 ex_atom(ex_t *e) {
    ex_ws(e);
    if (++e->depth > 64) { e->bad = true; e->depth--; return 0; }
    i64 v = 0;
    if (*e->p == '(') { e->p++; v = ex_cmp(e); ex_ws(e); if (*e->p == ')') e->p++; else e->bad = true; }
    else if (*e->p == '-') { e->p++; v = (i64)(0 - (u64)ex_atom(e)); }
    else if (*e->p >= '0' && *e->p <= '9') { u64 u = 0; while (*e->p >= '0' && *e->p <= '9') u = u * 10 + (u64)(*e->p++ - '0'); v = (i64)u; }
    else e->bad = true;
    e->depth--;
    return v;
}
static i64 ex_mul(ex_t *e) {
    i64 v = ex_atom(e);
    for (;;) {
        ex_ws(e);
        char c = *e->p;
        if (e->bad || (c != '*' && c != '/' && c != '%')) return v;
        e->p++;
        i64 r = ex_atom(e);
        if (c == '*') v = (i64)((u64)v * (u64)r);
        else if (!r) { e->div0 = true; return 0; }
        else if (r == -1) v = c == '/' ? (i64)(0 - (u64)v) : 0;
        else v = c == '/' ? v / r : v % r;
    }
}
static i64 ex_add(ex_t *e) {
    i64 v = ex_mul(e);
    for (;;) {
        ex_ws(e);
        char c = *e->p;
        if (e->bad || (c != '+' && c != '-')) return v;
        e->p++;
        i64 r = ex_mul(e);
        v = (i64)(c == '+' ? (u64)v + (u64)r : (u64)v - (u64)r);
    }
}
static i64 ex_cmp(ex_t *e) {
    i64 v = ex_add(e);
    for (;;) {
        ex_ws(e);
        const char *p = e->p; int op;
        if (e->bad) return v;
        if (p[0] == '<' && p[1] == '=') { op = 0; e->p += 2; } else if (p[0] == '>' && p[1] == '=') { op = 1; e->p += 2; }
        else if (p[0] == '!' && p[1] == '=') { op = 2; e->p += 2; } else if (p[0] == '=') { op = 3; e->p += p[1] == '=' ? 2 : 1; }
        else if (p[0] == '<') { op = 4; e->p++; } else if (p[0] == '>') { op = 5; e->p++; }
        else return v;
        i64 r = ex_add(e);
        v = op == 0 ? v <= r : op == 1 ? v >= r : op == 2 ? v != r : op == 3 ? v == r : op == 4 ? v < r : v > r;
    }
}
static int c_expr(sh_t *s, int argc, char **argv, sh_io_t *io) {
    sbuf_t b = { 0 };
    if (argc < 2) return usage(s, io, argv[0]);
    for (int i = 1; i < argc; i++) { if (i > 1) sb_put(&b, " ", 1); sb_puts(&b, argv[i]); }
    ex_t e = { sbs(&b), false, false, 0 };
    i64 v = ex_cmp(&e);
    ex_ws(&e);
    bool bad = e.bad || *e.p; bool div0 = e.div0;
    sb_free(&b);
    if (div0) { eprint(s, io, "expr: division by zero\n"); return 2; }
    if (bad) { eprint(s, io, "expr: this is not arithmetic it can do (type help expr)\n"); return 2; }
    sb_printf(io->out, "%ld\n", (long)v);
    return v ? 0 : 1;
}
static int c_cmp(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, st = 0; sbuf_t a = { 0 }, b = { 0 };
    if (opts(s, io, argc, argv, "s", "", &o, val, &first)) return 2;
    if (argc - first != 2) return usage(s, io, argv[0]);
    if (slurp(s, io, "cmp", argv[first], &a) + slurp(s, io, "cmp", argv[first + 1], &b)) { sb_free(&a); sb_free(&b); return 2; }
    const char *pa = sbs(&a), *pb = sbs(&b); u32 n = MIN(a.len, b.len), line = 1, i = 0;
    for (; i < n && pa[i] == pb[i]; i++) if (pa[i] == '\n') line++;
    if (i < n) { st = 1; if (!(o & O('s'))) sb_printf(io->out, "%s %s differ: char %u, line %u\n", argv[first], argv[first + 1], i + 1, line); }
    else if (a.len != b.len) { st = 1; if (!(o & O('s'))) eprint(s, io, "cmp: %s ends first\n", argv[first + (a.len < b.len ? 0 : 1)]); }
    sb_free(&a); sb_free(&b);
    return st;
}
static void diff_rng(sbuf_t *o, int first, int count) {          /* lines first.. (from 1); for none, the line they follow */
    if (count <= 0) sb_printf(o, "%d", first - 1);
    else if (count == 1) sb_printf(o, "%d", first);
    else sb_printf(o, "%d,%d", first, first + count - 1);
}
static int c_diff(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, st = 0; sbuf_t a = { 0 }, b = { 0 }; sv_t la = { 0 }, lb = { 0 }; u16 *L = NULL;
    if (opts(s, io, argc, argv, "q", "", &o, val, &first)) return 2;
    if (argc - first != 2) return usage(s, io, argv[0]);
    if (slurp(s, io, "diff", argv[first], &a) + slurp(s, io, "diff", argv[first + 1], &b)) { sb_free(&a); sb_free(&b); return 2; }
    bool same = a.len == b.len && !memcmp(sbs(&a), sbs(&b), a.len);
    if (same || (o & O('q'))) {
        if (!same) sb_printf(io->out, "Files %s and %s differ\n", argv[first], argv[first + 1]);
        sb_free(&a); sb_free(&b);
        return same ? 0 : 1;
    }
    to_lines(&a, &la); to_lines(&b, &lb);
    int pre = 0, n = la.n, m = lb.n;
    while (pre < n && pre < m && !strcmp(la.v[pre], lb.v[pre])) pre++;
    while (n > pre && m > pre && !strcmp(la.v[n - 1], lb.v[m - 1])) { n--; m--; }
    n -= pre; m -= pre;
    char **A = la.v + pre, **B = lb.v + pre; size_t W = (size_t)m + 1;
    if (n > 60000 || m > 60000 || ((u64)n + 1) * W > (8u << 20) || !(L = kmalloc_try(((size_t)n + 1) * W * sizeof *L))) {
        eprint(s, io, "diff: the files differ in too many lines to compare\n"); st = 2; goto out;
    }
    for (int j = 0; j <= m; j++) L[(size_t)n * W + (size_t)j] = 0;
    for (int i = n - 1; i >= 0; i--) {
        u16 *r = L + (size_t)i * W, *r1 = r + W;
        r[m] = 0;
        for (int j = m - 1; j >= 0; j--) r[j] = !strcmp(A[i], B[j]) ? (u16)(r1[j + 1] + 1) : MAX(r1[j], r[j + 1]);
    }
    for (int i = 0, j = 0; i < n || j < m; ) {
        if (i < n && j < m && !strcmp(A[i], B[j])) { i++; j++; continue; }
        int i0 = i, j0 = j;
        while ((i < n || j < m) && !(i < n && j < m && !strcmp(A[i], B[j]))) {
            if (j >= m || (i < n && L[(size_t)(i + 1) * W + (size_t)j] >= L[(size_t)i * W + (size_t)j + 1])) i++; else j++;
        }
        st = 1;
        diff_rng(io->out, pre + i0 + 1, i - i0);
        sb_put(io->out, i > i0 && j > j0 ? "c" : i > i0 ? "d" : "a", 1);
        diff_rng(io->out, pre + j0 + 1, j - j0);
        sb_put(io->out, "\n", 1);
        for (int k = i0; k < i; k++) { sb_puts(io->out, "< "); sb_puts(io->out, A[k]); sb_put(io->out, "\n", 1); }
        if (i > i0 && j > j0) sb_puts(io->out, "---\n");
        for (int k = j0; k < j; k++) { sb_puts(io->out, "> "); sb_puts(io->out, B[k]); sb_put(io->out, "\n", 1); }
    }
out:
    kfree(L); kfree(la.v); kfree(lb.v); sb_free(&a); sb_free(&b);
    return st;
}

/* ---- checksums ---- */
#define ROL32(x, n) (((x) << (n)) | ((x) >> (32 - (n))))
#define ROR32(x, n) (((x) >> (n)) | ((x) << (32 - (n))))
static u64 md_blocks(u64 n) { return (n + 9 + 63) / 64; }
static void md_block(const u8 *d, u64 n, u64 b, u8 *blk, bool be) {      /* block b of the padded message */
    for (int k = 0; k < 64; k++) { u64 p = b * 64 + (u64)k; blk[k] = p < n ? d[p] : p == n ? 0x80 : 0; }
    if (b + 1 == md_blocks(n)) for (int k = 0; k < 8; k++) blk[56 + k] = (u8)((n * 8) >> (be ? 56 - 8 * k : 8 * k));
}
static const u32 MD5_K[64] = {
    0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
    0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
    0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
    0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
    0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
    0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
    0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
    0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
};
static const u32 SHA_K[64] = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};
static void md5(sh_t *s, const u8 *d, u64 n, u8 *out) {
    static const u8 R[16] = { 7, 12, 17, 22, 5, 9, 14, 20, 4, 11, 16, 23, 6, 10, 15, 21 };
    u32 h[4] = { 0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476 }; u8 blk[64];
    for (u64 bi = 0; bi < md_blocks(n); bi++) {
        if (!(bi & 255) && interrupted(s)) return;
        u32 w[16], a = h[0], b = h[1], c = h[2], e = h[3];
        md_block(d, n, bi, blk, false);
        for (int i = 0; i < 16; i++) w[i] = (u32)blk[4 * i] | (u32)blk[4 * i + 1] << 8 | (u32)blk[4 * i + 2] << 16 | (u32)blk[4 * i + 3] << 24;
        for (int i = 0; i < 64; i++) {
            u32 f; int g;
            if (i < 16) { f = (b & c) | (~b & e); g = i; }
            else if (i < 32) { f = (e & b) | (~e & c); g = (5 * i + 1) % 16; }
            else if (i < 48) { f = b ^ c ^ e; g = (3 * i + 5) % 16; }
            else { f = c ^ (b | ~e); g = (7 * i) % 16; }
            f += a + MD5_K[i] + w[g]; a = e; e = c; c = b; b += ROL32(f, R[i / 16 * 4 + i % 4]);
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += e;
    }
    for (int i = 0; i < 16; i++) out[i] = (u8)(h[i / 4] >> (8 * (i % 4)));
}
static void sha256(sh_t *s, const u8 *d, u64 n, u8 *out) {
    u32 h[8] = { 0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19 }; u8 blk[64];
    for (u64 bi = 0; bi < md_blocks(n); bi++) {
        if (!(bi & 255) && interrupted(s)) return;
        u32 w[64], v[8];
        md_block(d, n, bi, blk, true);
        for (int i = 0; i < 16; i++) w[i] = (u32)blk[4 * i] << 24 | (u32)blk[4 * i + 1] << 16 | (u32)blk[4 * i + 2] << 8 | (u32)blk[4 * i + 3];
        for (int i = 16; i < 64; i++) {
            u32 s0 = ROR32(w[i - 15], 7) ^ ROR32(w[i - 15], 18) ^ (w[i - 15] >> 3), s1 = ROR32(w[i - 2], 17) ^ ROR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        memcpy(v, h, sizeof v);
        for (int i = 0; i < 64; i++) {
            u32 s1 = ROR32(v[4], 6) ^ ROR32(v[4], 11) ^ ROR32(v[4], 25), ch = (v[4] & v[5]) ^ (~v[4] & v[6]);
            u32 t1 = v[7] + s1 + ch + SHA_K[i] + w[i];
            u32 s0 = ROR32(v[0], 2) ^ ROR32(v[0], 13) ^ ROR32(v[0], 22), mj = (v[0] & v[1]) ^ (v[0] & v[2]) ^ (v[1] & v[2]);
            u32 t2 = s0 + mj;
            v[7] = v[6]; v[6] = v[5]; v[5] = v[4]; v[4] = v[3] + t1; v[3] = v[2]; v[2] = v[1]; v[1] = v[0]; v[0] = t1 + t2;
        }
        for (int i = 0; i < 8; i++) h[i] += v[i];
    }
    for (int i = 0; i < 32; i++) out[i] = (u8)(h[i / 4] >> (24 - 8 * (i % 4)));
}
static u32 crc_step(u32 c, u8 byte) {
    c ^= (u32)byte << 24;
    for (int k = 0; k < 8; k++) c = c & 0x80000000u ? (c << 1) ^ 0x04C11DB7u : c << 1;
    return c;
}
static u32 posix_crc(sh_t *s, const u8 *d, u32 n) {
    u32 c = 0;
    for (u32 i = 0; i < n; i++) {
        if (!(i & 16383) && interrupted(s)) return 0;
        c = crc_step(c, d[i]);
    }
    for (u32 l = n; l; l >>= 8) c = crc_step(c, (u8)l);
    return ~c;
}
static void sum_put(sh_t *s, sh_io_t *io, char kind, const char *d, u32 n, const char *name) {
    u8 h[32]; int len = kind == 'm' ? 16 : 32;
    if (kind == 'c') {
        u32 sum = posix_crc(s, (const u8 *)d, n);
        if (s->cancelled) return;
        sb_printf(io->out, "%u %u", sum, n);
        if (name) { sb_put(io->out, " ", 1); sb_puts(io->out, name); }
        sb_put(io->out, "\n", 1);
        return;
    }
    if (kind == 'm') md5(s, (const u8 *)d, n, h); else sha256(s, (const u8 *)d, n, h);
    if (s->cancelled) return;
    for (int i = 0; i < len; i++) sb_printf(io->out, "%02x", h[i]);
    sb_puts(io->out, "  "); sb_puts(io->out, name ? name : "-"); sb_put(io->out, "\n", 1);
}
static int c_sum(sh_t *s, int argc, char **argv, sh_io_t *io) {        /* md5sum, sha256sum, cksum */
    int bad = 0;
    if (argc < 2) {
        if (!io->has_in) { eprint(s, io, "%s: nothing to read: name a file, or send it text with a pipe (|) or <\n", argv[0]); return 2; }
        sum_put(s, io, argv[0][0], io->in, io->inlen, NULL);
        return 0;
    }
    for (int i = 1; i < argc; i++) {
        u32 n; char *d = read_file(s, io, argv[0], argv[i], &n);
        if (!d) { bad++; continue; }
        sum_put(s, io, argv[0][0], d, n, argv[i]); kfree(d);
        if (s->cancelled) return 130;
    }
    return bad ? 1 : 0;
}
static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static int c_base64(sh_t *s, int argc, char **argv, sh_io_t *io) {
    u64 o; char *val[62] = { 0 }; int first, st = 0; sbuf_t b = { 0 };
    if (opts(s, io, argc, argv, "d", "", &o, val, &first)) return 2;
    int bad = input(s, io, argv[0], argc, argv, first, &b);
    if (bad < 0) return 2;
    const u8 *d = (const u8 *)sbs(&b); u32 n = b.len;
    if (o & O('d')) {
        u32 acc = 0; int bits = 0;
        for (u32 i = 0; i < n; i++) {
            if (!(i & 8191) && interrupted(s)) break;
            u8 c = d[i]; const char *q;
            if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
            if (c == '=') break;
            if (!c || !(q = strchr(B64, c))) { eprint(s, io, "base64: this is not base64 text\n"); st = 1; break; }
            acc = acc << 6 | (u32)(q - B64); bits += 6;
            if (bits >= 8) { bits -= 8; char ch = (char)(acc >> bits); sb_put(io->out, &ch, 1); }
        }
    } else {
        u32 g = 0;
        for (u32 i = 0; i < n; i += 3) {
            if (!(i & 4095) && interrupted(s)) break;
            u32 v = (u32)d[i] << 16 | (i + 1 < n ? (u32)d[i + 1] << 8 : 0) | (i + 2 < n ? d[i + 2] : 0);
            char q[4] = { B64[v >> 18], B64[v >> 12 & 63], i + 1 < n ? B64[v >> 6 & 63] : '=', i + 2 < n ? B64[v & 63] : '=' };
            sb_put(io->out, q, 4);
            if (++g % 19 == 0) sb_put(io->out, "\n", 1);
        }
        if (g % 19) sb_put(io->out, "\n", 1);
    }
    sb_free(&b);
    return st ? st : bad ? 1 : 0;
}

/* ---- small ones ---- */
static int cal_dow(int y, int m, int d) {                         /* 0 is Sunday */
    static const u8 t[12] = { 0, 3, 2, 5, 0, 3, 5, 1, 4, 6, 2, 4 };
    if (m < 3) y--;
    return (y + y / 4 - y / 100 + y / 400 + t[m - 1] + d) % 7;
}
static int cal_days(int y, int m) {
    static const u8 n[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    return m == 2 && y % 4 == 0 && (y % 100 || y % 400 == 0) ? 29 : n[m - 1];
}
static void cal_month(sh_io_t *io, int y, int m, int today) {
    static const char *const nm[12] = { "January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December" };
    char t[32]; int n = ksnprintf(t, sizeof t, "%s %d", nm[m - 1], y), col = (cal_dow(y, m, 1) + 6) % 7, md = cal_days(y, m);
    sb_printf(io->out, "%*s%s\nMo Tu We Th Fr Sa Su\n", (20 - n) / 2, "", t);
    for (int i = 0; i < col; i++) sb_puts(io->out, "   ");
    for (int d = 1; d <= md; d++) {
        ksnprintf(t, sizeof t, "%2d", d);
        if (d == today) put_hi(io, t, C_HI); else sb_puts(io->out, t);
        if (++col == 7 || d == md) { sb_put(io->out, "\n", 1); col = 0; } else sb_put(io->out, " ", 1);
    }
}
static int c_cal(sh_t *s, int argc, char **argv, sh_io_t *io) {
    struct datetime now; epoch_to_date(clock_epoch(), &now);
    int y = now.year, m = now.mon;
    for (int i = 1; i < argc; i++) if (!is_int(argv[i]) || strlen(argv[i]) > 4) return usage(s, io, argv[0]);
    if (argc > 3) return usage(s, io, argv[0]);
    if (argc == 3) m = (int)atol(argv[1]);
    if (argc >= 2) y = (int)atol(argv[argc - 1]);
    if (m < 1 || m > 12 || y < 1 || y > 9999) return usage(s, io, argv[0]);
    if (argc == 2) { for (m = 1; m <= 12; m++) { if (m > 1) sb_put(io->out, "\n", 1); cal_month(io, y, m, y == now.year && m == now.mon ? now.day : 0); } return 0; }
    cal_month(io, y, m, y == now.year && m == now.mon ? now.day : 0);
    return 0;
}
static int c_whoami(sh_t *s, int argc, char **argv, sh_io_t *io) { sb_puts(io->out, s->user); sb_put(io->out, "\n", 1); return 0; }
static int c_hostname(sh_t *s, int argc, char **argv, sh_io_t *io) { sb_puts(io->out, s->host); sb_put(io->out, "\n", 1); return 0; }
static int c_printenv(sh_t *s, int argc, char **argv, sh_io_t *io) {
    int st = 0;
    if (argc < 2) return c_env(s, argc, argv, io);
    for (int i = 1; i < argc; i++) {
        const char *v = sh_var(s, argv[i]);
        if (!v) { st = 1; continue; }
        sb_puts(io->out, v); sb_put(io->out, "\n", 1);
    }
    return st;
}
static int c_factor(sh_t *s, int argc, char **argv, sh_io_t *io) {
    int st = 0;
    if (argc < 2) return usage(s, io, argv[0]);
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i]; u64 v = 0;
        if (!is_int(a) || *a == '-' || *a == '+' || strlen(a) > 12 || !(v = (u64)atol(a))) { eprint(s, io, "factor: %s is not a whole number from 1 to 999999999999\n", a); st = 1; continue; }
        sb_printf(io->out, "%lu:", (unsigned long)v);
        for (u64 p = 2; p * p <= v; p += p == 2 ? 1 : 2) {
            if ((p & 8191) == 1 && interrupted(s)) return 130;
            while (v % p == 0) { sb_printf(io->out, " %lu", (unsigned long)p); v /= p; }
        }
        if (v > 1) sb_printf(io->out, " %lu", (unsigned long)v);
        sb_put(io->out, "\n", 1);
    }
    return st;
}
static const char *file_kind(const u8 *d, u32 n) {
    if (!n) return "empty";
    if (n >= 2 && d[0] == 'B' && d[1] == 'M') return "BMP image";
    if (n >= 4 && !memcmp(d, "\x89PNG", 4)) return "PNG image";
    if (n >= 4 && !memcmp(d, "\x7f" "ELF", 4)) return "ELF program";
    if (n >= 2 && d[0] == '#' && d[1] == '!') return "script";
    for (u32 i = 0; i < MIN(n, 1024u); i++) if (d[i] < 32 && d[i] != '\n' && d[i] != '\t' && d[i] != '\r' && d[i] != 27) return "data";
    return "text";
}
static int c_file(sh_t *s, int argc, char **argv, sh_io_t *io) {
    int st = 0; char p[PATHN]; ffs_stat_t f;
    if (argc < 2) return usage(s, io, argv[0]);
    for (int i = 1; i < argc; i++) {
        absp(s, argv[i], p);
        int r = vfs_stat(p, &f); const char *kind = "folder"; char *d = NULL; u32 n = 0;
        if (!r && f.type != FFS_T_DIR) { d = vfs_read_all(p, &n); if (d) kind = file_kind((const u8 *)d, n); else r = FFS_EIO; }
        if (r) { st = ferr(s, io, "file", argv[i], r); continue; }
        sb_puts(io->out, argv[i]); sb_puts(io->out, ": "); sb_puts(io->out, kind); sb_put(io->out, "\n", 1);
        kfree(d);
    }
    return st;
}

static const sh_cmd_t cmds[] = {
    { "base64", "base64 [-d] [FILE...]", "Turn bytes into base64 text; -d turns it back.", c_base64 },
    { "basename", "basename NAME [SUFFIX]", "Print the last part of a path, without SUFFIX if it ends with it.", c_basename },
    { "cal", "cal [[MONTH] YEAR]", "Show a calendar: this month, a whole year, or one month of a year.", c_cal },
    { "cat", "cat [-n] [FILE...]", "Print files (or the input) one after another; -n numbers the lines.", c_cat },
    { "cd", "cd [FOLDER | -]", "Go to a folder: the home folder when none is given, the previous one with -.", c_cd },
    { "cksum", "cksum [FILE...]", "Print the CRC checksum and size of each file.", c_sum },
    { "clear", "clear", "Empty the terminal window (Ctrl+L does it too).", c_clear },
    { "cmp", "cmp [-s] FILE1 FILE2", "Tell where two files first differ; -s says nothing and only sets the status.", c_cmp },
    { "comm", "comm [-1] [-2] [-3] FILE1 FILE2", "Compare two sorted files: lines only in the first, only in the second, and in both, in three columns. -1 -2 -3 leave a column out.", c_comm },
    { "cp", "cp [-r] FROM... TO", "Copy files; -r copies folders with everything in them. TO can be a folder.", c_cp },
    { "cut", "cut -f LIST [-d C] | -c LIST [FILE...]", "Print some fields (split at C, a tab when not given) or characters of each line. LIST is like 1,3-5,7-.", c_cut },
    { "df", "df [-h]", "Show how full each mounted volume is; -h in K, M and G.", c_df },
    { "diff", "diff [-q] FILE1 FILE2", "Show the lines that differ between two files (< from the first, > from the second); -q only says whether they differ.", c_diff },
    { "dirname", "dirname NAME", "Print a path without its last part.", c_dirname },
    { "du", "du [-s] [-h] [PATH...]", "Show how much each folder holds; -s only the total, -h in K, M and G.", c_du },
    { "echo", "echo [-n] [-e] [TEXT...]", "Print the words given; -n without a line end, -e turns \\n \\t \\e into characters.", c_echo },
    { "env", "env", "List the variables.", c_env },
    { "exit", "exit [STATUS]", "Close the terminal (Ctrl+D on an empty line does it too). In a script, end the script.", c_exit },
    { "expand", "expand [FILE...]", "Turn tabs into spaces.", c_expand },
    { "export", "export NAME=VALUE...", "Set variables (NAME=VALUE on its own does the same).", c_export },
    { "expr", "expr EXPRESSION", "Work out whole-number arithmetic: + - * / % ( ) and = != < <= > >=. Put ' ' around * < > ( ).", c_expr },
    { "factor", "factor NUMBER...", "Print the prime factors of each number.", c_factor },
    { "false", "false", "Do nothing, unsuccessfully (status 1).", c_false },
    { "file", "file PATH...", "Tell what kind of thing each path is.", c_file },
    { "find", "find [PATH...] [-name PATTERN] [-iname PATTERN] [-type f|d] [-maxdepth N]", "List files and folders below PATH that match.", c_find },
    { "fold", "fold [-w N] [FILE...]", "Break lines longer than N characters (80 when not given).", c_fold },
    { "grep", "grep [-i] [-v] [-n] [-c] [-l] [-r] PATTERN [FILE...]", "Print the lines that match: -i any case, -v those that do not, -n with numbers, -c count, -l file names, -r in folders. PATTERN knows . [] * + ? ^ $.", c_grep },
    { "head", "head [-n N] [FILE...]", "Print the first N lines (10 when not given).", c_headtail },
    { "help", "help [COMMAND]", "List the commands, or tell more about one.", c_help },
    { "hexdump", "hexdump [FILE...]", "Show bytes in hexadecimal, 16 to a line.", c_hexdump },
    { "history", "history [-c]", "List the commands typed before; -c forgets them.", c_history },
    { "hostname", "hostname", "Print the name of this computer.", c_hostname },
    { "ls", "ls [-l] [-a] [-h] [-1] [-d] [PATH...]", "List a folder: -l with size and date, -a with hidden names, -h sizes in K and M, -1 one per line, -d the folder itself.", c_ls },
    { "md5sum", "md5sum [FILE...]", "Print the MD5 checksum of each file.", c_sum },
    { "mkdir", "mkdir [-p] FOLDER...", "Make folders; -p makes the ones above as well and is quiet when they exist.", c_mkdir },
    { "mv", "mv FROM... TO", "Move or rename files and folders. TO can be a folder.", c_mv },
    { "nl", "nl [FILE...]", "Number the lines that are not empty.", c_nl },
    { "paste", "paste [-d C] FILE...", "Join the lines of several files side by side, with a tab (or C) between them.", c_paste },
    { "printenv", "printenv [NAME...]", "Print the value of variables, or all of them.", c_printenv },
    { "printf", "printf FORMAT [ARG...]", "Print ARGs laid out by FORMAT: %s %d %u %x %X %c %%, widths as in %5d or %-8s, and \\n \\t \\e.", c_printf },
    { "pwd", "pwd", "Print the folder you are in.", c_pwd },
    { "realpath", "realpath PATH...", "Print the full path.", c_realpath },
    { "rev", "rev [FILE...]", "Print each line backwards.", c_rev },
    { "rm", "rm [-r] [-f] PATH...", "Remove files; -r removes folders with everything in them, -f is quiet about names that do not exist.", c_rm },
    { "rmdir", "rmdir FOLDER...", "Remove empty folders.", c_rmdir },
    { "seq", "seq [FIRST [STEP]] LAST", "Print numbers from FIRST (1) to LAST.", c_seq },
    { "sh", "sh FILE | sh -c COMMANDS", "Run the commands in a file, one line at a time, or a line given as text.", c_sh },
    { "sha256sum", "sha256sum [FILE...]", "Print the SHA-256 checksum of each file.", c_sum },
    { "sort", "sort [-r] [-n] [-u] [-f] [FILE...]", "Print lines in order: -r backwards, -n by number, -u once each, -f ignoring case.", c_sort },
    { "source", "source FILE", "Run the commands in a file, as sh FILE does.", c_sh },
    { "stat", "stat PATH...", "Show the type, size, inode and date of a file or folder.", c_stat },
    { "strings", "strings [-n N] [FILE...]", "Print the runs of N or more readable characters (4 when not given) found in files.", c_strings },
    { "tac", "tac [FILE...]", "Print lines last to first.", c_tac },
    { "tail", "tail [-n N] [FILE...]", "Print the last N lines (10 when not given).", c_headtail },
    { "tee", "tee [-a] FILE...", "Write the input to files and print it too; -a adds to the files.", c_tee },
    { "test", "test EXPRESSION", "Succeed when it holds: -e -f -d -s FILE, -z -n TEXT, A = B, A != B, numbers with -eq -ne -lt -le -gt -ge, ! in front. [ EXPRESSION ] is the same.", c_test },
    { "[", "[ EXPRESSION ]", "The same as test.", c_test },
    { "touch", "touch FILE...", "Make empty files, or mark existing ones as changed now.", c_touch },
    { "tr", "tr [-d] SET1 [SET2]", "Replace the characters of SET1 by those of SET2, or delete them with -d. Sets know ranges like a-z.", c_tr },
    { "tree", "tree [-a] [FOLDER]", "Show a folder and everything below it as a tree.", c_tree },
    { "true", "true", "Do nothing, successfully.", c_true },
    { "type", "type NAME...", "Tell whether NAME is a command.", c_type },
    { "uniq", "uniq [-c] [-d] [-i] [FILE...]", "Print lines without the repeats that follow them: -c with counts, -d only repeated ones, -i ignoring case.", c_uniq },
    { "unset", "unset NAME...", "Remove variables.", c_unset },
    { "wc", "wc [-l] [-w] [-c] [FILE...]", "Count lines, words and bytes.", c_wc },
    { "which", "which NAME...", "The same as type.", c_type },
    { "whoami", "whoami", "Print your user name.", c_whoami },
    { "xargs", "xargs [COMMAND [ARG...]]", "Run COMMAND with the words of the input added to its arguments (echo when none is given).", c_xargs },
};
static const sh_cmd_t *find_cmd(sh_t *s, const char *name) {
    for (int i = 0; i < ARRAY_LEN(cmds); i++) if (!strcmp(cmds[i].name, name)) return &cmds[i];
    for (int i = 0; i < s->nextra; i++) if (!strcmp(s->extra[i].name, name)) return &s->extra[i];
    return NULL;
}
static int cmd_cmp(const void *a, const void *b, int fl) { return strcmp(((const sh_cmd_t *)a)->name, ((const sh_cmd_t *)b)->name); }
/* Text whose words are one space apart, ended with a newline. col columns of its first line are already used; when width is not 0,
   a word that does not fit in width columns starts a new line, indent columns in. */
static void put_wrapped(sbuf_t *o, const char *t, int n, int width, int indent, int col) {
    bool first = true;
    if (width < indent + 16) indent = 0;
    for (int i = 0; i < n; ) {
        int j = i;
        while (j < n && t[j] != ' ') j++;
        int wl = sh_u8width(t + i, j - i);
        if (!first && width && col + 1 + wl > width) { sb_put(o, "\n", 1); for (int k = 0; k < indent; k++) sb_put(o, " ", 1); col = indent; }
        else if (!first) { sb_put(o, " ", 1); col++; }
        sb_put(o, t + i, j - i); col += wl; first = false;
        while (j < n && t[j] == ' ') j++;
        i = j;
    }
    sb_put(o, "\n", 1);
}
static int c_help(sh_t *s, int argc, char **argv, sh_io_t *io) {
    if (argc > 1) {
        const sh_cmd_t *c = find_cmd(s, argv[1]);
        if (!c) { eprint(s, io, "help: there is no command %s\n", argv[1]); return 1; }
        sb_puts(io->out, "usage: "); sb_puts(io->out, c->usage); sb_put(io->out, "\n", 1); sb_puts(io->out, c->help); sb_put(io->out, "\n", 1);
        return 0;
    }
    bool tty = io->out == &s->term;
    sv_t names = { 0 };
    for (int i = 0; i < ARRAY_LEN(cmds); i++) sv_push(&names, (char *)&cmds[i]);
    for (int i = 0; i < s->nextra; i++) sv_push(&names, (char *)&s->extra[i]);
    msort((void **)names.v, names.n, cmd_cmp, 0);
    static const char head[] = "Commands (help NAME tells more about one):";
    put_wrapped(io->out, head, (int)sizeof head - 1, tty ? s->cols : 0, 0, 0);
    for (int i = 0; i < names.n; i++) {
        const sh_cmd_t *c = (const sh_cmd_t *)names.v[i]; const char *h = c->help, *dot = strstr(h, ". ");
        sb_printf(io->out, "  %-9s ", c->name);
        put_wrapped(io->out, h, dot ? (int)(dot - h) + 1 : (int)strlen(h), tty ? s->cols : 0, 12, 3 + MAX((int)strlen(c->name), 9));   /* piped, a command stays on one line */
    }
    kfree(names.v);
    static const char more[] = "A line can hold several commands: a | b (b reads what a prints), a && b (b only if a worked), a || b (b only if it failed), "
        "a ; b (one after the other). > FILE writes what a command prints to FILE, >> FILE adds it, < FILE reads it, 2> FILE writes the errors, "
        "2>&1 sends them with the rest. * ? and [a-z] match file names; 'quotes' and \\ keep characters as they are; $NAME is a variable and "
        "$? the status of the last command. Tab completes names, Up and Down go through the history.";
    sb_put(io->out, "\n", 1);
    put_wrapped(io->out, more, (int)sizeof more - 1, tty ? s->cols : 80, 0, 0);
    return 0;
}

/* ---- history, completion, setup ---- */
static bool hist_mem(sh_t *s, const char *line, size_t n) {       /* false: empty, or the same as the line before */
    if (!n || (s->nhist && strlen(s->hist[s->nhist - 1]) == n && !strncmp(s->hist[s->nhist - 1], line, n))) return false;
    if (s->nhist == SH_HIST) { kfree(s->hist[0]); memmove(s->hist, s->hist + 1, sizeof(char *) * (SH_HIST - 1)); s->nhist--; }
    s->hist[s->nhist++] = sdupn(line, n);
    return true;
}
static void hist_path(sh_t *s, char *p) { join(p, PATHN, s->home, ".history"); }
void sh_hist_add(sh_t *s, const char *line) {
    const char *q = line; char p[PATHN];
    while (*q == ' ' || *q == '\t') q++;
    if (!*q) return;
    if (!hist_mem(s, line, strlen(line))) return;
    char *t = kmalloc(strlen(line) + 2); strcpy(t, line); strlcat(t, "\n", strlen(line) + 2);
    hist_path(s, p); vfs_append(p, t, (u32)strlen(t)); kfree(t);
}
void sh_hist_load(sh_t *s) {
    char p[PATHN]; u32 n; hist_path(s, p);
    char *d = vfs_read_all(p, &n);
    if (!d) return;
    lines_t it = { d, n, 0 }; const char *l; u32 ll; int lines = 0;
    while (ln_next(&it, &l, &ll)) { hist_mem(s, l, ll); lines++; }
    kfree(d);
    if (lines > 2 * SH_HIST) {                                 /* keep the file from growing without end */
        sbuf_t b = { 0 };
        for (int i = 0; i < s->nhist; i++) { sb_puts(&b, s->hist[i]); sb_put(&b, "\n", 1); }
        vfs_write_all(p, sbs(&b), b.len); sb_free(&b);
    }
}
void sh_tilde(sh_t *s, char *out, size_t cap) {
    size_t l = strlen(s->home);
    if (!strncmp(s->cwd, s->home, l) && (!s->cwd[l] || s->cwd[l] == '/')) ksnprintf(out, cap, "~%s", s->cwd + l);
    else strlcpy(out, s->cwd, cap);
}
int sh_complete(sh_t *s, const char *line, int cur, char *ins, int cap, sbuf_t *list) {
    int ws = 0; char q = 0, word[PATHN], dir[PATHN], abs[PATHN]; int wn = 0; sv_t cand = { 0 };
    ins[0] = 0;
    for (int i = 0; i < cur; i++) {
        char c = line[i];
        if (q) { if (c == q) q = 0; else if (c == '\\' && q == '"' && i + 1 < cur) i++; continue; }
        if (c == '\\') { i++; continue; }
        if (c == '\'' || c == '"') { q = c; continue; }
        if (strchr(" \t|&;<>", c)) ws = i + 1;
    }
    int j = ws - 1;
    while (j >= 0 && (line[j] == ' ' || line[j] == '\t')) j--;
    bool cmdpos = j < 0 || strchr("|&;", line[j]);
    for (int i = ws; i < cur && wn < PATHN - 1; i++) {
        char c = line[i];
        if (c == '\'' || c == '"') continue;
        if (c == '\\' && i + 1 < cur) c = line[++i];
        word[wn++] = c;
    }
    word[wn] = 0;
    const char *base = word;
    if (!strcmp(word, "~")) { strlcpy(ins, "/", (size_t)cap); return 1; }
    if (cmdpos && !strchr(word, '/')) {
        for (int i = 0; i < ARRAY_LEN(cmds); i++) if (!strncmp(cmds[i].name, word, (size_t)wn)) sv_push(&cand, sdup(cmds[i].name));
        for (int i = 0; i < s->nextra; i++) if (!strncmp(s->extra[i].name, word, (size_t)wn)) sv_push(&cand, sdup(s->extra[i].name));
    } else {
        const char *sl = strrchr(word, '/');
        if (sl) { memcpy(dir, word, (size_t)(sl - word + 1)); dir[sl - word + 1] = 0; base = sl + 1; } else dir[0] = 0;
        if (dir[0] == '~' && dir[1] == '/') { char t[PATHN]; ksnprintf(t, sizeof t, "%s%s", s->home, dir + 1); absp(s, t, abs); }
        else absp(s, dir[0] ? dir : ".", abs);
        u32 c = 0; struct ffs_dirent de; size_t bl = strlen(base); char p[PATHN]; ffs_stat_t st;
        while (vfs_readdir(abs, &c, &de) == 1 && cand.n < 2000) {
            if ((de.name[0] == '.' && base[0] != '.') || strncmp(de.name, base, bl)) continue;
            join(p, sizeof p, abs, de.name);
            bool d = !vfs_stat(p, &st) && st.type == FFS_T_DIR;
            char n[PATHN]; ksnprintf(n, sizeof n, "%s%s", de.name, d ? "/" : "");
            sv_push(&cand, sdup(n));
        }
    }
    int n = cand.n; size_t bl = strlen(base);
    if (!n) return 0;
    msort((void **)cand.v, n, str_cmp, 0);
    size_t lcp = strlen(cand.v[0]);
    for (int i = 1; i < n; i++) { size_t k = 0; while (k < lcp && cand.v[i][k] == cand.v[0][k]) k++; lcp = k; }
    while (lcp > bl && ((u8)cand.v[0][lcp] & 0xC0) == 0x80) lcp--;       /* never stop inside a character */
    int an = 0;
    for (size_t k = bl; k < lcp && an < cap - 3; k++) {
        char c = cand.v[0][k];
        if (!q && strchr(" '\"\\|&;<>()$*?[#", c)) ins[an++] = '\\';
        ins[an++] = c;
    }
    if (n == 1 && cand.v[0][strlen(cand.v[0]) - 1] != '/' && an < cap - 2) { if (q) ins[an++] = q; ins[an++] = ' '; }
    ins[an] = 0;
    if (n > 1 && lcp == bl && list) for (int i = 0; i < n; i++) { sb_puts(list, cand.v[i]); sb_put(list, "\n", 1); }
    sv_free(&cand);
    return n;
}
void sh_init(sh_t *s, const char *cwd) {
    ffs_stat_t st; char p[PATHN];
    memset(s, 0, sizeof *s);
    strlcpy(s->home, "/home", sizeof s->home); strlcpy(s->user, "user", sizeof s->user); strlcpy(s->host, "kamenos", sizeof s->host);
    s->cols = 80;
    if (cwd && *cwd) { vfs_norm(p, sizeof p, "/", cwd); if (!vfs_stat(p, &st) && st.type == FFS_T_DIR) strlcpy(s->cwd, p, sizeof s->cwd); }
    if (!s->cwd[0]) strlcpy(s->cwd, vfs_stat(s->home, &st) ? "/" : s->home, sizeof s->cwd);
    strlcpy(s->oldpwd, s->cwd, sizeof s->oldpwd);
}
void sh_free(sh_t *s) { for (int i = 0; i < s->nhist; i++) kfree(s->hist[i]); s->nhist = 0; sb_free(&s->term); }
