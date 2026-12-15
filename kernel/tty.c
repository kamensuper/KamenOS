/* KamenOS - the text of a Terminal window (see tty.h) */
#include "tty.h"

#define DROP 256                                 /* lines are forgotten this many at a time, so that a long print does not move the whole list for each line */
static void line_room(tline_t *l, int more) {
    if (l->n + more <= l->cap) return;
    int cap = MAX(l->cap * 2, 32);
    while (cap < l->n + more) cap *= 2;
    l->c = krealloc(l->c, sizeof(u32) * (size_t)cap); l->cap = cap;
}
static tline_t *last(tty_t *t) { return &t->l[t->n - 1]; }
static void newline(tty_t *t) {
    if (t->n == t->cap) { t->cap = MAX(t->cap * 2, 64); t->l = krealloc(t->l, sizeof(tline_t) * (size_t)t->cap); }
    t->l[t->n++] = (tline_t){ 0 };
    if (t->n < t->max + DROP) return;
    for (int i = 0; i < DROP; i++) kfree(t->l[i].c);
    memmove(t->l, t->l + DROP, sizeof(tline_t) * (size_t)(t->n - DROP));
    t->n -= DROP; t->dropped += DROP;
}
static void put(tty_t *t, int cp) {
    if (last(t)->n >= TTY_LINE_MAX) newline(t);
    tline_t *l = last(t);
    line_room(l, 1); l->c[l->n++] = (u32)cp | t->attr;
}
void tty_init(tty_t *t, int max_lines) { memset(t, 0, sizeof *t); t->max = MAX(max_lines, 1); newline(t); }
void tty_free(tty_t *t) { for (int i = 0; i < t->n; i++) kfree(t->l[i].c); kfree(t->l); kfree(t->tail); memset(t, 0, sizeof *t); }
void tty_clear(tty_t *t) {
    for (int i = 0; i < t->n; i++) kfree(t->l[i].c);
    t->dropped += t->n - 1; t->n = 0; t->ntail = 0; t->attr = 0; t->esc = 0; t->need = 0; t->cr = false;
    newline(t);
}
static void sgr(tty_t *t) {                      /* the colour sequence in seq: numbers separated by ; */
    const char *p = t->seq;
    for (;;) {
        int v = 0;
        while (*p >= '0' && *p <= '9') v = v * 10 + (*p++ - '0');
        if (v == 0) t->attr = 0;
        else if (v == 1) t->attr |= 1u << 26;
        else if (v == 22) t->attr &= ~(1u << 26);
        else if (v == 39) t->attr &= ~(31u << 21);
        else if ((v >= 30 && v <= 37) || (v >= 90 && v <= 97)) t->attr = (t->attr & ~(31u << 21)) | (u32)(v < 90 ? v - 29 : v - 81) << 21;
        if (*p != ';') return;
        p++;
    }
}
static void ch(tty_t *t, int cp) {
    if (t->esc == 1) { t->esc = cp == '[' ? 2 : 0; t->seqn = 0; return; }
    if (t->esc == 2) {
        if (cp >= 0x40 && cp <= 0x7E) { t->seq[t->seqn] = 0; t->esc = 0; if (cp == 'm') sgr(t); }
        else if (cp < 0x20 || cp > 0x7E) t->esc = 0;
        else if (t->seqn < (int)sizeof t->seq - 1) t->seq[t->seqn++] = (char)cp;
        return;
    }
    if (cp == 27) { t->esc = 1; return; }
    if (cp == '\n') { t->cr = false; newline(t); return; }
    if (cp == '\r') { t->cr = true; return; }
    if (t->cr) { last(t)->n = 0; t->cr = false; }
    if (cp == '\t') { do put(t, ' '); while (last(t)->n % 8); }
    else if (cp == 8) { if (last(t)->n) last(t)->n--; }
    else if (cp >= 32 && cp != 127) put(t, cp);
}
/* one byte of UTF-8; returns a character when the byte completes one, '?' for bytes that are not UTF-8, -1 when more are needed,
   and -2 when the byte cuts a character short: that one is shown as '?' and the byte is fed again */
static int feed(int *need, int *acc, u8 b) {
    if (*need) {
        if ((b & 0xC0) != 0x80) { *need = 0; return -2; }
        *acc = (*acc << 6) | (b & 63);
        if (--*need) return -1;
        return *acc > 0xFFFF ? '?' : *acc;       /* the fonts and utf8_enc end at U+FFFF */
    }
    if (b < 0x80) return b;
    if (b >= 0xF0 && b < 0xF8) { *need = 3; *acc = b & 7; }
    else if (b >= 0xE0 && b < 0xF0) { *need = 2; *acc = b & 15; }
    else if (b >= 0xC0 && b < 0xE0) { *need = 1; *acc = b & 31; }
    else return '?';
    return -1;
}
void tty_write(tty_t *t, const char *s, int n) {
    for (int i = 0; i < n; i++) {
        int cp = feed(&t->need, &t->cp, (u8)s[i]);
        if (cp == -2) { ch(t, '?'); cp = feed(&t->need, &t->cp, (u8)s[i]); }
        if (cp >= 0) ch(t, cp);
    }
}
void tty_tail(tty_t *t, const char *s, int n) {
    int need = 0, acc = 0;
    t->ntail = 0;
    if (2 * n > t->tailcap) { t->tailcap = MAX(2 * n, 128); t->tail = krealloc(t->tail, sizeof(u32) * (size_t)t->tailcap); }   /* a cut-short character and the byte after it make two cells from two bytes at most */
    for (int i = 0; i < n; i++) {
        int cp = feed(&need, &acc, (u8)s[i]);
        if (cp == -2) { t->tail[t->ntail++] = '?'; cp = feed(&need, &acc, (u8)s[i]); }
        if (cp >= 0) t->tail[t->ntail++] = (u32)(cp < 32 || cp == 127 ? ' ' : cp);
    }
}
int tty_len(const tty_t *t, int line) { return line < 0 || line >= t->n ? 0 : t->l[line].n + (line == t->n - 1 ? t->ntail : 0); }
u32 tty_cell(const tty_t *t, int line, int k) {
    if (line < 0 || line >= t->n || k < 0) return ' ';
    const tline_t *l = &t->l[line];
    return k < l->n ? l->c[k] : line == t->n - 1 && k - l->n < t->ntail ? t->tail[k - l->n] : ' ';
}
static int rows_of(const tty_t *t, int cols, int line) {
    int n = tty_len(t, line);
    return line == t->n - 1 ? n / cols + 1 : MAX((n + cols - 1) / cols, 1);
}
int tty_rows(const tty_t *t, int cols) {
    int r = 0; cols = MAX(cols, 1);
    for (int i = 0; i < t->n; i++) r += rows_of(t, cols, i);
    return r;
}
bool tty_at(const tty_t *t, int cols, int row, int *line, int *off) {
    cols = MAX(cols, 1);
    if (row < 0) return false;
    for (int i = 0; i < t->n; i++) {
        int r = rows_of(t, cols, i);
        if (row < r) { *line = i; *off = row * cols; return true; }
        row -= r;
    }
    return false;
}
int tty_row_of(const tty_t *t, int cols, int line, int k) {
    int r = 0; cols = MAX(cols, 1); line = CLAMP(line, 0, t->n - 1);
    for (int i = 0; i < line; i++) r += rows_of(t, cols, i);
    return r + MIN(MAX(k, 0) / cols, rows_of(t, cols, line) - 1);
}
char *tty_text(const tty_t *t, int l0, int k0, int l1, int k1, int *len) {
    int cells = 0, o = 0;
    l0 = CLAMP(l0, 0, t->n - 1); l1 = CLAMP(l1, l0, t->n - 1);
    for (int i = l0; i <= l1; i++) cells += tty_len(t, i) + 1;
    char *out = kmalloc((size_t)cells * 3 + 1);
    for (int i = l0; i <= l1; i++) {
        int a = i == l0 ? MAX(k0, 0) : 0, n = tty_len(t, i), b = i == l1 ? MIN(k1, n) : n;
        for (int k = a; k < b; k++) o += utf8_enc(out + o, TC_CP(tty_cell(t, i, k)));
        if (i < l1) out[o++] = '\n';
    }
    out[o] = 0;
    if (len) *len = o;
    return out;
}

/* ---- the line being typed ---- */
void le_init(ledit_t *e) { memset(e, 0, sizeof *e); e->cap = 128; e->t = kzalloc((size_t)e->cap); }
void le_free(ledit_t *e) { kfree(e->t); memset(e, 0, sizeof *e); }
int le_prev(const ledit_t *e, int i) { if (i > 0) i--; while (i > 0 && ((u8)e->t[i] & 0xC0) == 0x80) i--; return i; }
int le_next(const ledit_t *e, int i) { if (i < e->len) i++; while (i < e->len && ((u8)e->t[i] & 0xC0) == 0x80) i++; return i; }
static bool blank(char c) { return c == ' ' || c == '\t'; }
int le_wleft(const ledit_t *e, int i) { while (i > 0 && blank(e->t[i - 1])) i--; while (i > 0 && !blank(e->t[i - 1])) i--; return i; }
int le_wright(const ledit_t *e, int i) { while (i < e->len && blank(e->t[i])) i++; while (i < e->len && !blank(e->t[i])) i++; return i; }
int le_cells(const ledit_t *e, int bytes) { int n = 0; for (int i = 0; i < MIN(bytes, e->len); i++) n += ((u8)e->t[i] & 0xC0) != 0x80; return n; }
void le_del(ledit_t *e, int a, int b) {
    a = CLAMP(a, 0, e->len); b = CLAMP(b, a, e->len);
    memmove(e->t + a, e->t + b, (size_t)(e->len - b) + 1); e->len -= b - a;
    if (e->caret > b) e->caret -= b - a; else if (e->caret > a) e->caret = a;
}
void le_ins(ledit_t *e, const char *s, int n) {
    while (n > 0 && e->len + n > LE_MAX) { n--; while (n > 0 && ((u8)s[n] & 0xC0) == 0x80) n--; }      /* cut between characters */
    if (n <= 0) return;
    if (e->len + n + 1 > e->cap) { while (e->cap < e->len + n + 1) e->cap *= 2; e->t = krealloc(e->t, (size_t)e->cap); }
    memmove(e->t + e->caret + n, e->t + e->caret, (size_t)(e->len - e->caret) + 1);
    for (int i = 0; i < n; i++) e->t[e->caret + i] = (u8)s[i] < 32 || s[i] == 127 ? ' ' : s[i];
    e->len += n; e->caret += n;
}
void le_set(ledit_t *e, const char *s) { e->len = e->caret = 0; e->t[0] = 0; le_ins(e, s, (int)strlen(s)); }
