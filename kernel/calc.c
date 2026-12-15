/* KamenOS - Calculator engine: decimal arithmetic on 16-digit mantissas, and what a desk calculator remembers between keys.
   Decimal because the kernel is built without floating point, and because 0.1 + 0.2 is then exactly 0.3. Nothing here draws. */
#include "acc.h"

#define P8 100000000ULL
#define P16 10000000000000000ULL
static const u64 p10[20] = { 1ULL, 10ULL, 100ULL, 1000ULL, 10000ULL, 100000ULL, 1000000ULL, 10000000ULL, 100000000ULL, 1000000000ULL, 10000000000ULL,
    100000000000ULL, 1000000000000ULL, 10000000000000ULL, 100000000000000ULL, 1000000000000000ULL, 10000000000000000ULL, 100000000000000000ULL,
    1000000000000000000ULL, 10000000000000000000ULL };
static const dec_t zero;

/* ---- decimal numbers ---- */
static u64 mag(dec_t v) { return v.m < 0 ? (u64)-v.m : (u64)v.m; }
static int ndig(u64 v) { int n = 0; while (n < 20 && v >= p10[n]) n++; return n; }
static u64 drop(u64 v, int digits) {                               /* remove low digits, rounding half away from zero */
    if (digits <= 0) return v;
    if (digits > 19) return 0;
    return v / p10[digits] + (v % p10[digits] >= p10[digits] / 2);
}
static dec_t mk(u64 m, int e, bool neg) {                          /* bring any magnitude to 16 digits */
    dec_t r = zero; int d = ndig(m);
    if (!m) return r;
    if (d > 16) { m = drop(m, d - 16); e += d - 16; if (m >= P16) { m /= 10; e++; } }
    else { m *= p10[16 - d]; e -= 16 - d; }
    r.m = neg ? -(i64)m : (i64)m; r.e = e;
    return r;
}
static bool in_range(dec_t *v) {                                   /* false: too large to show. Too small to show is zero */
    if (v->m && v->e + 15 > CALC_MAX_EXP) return false;
    if (v->m && v->e + 15 < -CALC_MAX_EXP) *v = zero;
    return true;
}
dec_t dec_neg(dec_t a) { a.m = -a.m; return a; }
dec_t dec_add(dec_t a, dec_t b) {
    if (!a.m) return b;
    if (!b.m) return a;
    if (a.e < b.e) { dec_t t = a; a = b; b = t; }
    u64 small = drop(mag(b) * 100, a.e - b.e);                     /* two guard digits on both */
    i64 s = a.m * 100 + (b.m < 0 ? -(i64)small : (i64)small);
    dec_t r = mk((u64)(s < 0 ? -s : s), a.e - 2, s < 0);
    /* What is left after 14 or more leading digits cancel is rounding residue from earlier steps, below anything the
       display ever showed: 1 / 3 * 3 - 1 is 0, not -0.0000000000000001. */
    if (r.m && r.e < a.e - 13) return zero;
    return r;
}
dec_t dec_mul(dec_t a, dec_t b) {
    if (!a.m || !b.m) return zero;
    u64 x = mag(a), y = mag(b), ah = x / P8, al = x % P8, bh = y / P8, bl = y % P8;
    u64 mid = ah * bl + al * bh, lo = al * bl + mid % P8 * P8, hi = ah * bh + mid / P8 + lo / P16;
    lo %= P16;
    int d = ndig(hi);                                              /* the product is hi * 10^16 + lo: keep its top 16 digits */
    u64 p = p10[d], m = hi * p10[16 - d] + lo / p + (lo % p >= p / 2);
    return mk(m, a.e + b.e + d, (a.m < 0) != (b.m < 0));
}
dec_t dec_div(dec_t a, dec_t b) {
    if (!a.m) return zero;
    u64 n = mag(a), d = mag(b), q = n / d, r = n % d; int e = a.e - b.e;
    while (q < P16 && r) { r *= 10; q = q * 10 + r / d; r %= d; e--; }       /* long division, to a 17th digit for the rounding */
    return mk(q, e, (a.m < 0) != (b.m < 0));
}
static u64 isqrt(u64 v) {
    u64 r = 0, bit = 1ULL << 62;
    while (bit > v) bit >>= 2;
    for (; bit; bit >>= 2) { if (v >= r + bit) { v -= r + bit; r = (r >> 1) + bit; } else r >>= 1; }
    return r;
}
dec_t dec_sqrt(dec_t a) {
    if (a.m <= 0) return zero;
    bool odd = a.e & 1;                                            /* the exponent has to be even to be halved */
    dec_t x = mk(isqrt((u64)a.m * (odd ? 10 : 100)), (a.e - (odd ? 1 : 2)) / 2, false), half = mk(5, -1, false);
    for (int i = 0; i < 4; i++) x = dec_mul(dec_add(x, dec_div(a, x)), half);     /* Newton, from nine correct digits */
    return x;
}
bool dec_parse(const char *s, dec_t *out) {
    u64 m = 0; int e = 0, digits = 0, x = 0, xd = 0; bool neg = false, frac = false, xneg = false;
    while (*s == ' ') s++;
    if (*s == '-' || *s == '+') neg = *s++ == '-';
    for (;; s++) {
        if ((*s == '.' || *s == ',') && !frac) { frac = true; continue; }
        if (*s < '0' || *s > '9') break;
        digits++;
        if (m < p10[17]) { m = m * 10 + (u64)(*s - '0'); e -= frac; } else e += !frac;       /* past what can be kept, only the place of a digit counts */
    }
    if (!digits) return false;
    if (*s == 'e' || *s == 'E') {
        s++;
        if (*s == '-' || *s == '+') xneg = *s++ == '-';
        for (; *s >= '0' && *s <= '9'; s++, xd++) if (x < 1000) x = x * 10 + (*s - '0');
        if (!xd) return false;
        e += xneg ? -x : x;
    }
    while (*s == ' ' || *s == '\n' || *s == '\r' || *s == '\t') s++;
    if (*s) return false;
    *out = mk(m, e, neg);
    return in_range(out);
}
static int sig_digits(dec_t v, int sig, char *dg, int *e) {         /* v rounded to `sig` digits, trailing zeros dropped; *e is the place of the last digit */
    u64 m = drop(mag(v), 16 - sig); int nd;
    *e = v.e + 16 - sig;
    while (m % 10 == 0) { m /= 10; (*e)++; }                       /* also undoes a carry into one more digit */
    nd = ndig(m);
    for (int i = nd - 1; i >= 0; i--, m /= 10) dg[i] = (char)('0' + m % 10);
    return nd;
}
void dec_format(dec_t v, char *out) {
    char dg[24], *o = out; int e, nd, point;
    if (!v.m) { out[0] = '0'; out[1] = 0; return; }
    nd = sig_digits(v, CALC_DIGITS, dg, &e); point = nd + e;        /* point: digits in front of the decimal point */
    if (point <= 0 && point > -6) { nd = sig_digits(v, CALC_DIGITS + point, dg, &e); point = nd + e; }    /* 0.0333...: as many places as fit, not 3.33e-2 */
    if (v.m < 0) *o++ = '-';
    if (e >= 0 && point <= CALC_DIGITS) {
        for (int i = 0; i < nd; i++) *o++ = dg[i];
        for (int i = 0; i < e; i++) *o++ = '0';
    } else if (e < 0 && point > 0) {
        for (int i = 0; i < nd; i++) { if (i == point) *o++ = '.'; *o++ = dg[i]; }
    } else if (e < 0 && -e <= CALC_DIGITS) {
        *o++ = '0'; *o++ = '.';
        for (int i = point; i < 0; i++) *o++ = '0';
        for (int i = 0; i < nd; i++) *o++ = dg[i];
    } else {                                                       /* too long written out: 1.5e+20 */
        int x = point - 1, ax = x < 0 ? -x : x, xn = ndig((u64)ax);
        *o++ = dg[0];
        if (nd > 1) { *o++ = '.'; for (int i = 1; i < nd; i++) *o++ = dg[i]; }
        *o++ = 'e'; *o++ = x < 0 ? '-' : '+';
        if (!ax) *o++ = '0';
        for (int i = xn - 1; i >= 0; i--) *o++ = (char)('0' + ax / (int)p10[i] % 10);
    }
    *o = 0;
}

/* ---- the calculator ---- */
static void reset(calc_t *c) { dec_t mem = c->mem; memset(c, 0, sizeof *c); c->mem = mem; }       /* the memory outlives C */
static void fail(calc_t *c, int err) { reset(c); c->err = err; }
static void show(calc_t *c, dec_t v) {                             /* a result takes the place of the number on the display */
    if (!in_range(&v)) { fail(c, CALC_OVERFLOW); return; }
    c->cur = v; c->entry[0] = 0; c->fresh = true;
    if (!c->op) c->expr[0] = 0;                                    /* the sum written above it is no longer what is shown */
}
static bool apply(calc_t *c, dec_t *a, int op, dec_t b) {
    dec_t r;
    if (op == '/' && !b.m) { fail(c, CALC_DIV0); return false; }
    r = op == '+' ? dec_add(*a, b) : op == '-' ? dec_add(*a, dec_neg(b)) : op == '*' ? dec_mul(*a, b) : dec_div(*a, b);
    if (!in_range(&r)) { fail(c, CALC_OVERFLOW); return false; }
    *a = r;
    return true;
}
static void set_expr(calc_t *c, dec_t a, int op, const dec_t *b) {
    const char *sym = op == '+' ? "+" : op == '-' ? "\xE2\x80\x93" : op == '*' ? "\xC3\x97" : "\xC3\xB7"; char *o = c->expr;
    dec_format(a, o); o += strlen(o);
    *o++ = ' '; while (*sym) *o++ = *sym++;
    *o = 0;
    if (b) { *o++ = ' '; dec_format(*b, o); o += strlen(o); *o++ = ' '; *o++ = '='; *o = 0; }
}
static dec_t entry_value(const char *s) { dec_t v = zero; dec_parse(s, &v); return v; }
static void type(calc_t *c, int k) {
    char *s = c->entry; int digits = 0;
    if (!s[0]) { s[0] = '0'; s[1] = 0; if (!c->op) c->expr[0] = 0; }          /* a new number takes the place of the result that was shown */
    int n = (int)strlen(s); const char *num = s + (s[0] == '-');
    for (const char *p = num; *p; p++) digits += *p != '.';
    if (k == '.') { if (!strchr(s, '.')) { s[n] = '.'; s[n + 1] = 0; } }
    else if (num[0] == '0' && !num[1]) s[n - 1] = (char)k;                    /* no leading zeros */
    else if (digits - (num[0] == '0') < CALC_DIGITS) { s[n] = (char)k; s[n + 1] = 0; }
    c->cur = entry_value(s); c->fresh = true;
}
static void operate(calc_t *c, int k) {
    if (c->op && c->fresh) { if (!apply(c, &c->acc, c->op, c->cur)) return; c->cur = c->acc; }     /* 2 + 3 +  shows 5 and goes on from there */
    else c->acc = c->cur;                                                     /* 2 + *  only changes the operation */
    c->op = k; c->last_op = 0; c->fresh = false; c->entry[0] = 0;
    set_expr(c, c->acc, k, NULL);
}
static void equals(calc_t *c) {
    dec_t lhs = c->op ? c->acc : c->cur, rhs = c->op ? c->cur : c->last; int op = c->op ? c->op : c->last_op;
    c->entry[0] = 0; c->fresh = true;
    if (!op) { c->expr[0] = 0; return; }
    if (!apply(c, &lhs, op, rhs)) return;
    set_expr(c, c->op ? c->acc : c->cur, op, &rhs);
    c->cur = lhs; c->last = rhs; c->last_op = op; c->op = 0;                  /* pressing = again repeats the operation on the result */
}
void calc_init(calc_t *c) { memset(c, 0, sizeof *c); }
void calc_key(calc_t *c, int k) {
    bool typing = (k >= '0' && k <= '9') || k == '.';
    if (c->err) {                                                  /* an error stays until it is cleared or a new number is typed or recalled */
        if (!typing && k != CK_CLEAR && k != CK_CE && k != CK_BACK && k != CK_MR) return;
        reset(c);
        if (!typing && k != CK_MR) return;
    }
    if (typing) { type(c, k); return; }
    switch (k) {
    case '+': case '-': case '*': case '/': operate(c, k); break;
    case '=': equals(c); break;
    case '%': {                                                    /* 200 + 10 % is 200 + 20; 200 * 10 % is 200 * 0.1 */
        dec_t r = dec_mul(c->cur, mk(1, -2, false));
        show(c, c->op == '+' || c->op == '-' ? dec_mul(c->acc, r) : r);
        break;
    }
    case CK_NEG:
        if (!c->entry[0]) {
            if (c->cur.m) { c->cur = dec_neg(c->cur); c->fresh = true; break; }
            c->entry[0] = '0'; c->entry[1] = 0; c->fresh = true;       /* on a zero, the sign begins a negative number */
            if (!c->op) c->expr[0] = 0;
        }
        if (c->entry[0] == '-') memmove(c->entry, c->entry + 1, strlen(c->entry));
        else { memmove(c->entry + 1, c->entry, strlen(c->entry) + 1); c->entry[0] = '-'; }
        c->cur = entry_value(c->entry);
        break;
    case CK_SQRT: if (c->cur.m < 0) fail(c, CALC_DOMAIN); else show(c, dec_sqrt(c->cur)); break;
    case CK_SQR: show(c, dec_mul(c->cur, c->cur)); break;
    case CK_INV: if (!c->cur.m) fail(c, CALC_DIV0); else show(c, dec_div(mk(1, 0, false), c->cur)); break;
    case CK_BACK: {                                                /* only a number being typed can be taken back */
        int n = (int)strlen(c->entry);
        if (!n) break;
        c->entry[n - 1] = 0;
        if (!c->entry[0] || !strcmp(c->entry, "-")) { c->entry[0] = '0'; c->entry[1] = 0; }
        c->cur = entry_value(c->entry);
        break;
    }
    case CK_CE: c->entry[0] = 0; c->cur = zero; c->fresh = true; break;
    case CK_CLEAR: reset(c); break;
    case CK_MC: c->mem = zero; break;
    case CK_MR: show(c, c->mem); break;
    case CK_MADD: case CK_MSUB: {
        dec_t r = dec_add(c->mem, k == CK_MADD ? c->cur : dec_neg(c->cur));
        if (!in_range(&r)) { fail(c, CALC_OVERFLOW); break; }
        c->mem = r; c->entry[0] = 0; c->fresh = true;              /* the number is finished: the next digit starts another */
        break;
    }
    }
}
bool calc_paste(calc_t *c, const char *text) {
    dec_t v;
    if (!dec_parse(text, &v)) return false;
    if (c->err) reset(c);
    show(c, v);
    return true;
}
const char *calc_text(calc_t *c) {
    static const char *const errs[] = { "", "Cannot divide by zero", "Invalid input", "Overflow" };
    if (c->err) return errs[c->err];
    if (c->entry[0]) return c->entry;
    dec_format(c->cur, c->text);
    return c->text;
}
const char *calc_expr(const calc_t *c) { return c->expr; }
bool calc_has_mem(const calc_t *c) { return c->mem.m != 0; }
int calc_key_of(u16 key, u8 mods) {
    if (mods & (MOD_ALT | MOD_SUPER)) return 0;
    if (mods & MOD_CTRL) return key == 'l' ? CK_MC : key == 'r' ? CK_MR : key == 'p' ? CK_MADD : key == 'q' ? CK_MSUB : 0;
    if (key >= 128) return key == K_DEL ? CK_CE : key == K_F9 ? CK_NEG : 0;      /* not a character: Cyrillic letters and the K_* codes share low bytes with the keys below */
    if ((key >= '0' && key <= '9') || (key && strchr("+-*/=%.", key))) return key;
    switch (key) {
    case ',': return '.';
    case '\n': return '=';
    case '\b': return CK_BACK;
    case K_DEL: return CK_CE;
    case 27: return CK_CLEAR;
    case K_F9: return CK_NEG;
    case '@': return CK_SQRT;
    case 'q': case 'Q': return CK_SQR;
    case 'r': case 'R': return CK_INV;
    }
    return 0;
}
