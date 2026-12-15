/* Host test for the accessories: decimal arithmetic and the calculator (kernel/calc.c), the Mines rules (kernel/mines.c),
   the Image Viewer and System Monitor arithmetic in kernel/acc.h, and the idle arithmetic in kernel/idle.h.
   Build: gcc -O2 -Wall -Wextra -Ikernel tools/apptest.c kernel/calc.c kernel/mines.c -o build/apptest -lm */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <math.h>
#include "acc.h"
#include "idle.h"

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* ---- decimal numbers ---- */
static dec_t D(const char *s) { dec_t v = { 0, 0 }; CHECK(dec_parse(s, &v), "\"%s\" does not parse", s); return v; }
static const char *F(dec_t v) { static char b[4][32]; static int k; char *o = b[k++ & 3]; dec_format(v, o); return o; }
static long double L(dec_t v) { return (long double)v.m * powl(10.0L, v.e); }
static void fmt_is(const char *in, const char *want) { const char *got = F(D(in)); CHECK(!strcmp(got, want), "\"%s\" is shown as \"%s\", expected \"%s\"", in, got, want); }
static u64 seed = 88172645463325252ULL;
static u32 rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return (u32)(seed >> 16); }
static dec_t rnd_dec(void) {
    char b[48]; int digits = 1 + (int)(rnd() % 12), n = 0;
    if (rnd() & 1) b[n++] = '-';
    b[n++] = (char)('1' + rnd() % 9);
    for (int i = 1; i < digits; i++) b[n++] = (char)('0' + rnd() % 10);
    snprintf(b + n, sizeof b - (size_t)n, "e%d", (int)(rnd() % 41) - 20);
    return D(b);
}
static void close_to(dec_t got, long double want, const char *what, dec_t a, dec_t b) {
    long double err = fabsl(L(got) - want), lim = fabsl(want) * 2e-15L;
    CHECK(err <= lim, "%s of %s and %s: got %s, expected %.18Lg", what, F(a), F(b), F(got), want);
    CHECK(!got.m || (llabs(got.m) >= 1000000000000000LL && llabs(got.m) < 10000000000000000LL), "%s of %s and %s is not normalised: %lld", what, F(a), F(b), (long long)got.m);
}
static void test_dec(void) {
    dec_t v;
    fmt_is("0", "0"); fmt_is("-0", "0"); fmt_is("000.000", "0"); fmt_is("7", "7"); fmt_is("-12.5", "-12.5"); fmt_is("1,5", "1.5"); fmt_is("  42\n", "42");
    fmt_is("123456789012", "123456789012"); fmt_is("1234567890123", "1.23456789012e+12");
    fmt_is("999999999999.6", "1e+12"); fmt_is("0.000000000001", "0.000000000001"); fmt_is("1.5e-12", "1.5e-12");
    fmt_is("0.5", "0.5"); fmt_is(".5", "0.5"); fmt_is("5.", "5"); fmt_is("100", "100"); fmt_is("1e3", "1000"); fmt_is("3e-7", "0.0000003"); fmt_is("1.25E+2", "125");
    fmt_is("0.0333333333333333", "0.033333333333"); fmt_is("0.0999999999999996", "0.1"); fmt_is("0.00001234567890123", "0.000012345679");
    fmt_is("1.23456789012e-7", "1.23456789012e-7"); fmt_is("9.99e99", "9.99e+99"); fmt_is("1e-99", "1e-99"); fmt_is("-2.5e20", "-2.5e+20");
    fmt_is("123456.789012345", "123456.789012"); fmt_is("0.1234567890125", "0.123456789013"); fmt_is("12345678901234567890", "1.23456789012e+19");
    fmt_is("0.99999999999999", "1"); fmt_is("99999999999.95", "100000000000");
    CHECK(!dec_parse("", &v) && !dec_parse("abc", &v) && !dec_parse("1.2.3", &v) && !dec_parse("12 34", &v) && !dec_parse("1e", &v) && !dec_parse("-", &v) && !dec_parse(".", &v) &&
          !dec_parse("5x", &v), "something that is not a number was accepted");
    CHECK(!dec_parse("1e100", &v) && !dec_parse("1e999999999", &v), "a number too large to show was accepted");
    CHECK(dec_parse("1e-100", &v) && !v.m && dec_parse("1e-999999", &v) && !v.m, "a number too small to show must become zero");

    CHECK(!strcmp(F(dec_add(D("0.1"), D("0.2"))), "0.3"), "0.1 + 0.2 = %s", F(dec_add(D("0.1"), D("0.2"))));
    CHECK(dec_add(D("0.1"), D("0.2")).m == D("0.3").m && dec_add(D("0.1"), D("0.2")).e == D("0.3").e, "0.1 + 0.2 is not exactly 0.3");
    CHECK(!dec_add(D("5"), D("-5")).m, "5 - 5 is not zero");
    CHECK(!strcmp(F(dec_add(D("1"), D("-0.999999999999"))), "0.000000000001"), "1 - 0.999999999999 = %s", F(dec_add(D("1"), D("-0.999999999999"))));
    CHECK(!strcmp(F(dec_add(D("1e20"), D("1"))), "1e+20") && !strcmp(F(dec_add(D("1"), D("1e-30"))), "1"), "adding a number too small to matter changed the larger one");
    CHECK(!strcmp(F(dec_add(D("999999999999"), D("1"))), "1e+12"), "999999999999 + 1 = %s", F(dec_add(D("999999999999"), D("1"))));
    v = dec_add(dec_mul(dec_div(D("1"), D("3")), D("3")), D("-1"));
    CHECK(!v.m, "1 / 3 * 3 - 1 = %s, expected 0", F(v));
    CHECK(!strcmp(F(dec_mul(dec_div(D("1"), D("3")), D("3"))), "1"), "1 / 3 * 3 = %s", F(dec_mul(dec_div(D("1"), D("3")), D("3"))));
    CHECK(!strcmp(F(dec_div(D("1"), D("3"))), "0.333333333333") && !strcmp(F(dec_div(D("2"), D("3"))), "0.666666666667") && !strcmp(F(dec_div(D("1"), D("30"))), "0.033333333333"), "thirds");
    CHECK(!strcmp(F(dec_div(D("10"), D("4"))), "2.5") && !strcmp(F(dec_div(D("-7"), D("2"))), "-3.5") && !strcmp(F(dec_div(D("0"), D("9"))), "0") && !strcmp(F(dec_div(D("1"), D("8"))), "0.125"), "simple quotients");
    CHECK(!strcmp(F(dec_mul(D("12345679"), D("9"))), "111111111") && !strcmp(F(dec_mul(D("-1.5"), D("4"))), "-6") && !strcmp(F(dec_mul(D("999999999999"), D("999999999999"))), "9.99999999998e+23"), "simple products");
    CHECK(!strcmp(F(dec_mul(D("0.1"), D("0.1"))), "0.01") && !strcmp(F(dec_mul(D("1e50"), D("1e-50"))), "1"), "products of powers of ten");
    CHECK(!strcmp(F(dec_sqrt(D("16"))), "4") && !strcmp(F(dec_sqrt(D("2"))), "1.41421356237") && !strcmp(F(dec_sqrt(D("0.0001"))), "0.01") && !strcmp(F(dec_sqrt(D("0"))), "0") &&
          !strcmp(F(dec_sqrt(D("1e-99"))), "3.16227766017e-50") && !strcmp(F(dec_sqrt(D("152399025"))), "12345") && !strcmp(F(dec_sqrt(D("0.25"))), "0.5") && !strcmp(F(dec_sqrt(D("10"))), "3.16227766017"),
          "square roots: %s %s %s %s", F(dec_sqrt(D("16"))), F(dec_sqrt(D("2"))), F(dec_sqrt(D("0.0001"))), F(dec_sqrt(D("1e-99"))));
    for (int i = 1; i <= 2000; i++) {                             /* every whole square comes back whole */
        char b[24]; snprintf(b, sizeof b, "%d", i * i); v = dec_sqrt(D(b)); snprintf(b, sizeof b, "%d", i);
        CHECK(!strcmp(F(v), b), "the square root of %d squared is shown as %s", i, F(v));
    }
    for (int i = 0; i < 200000; i++) {
        dec_t a = rnd_dec(), b = rnd_dec(); long double la = L(a), lb = L(b);
        close_to(dec_mul(a, b), la * lb, "product", a, b);
        close_to(dec_div(a, b), la / lb, "quotient", a, b);
        if (a.m > 0) { dec_t r = dec_sqrt(a); close_to(r, sqrtl(la), "square root", a, a); }
        dec_t s = dec_add(a, b);                                  /* a sum is judged against its larger operand: cancellation is absolute, not relative */
        long double big = fmaxl(fabsl(la), fabsl(lb));
        CHECK(fabsl(L(s) - (la + lb)) <= big * 2e-14L, "%s + %s = %s", F(a), F(b), F(s));
        CHECK(dec_add(a, b).m == dec_add(b, a).m && dec_add(a, b).e == dec_add(b, a).e && dec_mul(a, b).m == dec_mul(b, a).m, "%s and %s do not commute", F(a), F(b));
        CHECK(!dec_add(a, dec_neg(a)).m, "%s - itself is not zero", F(a));
        char t[32]; dec_t back = { 0, 0 }; int point = a.e + 16; dec_format(a, t);
        CHECK(dec_parse(t, &back), "\"%s\" is shown for %.15Lg and is not a number", t, la);
        /* What is shown reads back as the same number (these have at most 12 digits). The one exception is by design: from
           0.000001 up to 1 a number is written out to 12 places instead of with an exponent, and is rounded to them. */
        if (point <= 0 && point > -6) CHECK(fabsl(L(back) - la) <= 0.5000001e-12L && !strchr(t, 'e') && strlen(t) <= 15, "\"%s\" is shown for %.15Lg", t, la);
        else CHECK(back.m == a.m && back.e == a.e, "\"%s\" does not read back as %.15Lg", t, la);
    }
}

/* ---- the calculator: one character per key ---- */
static int key_of(char ch) {
    switch (ch) {
    case 'n': return CK_NEG;  case 'r': return CK_SQRT; case 's': return CK_SQR;  case 'i': return CK_INV; case 'b': return CK_BACK; case 'e': return CK_CE;
    case 'c': return CK_CLEAR; case 'C': return CK_MC;  case 'R': return CK_MR;   case 'P': return CK_MADD; case 'S': return CK_MSUB;
    }
    return ch;
}
static calc_t calc;
static void press(const char *keys) { for (; *keys; keys++) if (*keys != ' ') calc_key(&calc, key_of(*keys)); }
static void keys_give(int line, const char *keys, const char *want) {
    calc_init(&calc); press(keys);
    checks++;
    if (strcmp(calc_text(&calc), want)) { printf("FAIL line %d: keys \"%s\" show \"%s\", expected \"%s\"\n", line, keys, calc_text(&calc), want); fails++; }
}
#define KEYS(k, want) keys_give(__LINE__, k, want)
static void test_calc(void) {
    KEYS("", "0"); KEYS("2+3=", "5"); KEYS("2+3==", "8"); KEYS("2+3===", "11"); KEYS("7-10=", "-3"); KEYS("6*7=", "42"); KEYS("1/8=", "0.125");
    KEYS("2+3*4=", "20");                                          /* a desk calculator works left to right */
    KEYS("2+3+", "5"); KEYS("2+3+4+", "9"); KEYS("2+*3=", "6"); KEYS("2+=", "4"); KEYS("5=", "5"); KEYS("=", "0"); KEYS("2*=", "4"); KEYS("2*==", "8");
    KEYS("0.1+0.2=", "0.3"); KEYS(".5+.5=", "1"); KEYS("1/3*3=", "1"); KEYS("1/3*3-1=", "0"); KEYS("1/3=", "0.333333333333"); KEYS("2/3=", "0.666666666667");
    KEYS("007", "7"); KEYS("0.0", "0.0"); KEYS("0.50", "0.50"); KEYS("1..2", "1.2"); KEYS("1.2.3", "1.23"); KEYS("00.5", "0.5"); KEYS(".", "0."); KEYS("0000", "0");
    KEYS("1234567890123456", "123456789012"); KEYS("0.1234567890123456", "0.123456789012"); KEYS("123456.7890123", "123456.789012");
    KEYS("12b", "1"); KEYS("12bb", "0"); KEYS("12bbb", "0"); KEYS("1.5b", "1."); KEYS("1.5bb", "1"); KEYS("5nb", "0"); KEYS("2+3=b", "5"); KEYS("12b3", "13");
    KEYS("5n", "-5"); KEYS("5nn", "5"); KEYS("5n3", "-53"); KEYS("n5", "-5"); KEYS("2+3=n", "-5"); KEYS("9-5n=", "14"); KEYS("0n", "-0"); KEYS("0n=", "0"); KEYS("n", "-0"); KEYS("nn", "0"); KEYS("n=", "0"); KEYS("n.5", "-0.5"); KEYS("5-5=n3", "-3");
    KEYS("9r", "3"); KEYS("2r", "1.41421356237"); KEYS("2rs", "2"); KEYS("9nr", "Invalid input"); KEYS("0r", "0"); KEYS("16rr", "2"); KEYS("7+9r=", "10");
    KEYS("5s", "25"); KEYS("1.5s", "2.25"); KEYS("3ns", "9"); KEYS("4i", "0.25"); KEYS("0i", "Cannot divide by zero"); KEYS("3ii", "3"); KEYS("8i+1=", "1.125");
    KEYS("5/0=", "Cannot divide by zero"); KEYS("5/0=7", "7"); KEYS("5/0=+3=", "3"); KEYS("5/0=+", "Cannot divide by zero"); KEYS("5/0=R", "0"); KEYS("5/0=c", "0"); KEYS("5/0=c2+2=", "4"); KEYS("5/0=b", "0"); KEYS("5/0=e", "0");
    KEYS("5/0=.5", "0.5"); KEYS("5/0=n", "Cannot divide by zero"); KEYS("5/0==", "Cannot divide by zero"); KEYS("0/0=", "Cannot divide by zero"); KEYS("0/5=", "0");
    KEYS("200+10%", "20"); KEYS("200+10%=", "220"); KEYS("200-10%=", "180"); KEYS("200*10%=", "20"); KEYS("200/10%=", "2000"); KEYS("50%", "0.5"); KEYS("2+3=50%", "0.5");
    KEYS("5+3e", "0"); KEYS("5+3e4=", "9"); KEYS("5+3c", "0"); KEYS("5+3c=", "0"); KEYS("5+3c2=", "2"); KEYS("5e", "0"); KEYS("2+3=e", "0"); KEYS("2+3=e4=", "7");
    KEYS("2+3=7", "7"); KEYS("2+3=7=", "10"); KEYS("2+3=*4=", "20"); KEYS("2+3=+", "5"); KEYS("2+3=.", "0."); KEYS("2+3=c=", "0");
    KEYS("5P R", "5"); KEYS("5P 3P R", "8"); KEYS("5P 3S R", "2"); KEYS("5P c R", "5"); KEYS("5P C R", "0"); KEYS("5P 7", "7"); KEYS("2+3= P 1+ R =", "6"); KEYS("9P 2* R =", "18");
    KEYS("5P 5/0= R", "5"); KEYS("R", "0"); KEYS("3P R R +", "3"); KEYS("4 S R", "-4");
    KEYS("999999999999*999999999999=", "9.99999999998e+23"); KEYS("999999999999+1=", "1e+12"); KEYS("1/999999999999=", "0.000000000001");
    KEYS("999999999999s", "9.99999999998e+23"); KEYS("999999999999ssss", "Overflow"); KEYS("999999999999ssss5", "5"); KEYS("999999999999sss*999999999999sss=", "Overflow");
    KEYS("0.000000000001ssss", "0"); KEYS("0.000000000001sss", "1e-96"); KEYS("999999999999sss*999= P P P P P P P P P P", "9.98999999992e+98");
    KEYS("999999999999sss*999= P P P P P P P P P P P", "Overflow"); KEYS("999999999999sss*999= P P P P P P P P P P P c R", "9.98999999992e+99");     /* the sum that did not fit was not stored */
    KEYS("1/7*7=", "1"); KEYS("10/3*3=", "10"); KEYS("2r*2r=", "2"); KEYS("0.1*3=", "0.3"); KEYS("1.1+2.2=", "3.3"); KEYS("100*1.1=", "110"); KEYS("0.7+0.1=", "0.8"); KEYS("4.35*100=", "435");
    KEYS("1-0.9=", "0.1"); KEYS("3*0.1-0.3=", "0"); KEYS("123456789*8=", "987654312"); KEYS("9999999/3=", "3333333"); KEYS("1/3+1/3+1/3=", "0.481481481481");                           /* left to right: ((1/3 + 1) / 3 + 1) / 3 = 13/27 */

    calc_init(&calc); press("12+7");
    CHECK(!strcmp(calc_expr(&calc), "12 +"), "expression \"%s\"", calc_expr(&calc));
    press("="); CHECK(!strcmp(calc_expr(&calc), "12 + 7 =") && !strcmp(calc_text(&calc), "19"), "expression \"%s\"", calc_expr(&calc));
    press("="); CHECK(!strcmp(calc_expr(&calc), "19 + 7 ="), "expression after a repeated = is \"%s\"", calc_expr(&calc));
    press("5"); CHECK(!calc_expr(&calc)[0], "the expression stays (\"%s\") while a new number is typed", calc_expr(&calc));
    press("c 9 r"); CHECK(!calc_expr(&calc)[0], "expression \"%s\" after a square root", calc_expr(&calc));
    press("c 8/2"); CHECK(!strcmp(calc_expr(&calc), "8 \xC3\xB7"), "expression \"%s\"", calc_expr(&calc));
    press("*"); CHECK(!strcmp(calc_expr(&calc), "4 \xC3\x97") && !strcmp(calc_text(&calc), "4"), "expression \"%s\"", calc_expr(&calc));
    press("c 5-"); CHECK(!strcmp(calc_expr(&calc), "5 \xE2\x80\x93"), "expression \"%s\"", calc_expr(&calc));
    press("3 r"); CHECK(!strcmp(calc_expr(&calc), "5 \xE2\x80\x93"), "a square root of the right operand dropped the pending expression: \"%s\"", calc_expr(&calc));
    CHECK(strlen(calc_expr(&calc)) < sizeof calc.expr, "expression overflow");
    calc_init(&calc); press("999999999999n s s s / 0.000000000001n = ");                /* the longest things either line can hold */
    CHECK(strlen(calc_expr(&calc)) < sizeof calc.expr - 1 && strlen(calc_text(&calc)) < sizeof calc.text - 1, "long values do not fit: \"%s\" \"%s\"", calc_expr(&calc), calc_text(&calc));

    calc_init(&calc); CHECK(!calc_has_mem(&calc), "memory is set at the start");
    press("5P"); CHECK(calc_has_mem(&calc), "M+ did not set the memory");
    press("5S"); CHECK(!calc_has_mem(&calc), "the memory still shows as set at zero");
    calc_init(&calc); CHECK(calc_paste(&calc, " -12,5\n") && !strcmp(calc_text(&calc), "-12.5"), "pasting -12,5 shows \"%s\"", calc_text(&calc));
    press("*2="); CHECK(!strcmp(calc_text(&calc), "-25"), "pasted number times two: \"%s\"", calc_text(&calc));
    CHECK(!calc_paste(&calc, "hello") && !calc_paste(&calc, "") && !calc_paste(&calc, "1e500") && !strcmp(calc_text(&calc), "-25"), "a bad paste changed the display to \"%s\"", calc_text(&calc));
    press("+"); CHECK(calc_paste(&calc, "5") , "paste as right operand"); press("="); CHECK(!strcmp(calc_text(&calc), "-20"), "-25 + pasted 5 = \"%s\"", calc_text(&calc));
    press("1/0="); CHECK(calc_paste(&calc, "3") && !strcmp(calc_text(&calc), "3"), "pasting over an error shows \"%s\"", calc_text(&calc));

    for (int i = 0; i < 300000; i++) {                             /* any keys at all: nothing overflows, and the display always reads back as a number or is an error */
        static const char all[] = "0123456789..+-*/=%nrsibecCRPS0123456789";
        calc_key(&calc, key_of(all[rnd() % (sizeof all - 1)]));
        const char *t = calc_text(&calc); dec_t v;
        CHECK(strlen(t) < sizeof calc.text && strlen(calc.entry) < sizeof calc.entry - 1 && strlen(calc_expr(&calc)) < sizeof calc.expr - 1, "a buffer is full after random keys: \"%s\"", t);
        CHECK(calc.err ? calc.err >= CALC_DIV0 && calc.err <= CALC_OVERFLOW : dec_parse(t, &v), "the display shows \"%s\"", t);
        if (fails > 20) return;
    }
}

/* ---- Mines ---- */
static int mine_count(const mines_t *g) { int n = 0; for (int i = 0; i < g->w * g->h; i++) n += (g->cell[i] & MC_MINE) != 0; return n; }
static int count_of(const mines_t *g, int x, int y, int bit) {
    int n = 0;
    for (int dy = -1; dy <= 1; dy++) for (int dx = -1; dx <= 1; dx++)
        if ((dx || dy) && x + dx >= 0 && x + dx < g->w && y + dy >= 0 && y + dy < g->h && (g->cell[(y + dy) * g->w + x + dx] & bit)) n++;
    return n;
}
static void board_ok(const mines_t *g, const char *when) {
    int opened = 0, flags = 0;
    for (int i = 0; i < g->w * g->h; i++) {
        int x = i % g->w, y = i / g->w, c = g->cell[i];
        opened += (c & MC_OPEN) && !(c & MC_MINE); flags += (c & MC_FLAG) != 0;
        if (g->state != MS_READY && !(c & MC_MINE)) CHECK((c & MC_COUNT) == count_of(g, x, y, MC_MINE), "%s: cell %d,%d says %d mines, has %d", when, x, y, c & MC_COUNT, count_of(g, x, y, MC_MINE));
        if (c & MC_MINE) CHECK(!(c & MC_COUNT), "%s: a mine carries a count", when);
        CHECK(!((c & MC_OPEN) && (c & MC_FLAG)), "%s: cell %d,%d is open and flagged", when, x, y);
        if ((c & MC_OPEN) && (c & MC_MINE)) CHECK(g->state == MS_LOST, "%s: a mine is open in a game that is not lost", when);
    }
    CHECK(opened == g->opened, "%s: %d cells are open, the game counts %d", when, opened, g->opened);
    CHECK(flags == g->flags, "%s: %d flags are placed, the game counts %d", when, flags, g->flags);
    if (g->state != MS_READY) CHECK(mine_count(g) == g->mines, "%s: %d mines laid, %d wanted", when, mine_count(g), g->mines);
    if (g->state == MS_WON) CHECK(g->opened == g->w * g->h - g->mines && g->flags == g->mines && g->boom < 0, "%s: won with %d open, %d flags", when, g->opened, g->flags);
    if (g->state == MS_LOST) CHECK(g->boom >= 0 && (g->cell[g->boom] & MC_MINE) && (g->cell[g->boom] & MC_OPEN), "%s: lost without a mine that was stepped on", when);
    if (g->state == MS_PLAYING) CHECK(g->opened < g->w * g->h - g->mines && g->boom < 0, "%s: still playing with everything open", when);
}
static void closed_next_to_empty(const mines_t *g, const u8 *was_flagged) {               /* the opened area is complete: an open cell with no mines around it has no closed neighbour that is not flagged */
    for (int i = 0; i < g->w * g->h; i++) {
        int x = i % g->w, y = i / g->w;
        if (!(g->cell[i] & MC_OPEN) || (g->cell[i] & (MC_COUNT | MC_MINE))) continue;
        for (int dy = -1; dy <= 1; dy++) for (int dx = -1; dx <= 1; dx++) {
            int nx = x + dx, ny = y + dy;
            if (nx < 0 || ny < 0 || nx >= g->w || ny >= g->h) continue;
            if (was_flagged && was_flagged[ny * g->w + nx]) continue;          /* a flag keeps its cell closed while the area opens, and taking the flag off does not open it */
            CHECK(g->cell[ny * g->w + nx] & (MC_OPEN | MC_FLAG), "cell %d,%d next to the empty cell %d,%d stayed closed", nx, ny, x, y);
        }
    }
}
static u32 zero_rnd(void) { return 0; }
static u32 max_rnd(void) { return 0xFFFFFFFFu; }
static void test_mines(void) {
    static mines_t g, h; static u8 ever[MINES_MAX_W * MINES_MAX_H];
    mines_new(&g, 9, 9, 10);
    CHECK(g.w == 9 && g.h == 9 && g.mines == 10 && g.state == MS_READY && g.boom == -1 && !g.flags && !g.opened && !mine_count(&g), "a new game is not empty");
    mines_new(&g, 1, 1, 0); CHECK(g.w == 4 && g.h == 4 && g.mines == 1, "smallest board: %dx%d, %d mines", g.w, g.h, g.mines);
    mines_new(&g, 99, 99, 99999); CHECK(g.w == MINES_MAX_W && g.h == MINES_MAX_H && g.mines == g.w * g.h - 9, "largest board: %dx%d, %d mines", g.w, g.h, g.mines);
    mines_new(&g, 4, 4, 50); CHECK(g.mines == 7, "a 4x4 board takes %d mines, expected 7", g.mines);
    mines_new(&g, -5, 8, -3); CHECK(g.w == 4 && g.h == 8 && g.mines == 1, "negative sizes: %dx%d, %d mines", g.w, g.h, g.mines);

    mines_new(&g, 9, 9, 10);
    CHECK(!mines_reveal(&g, -1, 0, rnd) && !mines_reveal(&g, 9, 0, rnd) && !mines_reveal(&g, 0, 9, rnd) && !mines_flag(&g, 9, 9) && !mines_chord(&g, 4, 4) && g.state == MS_READY,
          "a move outside the board, or a chord before the first move, was accepted");
    CHECK(mines_flag(&g, 3, 3) && g.flags == 1 && !mines_reveal(&g, 3, 3, rnd) && g.state == MS_READY, "a flagged cell was opened");
    CHECK(mines_flag(&g, 3, 3) && g.flags == 0, "the flag did not come off");

    static u32 (*const gens[3])(void) = { rnd, zero_rnd, max_rnd };
    for (int t = 0; t < 30000 && fails < 20; t++) {               /* the first move, anywhere, with any generator and any density */
        int w = 4 + (int)(rnd() % 27), hh = 4 + (int)(rnd() % 21), n = t % 5 == 0 ? w * hh : 1 + (int)(rnd() % (u32)(w * hh)), sx = (int)(rnd() % (u32)w), sy = (int)(rnd() % (u32)hh);
        mines_new(&g, w, hh, n);
        CHECK(mines_reveal(&g, sx, sy, gens[t % 3]), "the first move was refused");
        CHECK(g.state == MS_PLAYING || g.state == MS_WON, "the first move lost the game");
        for (int dy = -1; dy <= 1; dy++) for (int dx = -1; dx <= 1; dx++) {
            int x = sx + dx, y = sy + dy;
            if (x >= 0 && y >= 0 && x < w && y < hh) CHECK((g.cell[y * w + x] & (MC_MINE | MC_OPEN)) == MC_OPEN, "%dx%d, %d mines: cell %d,%d by the first move %d,%d is %02x", w, hh, g.mines, x, y, sx, sy, g.cell[y * w + x]);
        }
        board_ok(&g, "after the first move"); closed_next_to_empty(&g, NULL);
    }

    int won = 0, lost = 0;
    for (int t = 0; t < 4000 && fails < 20; t++) {                /* whole games played at random, checked after every move */
        int w = 4 + (int)(rnd() % 13), hh = 4 + (int)(rnd() % 13);
        mines_new(&g, w, hh, 1 + (int)(rnd() % (u32)(w * hh / 5 + 1)));
        memset(ever, 0, sizeof ever);
        for (int move = 0; move < 4000 && g.state <= MS_PLAYING; move++) {
            int x = (int)(rnd() % (u32)w), y = (int)(rnd() % (u32)hh), kind = (int)(rnd() % 10), i = y * w + x;
            h = g;
            /* two games in three look first: they never step on a mine and only flag real ones, so they are won. The third plays blind and is lost. */
            bool peek = t % 3 != 0, mine = g.state == MS_PLAYING && (g.cell[i] & MC_MINE), changed = false;
            if (kind < 6) { if (!(peek && mine)) changed = mines_reveal(&g, x, y, rnd); }
            else if (kind < 8) changed = mines_chord(&g, x, y);
            else if (!peek || mine || (g.cell[i] & MC_FLAG)) { changed = mines_flag(&g, x, y); if (changed) ever[i] = 1; }
            CHECK(changed == (memcmp(&h, &g, sizeof g) != 0), "a move reported %s but the board %s", changed ? "a change" : "no change", changed ? "is the same" : "changed");
            for (int k = 0; k < w * hh; k++) {
                CHECK(!((h.cell[k] & MC_OPEN) && !(g.cell[k] & MC_OPEN)), "an open cell closed again");
                if (h.state != MS_READY) CHECK(((h.cell[k] ^ g.cell[k]) & (MC_MINE | MC_COUNT)) == 0, "the mines moved after the first move");
            }
            board_ok(&g, "during a game");
            if (g.state == MS_PLAYING) closed_next_to_empty(&g, ever);
        }
        won += g.state == MS_WON; lost += g.state == MS_LOST;
        h = g;                                                    /* a finished game does not change any more */
        if (g.state > MS_PLAYING) for (int k = 0; k < 50; k++) {
            int x = (int)(rnd() % (u32)w), y = (int)(rnd() % (u32)hh);
            CHECK(!mines_reveal(&g, x, y, rnd) && !mines_flag(&g, x, y) && !mines_chord(&g, x, y) && !memcmp(&h, &g, sizeof g), "a finished game accepted a move");
        }
    }
    CHECK(won > 100 && lost > 100, "the random games did not cover both endings: %d won, %d lost", won, lost);

    /* a board laid out by hand: the mines are in the left column, rows 0 and 2 */
    mines_new(&g, 5, 4, 2); g.state = MS_PLAYING;
    g.cell[0] = MC_MINE; g.cell[10] = MC_MINE; g.cell[1] = 1; g.cell[5] = 2; g.cell[6] = 2; g.cell[11] = 1; g.cell[15] = 1; g.cell[16] = 1;
    board_ok(&g, "hand-made board");
    CHECK(mines_reveal(&g, 4, 0, rnd) && g.opened == 16 && g.state == MS_PLAYING, "opening the empty corner opened %d cells, expected 16 (twelve empty ones and the four numbers beside them)", g.opened);
    CHECK((g.cell[1] & MC_OPEN) && (g.cell[6] & MC_OPEN) && (g.cell[11] & MC_OPEN) && (g.cell[16] & MC_OPEN) && !(g.cell[5] & MC_OPEN) && !(g.cell[15] & MC_OPEN), "the empty area stopped in the wrong place");
    CHECK(!mines_chord(&g, 1, 0), "a chord with no flags opened something");
    CHECK(mines_flag(&g, 0, 0) && !mines_chord(&g, 1, 1), "a chord on a 2 with one flag opened something");
    CHECK(mines_chord(&g, 1, 0) && (g.cell[5] & MC_OPEN) && g.opened == 17 && g.state == MS_PLAYING, "a chord on the 1 beside its flag did not open the cell below");
    CHECK(!mines_chord(&g, 1, 0), "the same chord again reported a change");
    CHECK(!mines_flag(&g, 1, 1) && !mines_reveal(&g, 1, 1, rnd), "an open cell took a flag or was opened twice");
    CHECK(mines_flag(&g, 0, 3) && mines_chord(&g, 1, 2) && g.state == MS_LOST && g.boom == 10, "a chord beside a wrong flag did not step on the mine (state %d, boom %d)", g.state, g.boom);
    CHECK((g.cell[10] & MC_OPEN) && !(g.cell[0] & MC_OPEN) && (g.cell[0] & MC_FLAG) && (g.cell[15] & MC_FLAG) && !(g.cell[15] & MC_OPEN), "what a lost game shows is wrong");
    board_ok(&g, "lost by a chord");

    mines_new(&g, 5, 4, 2); g.state = MS_PLAYING;
    g.cell[0] = MC_MINE; g.cell[10] = MC_MINE; g.cell[1] = 1; g.cell[5] = 2; g.cell[6] = 2; g.cell[11] = 1; g.cell[15] = 1; g.cell[16] = 1;
    mines_reveal(&g, 4, 0, rnd); mines_reveal(&g, 0, 1, rnd);
    CHECK(g.state == MS_PLAYING && mines_reveal(&g, 0, 3, rnd) && g.state == MS_WON && g.flags == 2 && (g.cell[0] & MC_FLAG) && (g.cell[10] & MC_FLAG) && !(g.cell[0] & MC_OPEN), "opening the last safe cell did not win");
    board_ok(&g, "won");
    mines_new(&g, 5, 4, 2); g.state = MS_PLAYING; g.cell[0] = MC_MINE; g.cell[10] = MC_MINE; g.cell[1] = 1; g.cell[5] = 2; g.cell[6] = 2; g.cell[11] = 1; g.cell[15] = 1; g.cell[16] = 1;
    CHECK(mines_reveal(&g, 0, 0, rnd) && g.state == MS_LOST && g.boom == 0 && (g.cell[10] & MC_OPEN) && !g.opened, "stepping on a mine");
}

/* ---- Image Viewer and System Monitor arithmetic ---- */
static void test_view(void) {
    int pan;
    CHECK(view_fit_zoom(1280, 800, 640, 400) == 500 && view_fit_zoom(1280, 800, 640, 800) == 500 && view_fit_zoom(1280, 800, 1280, 300) == 375, "fit of a large picture");
    CHECK(view_fit_zoom(100, 100, 640, 400) == 1000 && view_fit_zoom(640, 400, 640, 400) == 1000, "a picture that fits is enlarged");
    CHECK(view_fit_zoom(8192, 8192, 1, 1) == 1 && view_fit_zoom(8192, 1, 100, 100) == 12 && view_fit_zoom(1, 8192, 0, 0) == 1 && view_fit_zoom(0, 0, 100, 100) == 1000, "fit at the extremes");
    for (int i = 0; i < 100000; i++) {
        int iw = 1 + (int)(rnd() % 8192), ih = 1 + (int)(rnd() % 8192), vw = 1 + (int)(rnd() % 2000), vh = 1 + (int)(rnd() % 1200), z = view_fit_zoom(iw, ih, vw, vh);
        CHECK(z >= 1 && z <= 1000, "fit zoom %d", z);
        if (z > 1) CHECK(view_scaled(iw, z) <= vw && view_scaled(ih, z) <= vh, "%dx%d fitted into %dx%d at %d sticks out: %dx%d", iw, ih, vw, vh, z, view_scaled(iw, z), view_scaled(ih, z));
        /* and it is the largest such zoom: one step up, the picture's exact size (before it is rounded down to whole pixels) is wider or taller than the view */
        if (z < 1000) CHECK((i64)iw * (z + 1) > (i64)vw * 1000 || (i64)ih * (z + 1) > (i64)vh * 1000, "%dx%d in %dx%d could be larger than %d", iw, ih, vw, vh, z);
        int sc = 1 + (int)(rnd() % 70000), view = 1 + (int)(rnd() % 2000); pan = (int)(rnd() % 200000) - 100000;
        int at = view_place(sc, view, &pan);
        if (sc <= view) CHECK(pan == 0 && at >= 0 && at + sc <= view && at - (view - sc - at) >= -1 && at - (view - sc - at) <= 1, "a small picture is not centred: %d of %d at %d", sc, view, at);
        else CHECK(at == -pan && at <= 0 && at + sc >= view, "a large picture leaves a gap: %d in %d at %d", sc, view, at);
    }
    CHECK(view_scaled(8192, 8000) == 65536 && view_scaled(1, 1) == 1 && view_scaled(10, 500) == 5 && view_scaled(3, 333) == 1, "scaled sizes");
    CHECK(view_zoom_step(1000, 1) == 1500 && view_zoom_step(1000, -1) == 667 && view_zoom_step(8000, 1) == 8000 && view_zoom_step(50, -1) == 50 && view_zoom_step(24, -1) == 24 &&
          view_zoom_step(24, 1) == 50 && view_zoom_step(375, 1) == 500 && view_zoom_step(375, -1) == 333 && view_zoom_step(9000, -1) == 8000, "zoom steps");
    for (int z = 1; z <= 8000; z++) CHECK(view_zoom_step(z, 1) >= z && view_zoom_step(z, -1) <= z && (z >= 8000 || view_zoom_step(z, 1) > z) && (z <= 50 || view_zoom_step(z, -1) < z), "zoom step at %d", z);
    CHECK(busy_percent(0, 1000) == 100 && busy_percent(1000, 1000) == 0 && busy_percent(500, 1000) == 50 && busy_percent(995, 1000) == 1 && busy_percent(996, 1000) == 0 &&
          busy_percent(2000, 1000) == 0 && busy_percent(5, 0) == 0 && busy_percent(0, 0) == 0 && busy_percent(1, 3) == 67, "busy percentages");
    CHECK(busy_percent(1ULL << 62, (1ULL << 62) + (1ULL << 61)) == 33, "busy percentage of very long spans: %d", busy_percent(1ULL << 62, (1ULL << 62) + (1ULL << 61)));
}

/* ---- what the windows ask of the engines: keyboard keys of the calculator, zooming around a point ---- */
static void test_input(void) {
    static const int zs[] = { 50, 100, 250, 333, 500, 667, 1000, 1500, 2000, 3000, 4000, 8000 };
    CHECK(calc_key_of('7', 0) == '7' && calc_key_of('+', MOD_SHIFT) == '+' && calc_key_of(',', 0) == '.' && calc_key_of('\n', 0) == '=' && calc_key_of('\b', 0) == CK_BACK &&
          calc_key_of(K_DEL, 0) == CK_CE && calc_key_of(27, 0) == CK_CLEAR && calc_key_of(K_F9, 0) == CK_NEG && calc_key_of('@', MOD_SHIFT) == CK_SQRT &&
          calc_key_of('r', 0) == CK_INV && calc_key_of('q', 0) == CK_SQR, "keyboard keys of the calculator");
    CHECK(calc_key_of('p', MOD_CTRL) == CK_MADD && calc_key_of('q', MOD_CTRL) == CK_MSUB && calc_key_of('r', MOD_CTRL) == CK_MR && calc_key_of('l', MOD_CTRL) == CK_MC,
          "memory keys of the calculator");
    CHECK(!calc_key_of('7', MOD_CTRL) && !calc_key_of('7', MOD_ALT) && !calc_key_of('p', MOD_CTRL | MOD_ALT) && !calc_key_of('x', 0) && !calc_key_of(K_UP, 0) && !calc_key_of('c', MOD_CTRL),
          "keys that are not calculator keys");
    CHECK(view_anchor_pan(-300, 200, 1000, 2000) == 800 && view_anchor_pan(-300, 200, 1000, 500) == 50 && view_anchor_pan(40, 100, 500, 1000) == 20 &&
          view_anchor_pan(0, 0, 1000, 8000) == 0, "pan that keeps a point of the picture in place");
    for (int i = 0; i < 200000; i++) {
        int iw = 1 + (int)(rnd() % 8192), view = 1 + (int)(rnd() % 2000), z = zs[rnd() % 12], to = zs[rnd() % 12], anchor = (int)(rnd() % (u32)view);
        int sc = view_scaled(iw, z), pan = (int)(rnd() % (u32)(sc + 1)), at = view_place(sc, view, &pan), sc2 = view_scaled(iw, to);
        int pan2 = view_anchor_pan(at, anchor, z, to), kept = pan2, at2 = view_place(sc2, view, &kept);
        if (kept != pan2 || sc2 <= view) continue;                 /* the edge of the picture got in the way, or it is centred now */
        long long before = (long long)(anchor - at) * 1000 / z, after = (long long)(anchor - at2) * 1000 / to;     /* picture coordinates */
        CHECK(llabs(before - after) <= 1 + 1000 / MIN(z, to), "zoom %d to %d of %d in %d around %d moves the point from %lld to %lld", z, to, iw, view, anchor, before, after);
    }
}

/* ---- idle: timer counts, the panel clock's next change, missing input interrupts ---- */
static void test_idle(void) {
    CHECK(pit_count(0) == 1 && pit_count(1) == 2 && pit_count(1000) == 1194 && pit_count(54924) == 65535 && pit_count(54925) == 65535, "timer counts: %u %u %u %u %u",
          pit_count(0), pit_count(1), pit_count(1000), pit_count(54924), pit_count(54925));
    CHECK(pit_count(1000000) == PIT_MAX_COUNT && pit_count(1000001) == PIT_MAX_COUNT && pit_count(UINT64_MAX) == PIT_MAX_COUNT && pit_count(UINT64_MAX / 1000) == PIT_MAX_COUNT,
          "a sleep longer than the counter holds must take the longest count");
    for (u64 us = 0; us <= 60000; us++) {
        u64 n = pit_count(us);
        CHECK(n >= 1 && n <= PIT_MAX_COUNT, "the count for %llu us is out of range: %llu", (unsigned long long)us, (unsigned long long)n);
        if (n < PIT_MAX_COUNT) CHECK(n * 1000000 >= us * PIT_HZ, "the count for %llu us interrupts early: %llu", (unsigned long long)us, (unsigned long long)n);
        if (n > 1) CHECK((n - 1) * 1000000 < us * PIT_HZ, "the count for %llu us is longer than it needs to be: %llu", (unsigned long long)us, (unsigned long long)n);
    }
    for (int i = 0; i < 200000; i++) {
        u64 base = 1700000000ULL + rnd() % 100000000 + (u64)((int)(rnd() % 1681) - 840) * 60, now = (u64)rnd() * 37 + rnd() % 1000; bool secs = rnd() & 1;
        #define KEY(ms) (secs ? base + (ms) / 1000 : (base + (ms) / 1000) / 60)
        u64 next = clock_next_ms(now, base + now / 1000, secs);
        CHECK(next > now && next - now <= (secs ? 1000u : 60000u), "the clock's next change is %llu ms after %llu", (unsigned long long)(next - now), (unsigned long long)now);
        CHECK(KEY(next) != KEY(now), "the clock does not change at %llu (now %llu, %s)", (unsigned long long)next, (unsigned long long)now, secs ? "seconds" : "minutes");
        CHECK(KEY(next - 1) == KEY(now), "the clock changes before %llu (now %llu, %s)", (unsigned long long)next, (unsigned long long)now, secs ? "seconds" : "minutes");
        #undef KEY
    }
    irq_health_t h = { { 0, 0 } };
    CHECK(irq_health_ok(&h), "interrupts are trusted to begin with");
    for (int i = 0; i < IRQ_MISS_LIMIT - 1; i++) irq_health_polled(&h, 1);
    CHECK(irq_health_ok(&h), "%d polled finds are not enough to give up on interrupts", IRQ_MISS_LIMIT - 1);
    irq_health_irq(&h, 1);
    for (int i = 0; i < IRQ_MISS_LIMIT - 1; i++) irq_health_polled(&h, 1);
    CHECK(irq_health_ok(&h), "an interrupt must start the count again");
    irq_health_polled(&h, 1);
    CHECK(!irq_health_ok(&h), "%d polled finds in a row must give up on interrupts", IRQ_MISS_LIMIT);
    for (int i = 0; i < 1000; i++) irq_health_polled(&h, 1);
    CHECK(!irq_health_ok(&h) && h.missed[1] == IRQ_MISS_LIMIT && h.missed[0] == 0, "the count must stop at the limit and belong to one device: %d %d", h.missed[0], h.missed[1]);
    irq_health_irq(&h, 0);
    CHECK(!irq_health_ok(&h), "the keyboard's interrupt says nothing about the pointer's");
    irq_health_irq(&h, 1);
    CHECK(irq_health_ok(&h), "an interrupt from the device brings the trust back");
    for (int i = 0; i < IRQ_MISS_LIMIT; i++) irq_health_polled(&h, 0);
    CHECK(!irq_health_ok(&h), "the keyboard is watched as well");
}

/* ---- what a tick changed: the rectangle px_diff reports against the one found by looking at every pixel ---- */
static void test_diff(void) {
    int x = -7, y = -7, w = -7, h = -7;
    u32 *a = malloc(48 * 48 * 4), *b = malloc(48 * 48 * 4);
    for (int i = 0; i < 48 * 48; i++) a[i] = b[i] = rnd();
    CHECK(!px_diff(a, b, 48, 48, &x, &y, &w, &h) && x == -7 && y == -7 && w == -7 && h == -7, "two equal pictures must not differ, and nothing is reported for them");
    free(a); free(b);
    for (int i = 0; i < 300000; i++) {
        int pw = 1 + (int)(rnd() % 48), ph = 1 + (int)(rnd() % 48), n = (int)(rnd() % 6);
        a = malloc((size_t)pw * ph * 4); b = malloc((size_t)pw * ph * 4);          /* exactly as large as the picture: a read past it is caught by the sanitizer */
        for (int k = 0; k < pw * ph; k++) a[k] = b[k] = rnd() % 3;
        for (int k = 0; k < n; k++) { int cx = (int)(rnd() % (u32)pw), cy = (int)(rnd() % (u32)ph); b[cy * pw + cx] ^= 1u << (rnd() % 32); }   /* the same pixel twice may put it back */
        int x0 = pw, y0 = ph, x1 = -1, y1 = -1;
        for (int cy = 0; cy < ph; cy++) for (int cx = 0; cx < pw; cx++) if (a[cy * pw + cx] != b[cy * pw + cx]) {
            if (cx < x0) x0 = cx;
            if (cx > x1) x1 = cx;
            if (cy < y0) y0 = cy;
            if (cy > y1) y1 = cy;
        }
        bool got = px_diff(a, b, pw, ph, &x, &y, &w, &h);
        CHECK(got == (x1 >= 0), "%dx%d pictures with %d changes are reported as %s", pw, ph, n, got ? "different" : "the same");
        if (got && x1 >= 0) CHECK(x == x0 && y == y0 && w == x1 - x0 + 1 && h == y1 - y0 + 1, "the change in a %dx%d picture is %d,%d %dx%d, reported as %d,%d %dx%d",
                                  pw, ph, x0, y0, x1 - x0 + 1, y1 - y0 + 1, x, y, w, h);
        free(a); free(b);
    }
}

/* ---- the blinking caret: when it is lit and when it next changes ---- */
static void test_caret(void) {
    CHECK(caret_lit(1000, 1000) && caret_lit(1499, 1000) && !caret_lit(1500, 1000) && !caret_lit(1999, 1000) && caret_lit(2000, 1000), "a caret is lit for the first %d ms after it moved, then hidden for as long", BLINK_MS);
    CHECK(caret_next_ms(1000, 1000) == 1500 && caret_next_ms(1499, 1000) == 1500 && caret_next_ms(1500, 1000) == 2000, "next changes: %llu %llu %llu",
          (unsigned long long)caret_next_ms(1000, 1000), (unsigned long long)caret_next_ms(1499, 1000), (unsigned long long)caret_next_ms(1500, 1000));
    CHECK(caret_lit(5, 1000) && caret_next_ms(5, 1000) == 1500, "a caret moved after the clock was read is lit and changes %d ms after the move", BLINK_MS);
    for (int i = 0; i < 200000; i++) {
        u64 t0 = (u64)rnd() * 1000 + rnd() % 1000, now = t0 + rnd() % 100000, next = caret_next_ms(now, t0);
        CHECK(next > now && next - now <= BLINK_MS, "the caret's next change is %llu ms after %llu", (unsigned long long)(next - now), (unsigned long long)now);
        CHECK(caret_lit(next, t0) != caret_lit(now, t0), "the caret does not change at %llu (now %llu, moved at %llu)", (unsigned long long)next, (unsigned long long)now, (unsigned long long)t0);
        CHECK(caret_lit(next - 1, t0) == caret_lit(now, t0), "the caret changes before %llu (now %llu, moved at %llu)", (unsigned long long)next, (unsigned long long)now, (unsigned long long)t0);
    }
}

int main(void) {
    test_dec(); test_calc(); test_mines(); test_view(); test_input(); test_idle(); test_diff(); test_caret();
    printf("apptest: %s (%d checks, %d failed)\n", fails ? "FAIL" : "PASS", checks, fails);
    return fails != 0;
}
