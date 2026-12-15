/* Host test for the Terminal's text (kernel/tty.c).
   Build: gcc -O1 -g -fsanitize=address,undefined -Wall -Wextra -Ikernel tools/ttytest.c kernel/tty.c -o build/ttytest */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "tty.h"
void *kmalloc(size_t n) { return malloc(n ? n : 1); }
void *kzalloc(size_t n) { return calloc(1, n ? n : 1); }
void *krealloc(void *p, size_t n) { return realloc(p, n ? n : 1); }
void kfree(void *p) { free(p); }
int utf8_enc(char *o, int cp) {                  /* as in kernel/lib.c */
    if (cp < 0x80) { o[0] = (char)cp; return 1; }
    if (cp < 0x800) { o[0] = (char)(0xC0 | (cp >> 6)); o[1] = (char)(0x80 | (cp & 63)); return 2; }
    o[0] = (char)(0xE0 | (cp >> 12)); o[1] = (char)(0x80 | ((cp >> 6) & 63)); o[2] = (char)(0x80 | (cp & 63)); return 3;
}
static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
static tty_t T;
static void w(const char *s) { tty_write(&T, s, (int)strlen(s)); }
static void all_is(const char *want) {
    int n; char *g = tty_text(&T, 0, 0, T.n - 1, 1 << 30, &n);
    CHECK(!strcmp(g, want) && n == (int)strlen(want), "text is [%s], want [%s]", g, want);
    free(g);
}
int main(void) {
    int line, off;
    tty_init(&T, 1000);
    CHECK(T.n == 1 && tty_rows(&T, 80) == 1, "an empty terminal has one row");
    w("hello\nworld"); all_is("hello\nworld");
    CHECK(T.n == 2 && tty_len(&T, 0) == 5 && TC_CP(tty_cell(&T, 1, 4)) == 'd', "two lines");
    w("\n"); all_is("hello\nworld\n");
    /* colour */
    w("\x1b[1;34mdir\x1b[0m x \x1b[31me\x1b[39mf\x1b[95mg");
    CHECK(TC_FG(tty_cell(&T, 2, 0)) == 5 && TC_BOLD(tty_cell(&T, 2, 0)), "bold blue");
    CHECK(TC_FG(tty_cell(&T, 2, 4)) == 0 && !TC_BOLD(tty_cell(&T, 2, 4)), "reset");
    CHECK(TC_FG(tty_cell(&T, 2, 6)) == 2 && TC_FG(tty_cell(&T, 2, 7)) == 0 && TC_FG(tty_cell(&T, 2, 8)) == 14, "red, default, bright magenta");
    w("\x1b[0m\x1b[2J\x1b[10;5H\x1b]"); all_is("hello\nworld\ndir x efg");      /* other sequences print nothing */
    /* a sequence split over two writes */
    tty_clear(&T); tty_write(&T, "a\x1b[3", 4); tty_write(&T, "2mb", 3);
    CHECK(TC_FG(tty_cell(&T, 0, 1)) == 3 && tty_len(&T, 0) == 2, "split sequence");
    /* UTF-8, also split, and bytes that are not UTF-8 */
    tty_clear(&T); tty_write(&T, "\xD0", 1); tty_write(&T, "\xBFр\xE2\x82\xAC", 6);
    CHECK(tty_len(&T, 0) == 3 && TC_CP(tty_cell(&T, 0, 0)) == 0x43F && TC_CP(tty_cell(&T, 0, 2)) == 0x20AC, "utf-8 cells: %d", tty_len(&T, 0));
    all_is("пр€");
    tty_clear(&T); w("a\xFFz\xD0z\xF0\x9F\x98\x80z\x80"); all_is("a?z?z?z?");
    /* tab, backspace, carriage return */
    tty_clear(&T); w("ab\tc\t\td"); CHECK(tty_len(&T, 0) == 25 && TC_CP(tty_cell(&T, 0, 8)) == 'c' && TC_CP(tty_cell(&T, 0, 24)) == 'd', "tabs: %d", tty_len(&T, 0));
    tty_clear(&T); w("abc\b\bX\b\b\b\b\bq"); all_is("q");
    tty_clear(&T); w("10%\r20%\r\nnext\r"); all_is("20%\nnext"); w("\n"); all_is("20%\nnext\n");
    /* wrapping */
    tty_clear(&T); w("0123456789\n\nabcdefghij0123456789xyz\n12345");
    CHECK(tty_rows(&T, 10) == 1 + 1 + 3 + 1, "rows at 10: %d", tty_rows(&T, 10));
    CHECK(tty_at(&T, 10, 4, &line, &off) && line == 2 && off == 20, "row 4 is line %d from %d", line, off);
    CHECK(tty_at(&T, 10, 5, &line, &off) && line == 3 && off == 0 && !tty_at(&T, 10, 6, &line, &off) && !tty_at(&T, 10, -1, &line, &off), "last row");
    CHECK(tty_row_of(&T, 10, 2, 0) == 2 && tty_row_of(&T, 10, 2, 9) == 2 && tty_row_of(&T, 10, 2, 10) == 3 && tty_row_of(&T, 10, 2, 99) == 4 && tty_row_of(&T, 10, 3, 5) == 5, "row_of");
    w("67890"); CHECK(tty_rows(&T, 10) == 7 && tty_row_of(&T, 10, 3, 10) == 6, "a full last line has a row for the caret: %d", tty_rows(&T, 10));
    CHECK(tty_rows(&T, 0) > 0, "no columns");
    /* the tail */
    tty_clear(&T); w("$ "); tty_tail(&T, "ls -l \xD1\x84", 8);
    CHECK(tty_len(&T, 0) == 9 && TC_CP(tty_cell(&T, 0, 8)) == 0x444 && TC_CP(tty_cell(&T, 0, 9)) == ' ', "tail cells: %d", tty_len(&T, 0));
    all_is("$ ls -l ф"); CHECK(tty_rows(&T, 3) == 4, "tail wraps: %d", tty_rows(&T, 3));
    tty_tail(&T, "a\xD0z\xE2\x82", 5); CHECK(tty_len(&T, 0) == 2 + 3 && TC_CP(tty_cell(&T, 0, 3)) == '?' && TC_CP(tty_cell(&T, 0, 4)) == 'z', "broken tail: %d", tty_len(&T, 0));
    tty_tail(&T, "ls -l \xD1\x84", 8);
    w("out\nmore"); CHECK(tty_len(&T, 0) == 5 && tty_len(&T, 1) == 4 + 7, "the tail stays behind the last line");
    tty_tail(&T, "", 0); all_is("$ out\nmore");
    /* parts */
    tty_clear(&T); w("alpha\nbeta\ngamma");
    { int n; char *g = tty_text(&T, 0, 2, 2, 3, &n); CHECK(!strcmp(g, "pha\nbeta\ngam"), "part [%s]", g); free(g);
      g = tty_text(&T, 1, 1, 1, 3, &n); CHECK(!strcmp(g, "et") && n == 2, "part [%s]", g); free(g);
      g = tty_text(&T, 1, 3, 1, 3, &n); CHECK(n == 0, "empty part"); free(g);
      g = tty_text(&T, 0, 99, 1, 0, &n); CHECK(!strcmp(g, "\n"), "past the end [%s]", g); free(g); }
    /* long lines and the line limit */
    tty_clear(&T); for (int i = 0; i < TTY_LINE_MAX + 5; i++) w("x");
    CHECK(T.n == 2 && tty_len(&T, 0) == TTY_LINE_MAX && tty_len(&T, 1) == 5, "a very long line is continued: %d lines", T.n);
    tty_clear(&T); int d0 = T.dropped;
    for (int i = 0; i < 5000; i++) { char b[32]; snprintf(b, sizeof b, "line %d\n", i); w(b); }
    CHECK(T.n > 900 && T.n <= 1000 + 256, "kept %d lines", T.n);
    { char b[32], *g = tty_text(&T, 0, 0, 0, 99, NULL); snprintf(b, sizeof b, "line %d", T.dropped - d0); CHECK(!strcmp(g, b), "first kept line is [%s], want [%s]", g, b); free(g);
      g = tty_text(&T, T.n - 2, 0, T.n - 2, 99, NULL); CHECK(!strcmp(g, "line 4999"), "last line [%s]", g); free(g); }
    tty_free(&T);

    /* the line being typed */
    ledit_t e; le_init(&e);
    le_ins(&e, "echo  hello мир", 18); CHECK(e.len == 18 && e.caret == 18 && le_cells(&e, e.len) == 15, "typed %d bytes", e.len);
    CHECK(le_prev(&e, 18) == 16 && le_prev(&e, 0) == 0 && le_next(&e, 12) == 14 && le_next(&e, 18) == 18, "characters");
    CHECK(le_wleft(&e, 18) == 12 && le_wleft(&e, 12) == 6 && le_wleft(&e, 6) == 0 && le_wleft(&e, 0) == 0, "word left");
    CHECK(le_wright(&e, 0) == 4 && le_wright(&e, 4) == 11 && le_wright(&e, 11) == 18, "word right");
    e.caret = 6; le_ins(&e, "big\n", 4); CHECK(!strcmp(e.t, "echo  big hello мир") && e.caret == 10, "insert [%s]", e.t);
    e.caret = 12; le_del(&e, 4, 10); CHECK(!strcmp(e.t, "echohello мир") && e.caret == 6, "delete before the caret [%s] %d", e.t, e.caret);
    e.caret = 5; le_del(&e, 4, 9); CHECK(!strcmp(e.t, "echo мир") && e.caret == 4, "delete around the caret [%s] %d", e.t, e.caret);
    le_del(&e, 3, 99); le_del(&e, -5, 1); CHECK(!strcmp(e.t, "ch") && e.caret == 2, "clamped delete [%s] %d", e.t, e.caret);
    le_set(&e, "new"); CHECK(!strcmp(e.t, "new") && e.caret == 3, "set");
    { char *big = malloc(LE_MAX + 100); memset(big, 'a', LE_MAX + 100); le_set(&e, ""); le_ins(&e, big, LE_MAX + 100); CHECK(e.len == LE_MAX && !e.t[e.len], "full: %d", e.len);
      le_ins(&e, "b", 1); CHECK(e.len == LE_MAX, "nothing more fits"); free(big);
      le_del(&e, 0, 3); le_ins(&e, "жжж", 6); CHECK(e.len == LE_MAX - 1 && (u8)e.t[e.len - 1] == 0xB6 && e.caret == e.len, "cut between characters: %d", e.len); }
    le_free(&e);
    printf("ttytest: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
