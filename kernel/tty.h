/* KamenOS - what a Terminal window holds: the text that was printed, as lines of coloured cells, and the line being typed.
   Nothing here draws or reads keys (term.c does), so tools/ttytest.c runs it on a host. */
#pragma once
#include "k.h"

#define TTY_LINE_MAX 2048                        /* cells in one line; a longer one is continued on the next */
#define TC_CP(c) ((int)((c) & 0x1FFFFF))         /* a cell: its character, */
#define TC_FG(c) ((int)(((c) >> 21) & 31))       /* its colour: 0 the default, 1..8 the ANSI colours, 9..16 their bright forms, */
#define TC_BOLD(c) (((c) >> 26) & 1)             /* and whether it is bold */
typedef struct { u32 *c; int n, cap; } tline_t;
typedef struct {
    tline_t *l; int n, cap, max;                 /* lines as printed, not as wrapped; the last one is still being written. max: how many are kept */
    u32 *tail; int ntail, tailcap;               /* shown after the last line and not part of it: the line being typed */
    int dropped;                                 /* lines forgotten at the top so far; whoever remembers line numbers subtracts the difference */
    u32 attr; int esc, seqn, need, cp; bool cr; char seq[32];
} tty_t;
void tty_init(tty_t *t, int max_lines);
void tty_free(tty_t *t);
void tty_clear(tty_t *t);
/* UTF-8 text with \n, \r (the line starts over), \t, backspace and the colour sequences ESC [ ... m; other sequences are dropped */
void tty_write(tty_t *t, const char *s, int n);
void tty_tail(tty_t *t, const char *s, int n);
int tty_len(const tty_t *t, int line);           /* cells, with the tail for the last line */
u32 tty_cell(const tty_t *t, int line, int k);
/* Wrapped at cols cells. The last line always has room for a caret behind its last cell. */
int tty_rows(const tty_t *t, int cols);
bool tty_at(const tty_t *t, int cols, int row, int *line, int *off);   /* the line a screen row shows and the first cell on it; false below the text */
int tty_row_of(const tty_t *t, int cols, int line, int k);             /* the screen row of cell k of a line */
char *tty_text(const tty_t *t, int l0, int k0, int l1, int k1, int *len);   /* from cell k0 of line l0 up to cell k1 of l1, as UTF-8; kfree it */

/* ---- the line being typed: UTF-8, one line, positions in bytes ---- */
#define LE_MAX 4000
typedef struct { char *t; int len, cap, caret; } ledit_t;
void le_init(ledit_t *e);
void le_free(ledit_t *e);
void le_set(ledit_t *e, const char *s);          /* caret at the end */
void le_ins(ledit_t *e, const char *s, int n);   /* at the caret; control characters become spaces, what does not fit is left out */
void le_del(ledit_t *e, int a, int b);
int le_prev(const ledit_t *e, int i);
int le_next(const ledit_t *e, int i);
int le_wleft(const ledit_t *e, int i);           /* the start of the word before i; words are separated by blanks */
int le_wright(const ledit_t *e, int i);
int le_cells(const ledit_t *e, int bytes);       /* characters in the first bytes */
