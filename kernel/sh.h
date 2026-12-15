/* KamenOS - the command shell behind the Terminal. It never touches the screen: whatever a command line prints is
   appended to sh_t.term and the Terminal window shows it. Host-tested by tools/shtest.c. */
#pragma once
#include "desk.h"

#define SH_OUT_MAX (4u << 20)                    /* the most one command may print, or one pipe may carry */
typedef struct { char *p; u32 len, cap; bool full; } sbuf_t;
void sb_put(sbuf_t *b, const char *s, int n);
void sb_puts(sbuf_t *b, const char *s);
void sb_printf(sbuf_t *b, const char *fmt, ...) __attribute__((format(printf, 2, 3)));
void sb_free(sbuf_t *b);

typedef struct sh sh_t;
/* in: what the previous command of a pipe printed, or the file named with <; has_in is false when there is neither.
   tty: out goes straight to the Terminal, so a command may lay its output out for the screen (ls in columns) */
typedef struct { const char *in; u32 inlen; bool has_in, tty; sbuf_t *out, *err; bool skip_output; } sh_io_t;
typedef int (*sh_fn)(sh_t *s, int argc, char **argv, sh_io_t *io);
typedef struct { const char *name, *usage, *help; sh_fn fn; } sh_cmd_t;

#define SH_HIST 500
#define SH_VARS 32
struct sh {
    char cwd[256], oldpwd[256], home[64], user[32], host[32];
    int status, cols, depth;
    sbuf_t term;                                 /* printed and not yet shown; the Terminal takes it and empties it */
    const sh_cmd_t *extra; int nextra;           /* commands the kernel adds (uname, ps, open...); kept out of sh.c so it runs on a host */
    char *hist[SH_HIST]; int nhist;
    struct { char name[24], val[232]; } vars[SH_VARS]; int nvars;
    bool want_clear, want_exit, fs_dirty;        /* requests to the Terminal, and a note that files changed */
    void *ctx;
    bool (*yield)(void *ctx);                    /* command checkpoint: true requests cancellation */
    bool cancelled;
};

void sh_init(sh_t *s, const char *cwd);
void sh_free(sh_t *s);
int sh_run(sh_t *s, const char *line);           /* runs a whole command line; returns its exit status */
void sh_hist_add(sh_t *s, const char *line);     /* also appended to ~/.history */
void sh_hist_load(sh_t *s);
void sh_tilde(sh_t *s, char *out, size_t cap);   /* the working folder, with the home folder shown as ~ */
const char *sh_var(sh_t *s, const char *name);   /* NULL when unset */
/* Tab completion of the word that ends at byte `cur` of `line`. Writes what to insert at the cursor into ins and returns
   the number of candidates; when several remain and none can be extended, their names are put in list, one per line. */
int sh_complete(sh_t *s, const char *line, int cur, char *ins, int cap, sbuf_t *list);
int sh_u8width(const char *s, int n);            /* code points in n bytes */
