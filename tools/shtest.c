/* Host test for the shell (kernel/sh.c) running against kernel/vfs.c and kernel/falsfs.c on two RAM volumes.
   Build: gcc -O1 -g -fsanitize=address,undefined -Wall -Wextra -Wno-unused-parameter -Ikernel tools/shtest.c kernel/sh.c kernel/vfs.c kernel/falsfs.c -o build/shtest */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "sh.h"
void *kmalloc(size_t n) { void *p = malloc(n ? n : 1); if (!p) abort(); return p; }
void *kmalloc_try(size_t n) { return malloc(n ? n : 1); }
void *kzalloc(size_t n) { return calloc(1, n ? n : 1); }
void *krealloc(void *p, size_t n) { return realloc(p, n ? n : 1); }
void kfree(void *p) { free(p); }
u64 clock_epoch(void) { return 1765195200; }                  /* 2025-12-08 12:00 */
int kvsnprintf(char *b, size_t c, const char *f, va_list ap) { return vsnprintf(b, c, f, ap); }
int ksnprintf(char *b, size_t c, const char *f, ...) { va_list ap; va_start(ap, f); int n = vsnprintf(b, c, f, ap); va_end(ap); return n; }
void epoch_to_date(u64 t, struct datetime *o) { memset(o, 0, sizeof *o); o->year = 2025; o->mon = 12; o->day = 8; o->hour = (int)(t / 3600 % 24); o->min = (int)(t / 60 % 60); }

static int rd(blkdev_t *d, u64 b, u32 n, void *buf) { memcpy(buf, (u8 *)d->priv + b * FFS_BS, (size_t)n * FFS_BS); return 0; }
static int wr(blkdev_t *d, u64 b, u32 n, const void *buf) { memcpy((u8 *)d->priv + b * FFS_BS, buf, (size_t)n * FFS_BS); return 0; }
static ffs_t *mk(blkdev_t *d, u64 blocks, const char *label) {
    memset(d, 0, sizeof *d); d->nblocks = blocks; d->read = rd; d->write = wr; d->priv = calloc(blocks, FFS_BS);
    return ffs_format(d, label) ? NULL : ffs_mount(d);
}

static sh_t S; static char out[1 << 16]; static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
static void strip(const char *in, char *o, size_t cap) {      /* drop colour sequences */
    size_t k = 0;
    for (; *in && k + 1 < cap; in++) {
        if (*in == 27) { while (*in && *in != 'm') in++; if (!*in) break; continue; }
        o[k++] = *in;
    }
    o[k] = 0;
}
static int run(const char *line) {
    int st = sh_run(&S, line);
    strip(S.term.p ? S.term.p : "", out, sizeof out);
    S.term.len = 0; if (S.term.p) S.term.p[0] = 0; S.term.full = false;
    return st;
}
/* run a line; its status and what it printed must be as given (want NULL: anything printed) */
static void t(const char *line, int want_st, const char *want) {
    int st = run(line);
    CHECK(st == want_st, "[%s] status %d, want %d (printed: %s)", line, st, want_st, out);
    if (want) CHECK(!strcmp(out, want), "[%s] printed\n---\n%s---\nwant\n---\n%s---", line, out, want);
}
static void has(const char *line, int want_st, const char *needle) {
    int st = run(line);
    CHECK(st == want_st, "[%s] status %d, want %d (printed: %s)", line, st, want_st, out);
    CHECK(strstr(out, needle), "[%s] printed %s, which lacks %s", line, out, needle);
}
static char *file(const char *p) { u32 n; return vfs_read_all(p, &n); }
static void fis(const char *p, const char *want) {
    char *d = file(p);
    CHECK(d && !strcmp(d, want), "%s holds [%s], want [%s]", p, d ? d : "(missing)", want);
    free(d);
}
static bool exists(const char *p) { ffs_stat_t st; return !vfs_stat(p, &st); }
static void put(const char *p, const char *d) { vfs_write_all(p, d, (u32)strlen(d)); }
static bool stop_job(void *ctx) { return --*(int *)ctx == 0; }

static int x_hello(sh_t *s, int argc, char **argv, sh_io_t *io) { sb_puts(io->out, "hello from an added command\n"); return 3; }
static const sh_cmd_t extra[] = { { "hello", "hello", "An added command.", x_hello } };

int main(void) {
    setvbuf(stdout, NULL, _IONBF, 0);
    static blkdev_t d0, d1;
    ffs_t *root = mk(&d0, 4096, "root"), *disk = mk(&d1, 1024, "disk");
    if (!root || !disk) { printf("format failed\n"); return 1; }
    vfs_mount("/", root);
    vfs_mkdir("/home");
    sh_init(&S, NULL); S.extra = extra; S.nextra = 1;
    CHECK(!strcmp(S.cwd, "/home"), "starts in %s", S.cwd);
    /* A normal desktop boot has just the RAM root, no secondary mount. */
    put("/home/keep", "intact");
    t("rm -r /", 1, NULL);
    fis("/home/keep", "intact");
    vfs_unlink("/home/keep");
    vfs_mount("/disk", disk);

    /* words, quotes, escapes, variables */
    t("echo hello   world", 0, "hello world\n");
    t("echo 'a  b' \"c  d\" e\\ f", 0, "a  b c  d e f\n");
    t("echo -n x; echo y", 0, "xy\n");
    t("echo -e 'a\\tb\\nc'", 0, "a\tb\nc\n");
    t("X=42; echo $X ${X}z \"$X\" '$X'", 0, "42 42z 42 $X\n");
    t("echo $NOPE end", 0, "end\n");
    t("echo \"$NOPE\" end", 0, " end\n");
    t("echo ~ ~/x a~", 0, "/home /home/x a~\n");
    t("echo a#b # a comment", 0, "a#b\n");
    t("false; echo $?; true; echo $?", 0, "1\n0\n");
    t("echo 'unclosed", 2, NULL); CHECK(strstr(out, "quote is not closed"), "%s", out);

    /* files */
    t("mkdir docs && cd docs && pwd", 0, "/home/docs\n");
    t("echo one > a.txt; echo two >> a.txt; cat a.txt", 0, "one\ntwo\n");
    fis("/home/docs/a.txt", "one\ntwo\n");
    t("echo replaced > a.txt; cat a.txt", 0, "replaced\n");
    t("cat < a.txt", 0, "replaced\n");
    t("cat missing.txt", 1, "cat: missing.txt: no such file or directory\n");
    t("cat missing.txt 2> err.txt; cat err.txt", 0, "cat: missing.txt: no such file or directory\n");
    t("cat missing.txt a.txt > both.txt 2>&1; cat both.txt", 0, "cat: missing.txt: no such file or directory\nreplaced\n");
    t("cat missing.txt 2>/dev/null; echo st=$?", 0, "st=1\n");
    t("echo x > /dev/null", 0, "");
    t("cat < nothere", 1, NULL);
    t("cat < nothere > a.txt", 1, NULL);
    fis("/home/docs/a.txt", "replaced\n");
    t("touch unexpected > .", 1, NULL);
    t("touch unexpected > missing/out", 1, NULL);
    CHECK(!exists("/home/docs/unexpected"), "command ran despite invalid output target");
    t("cd .. > where.txt", 0, "");
    CHECK(exists("/home/docs/where.txt") && !exists("/home/where.txt"), "redirection followed cd");
    t("rm docs/where.txt; cd docs", 0, "");
    t("echo > ", 2, NULL);
    t("cd ..; ls docs", 0, "a.txt  both.txt  err.txt\n");
    t("ls -1 docs", 0, "a.txt\nboth.txt\nerr.txt\n");
    t("ls docs | cat", 0, "a.txt\nboth.txt\nerr.txt\n");
    t("touch docs/.hidden; ls docs | wc -l; ls -a docs | wc -l", 0, "3\n4\n");
    has("ls -l docs", 0, "-         9  2025-12-08");
    t("mkdir -p deep/er/est && ls deep/er", 0, "est\n");
    t("mkdir deep", 1, "mkdir: deep: already exists\n");
    t("mkdir -p deep", 0, "");
    t("cp docs/a.txt copy.txt && cat copy.txt", 0, "replaced\n");
    t("cp docs copy2", 1, NULL); CHECK(strstr(out, "cp -r"), "%s", out);
    t("cp -r docs docs2 && ls docs2", 0, "a.txt  both.txt  err.txt\n");
    t("cp -r docs docs/inner", 1, NULL); CHECK(strstr(out, "inside itself"), "%s", out);
    t("mv copy.txt moved.txt && cat moved.txt && test ! -e copy.txt", 0, "replaced\n");
    t("echo new > target.txt; mv moved.txt target.txt; cat target.txt", 0, "replaced\n");
    t("mv target.txt deep && ls deep", 0, "er  target.txt\n");
    t("mv deep/target.txt /disk/t.txt && cat /disk/t.txt && test ! -e deep/target.txt", 0, "replaced\n");
    t("rm docs2", 1, NULL); CHECK(strstr(out, "rm -r"), "%s", out);
    t("rm -r docs2 && test -d docs2 || echo gone", 0, "gone\n");
    t("rm -f nothing; echo $?", 0, "0\n");
    t("rm nothing", 1, "rm: nothing: no such file or directory\n");
    t("rmdir deep", 1, "rmdir: deep: directory not empty\n");
    t("rm -r /disk", 1, NULL); CHECK(strstr(out, "mounted") && exists("/disk/t.txt"), "%s", out);
    t("rm -r /", 1, NULL); CHECK(exists("/home") && exists("/disk/t.txt"), "rm -r / removed something");
    t("rmdir /disk", 1, NULL);
    t("mv /disk /home/x", 1, NULL);
    t("mkdir emptydir; echo keep > existing; mv emptydir existing", 1, NULL);
    CHECK(exists("/home/emptydir"), "moving a folder onto a file lost the folder");
    fis("/home/existing", "keep\n");
    t("rm -rf emptydir existing", 0, "");
    t("touch t1 t2 && ls t?", 0, "t1  t2\n");
    t("stat t1 | head -2", 0, "    Name: /home/t1\n    Type: file\n");
    t("cd /nope", 1, "cd: /nope: no such file or directory\n");
    t("cd t1", 1, "cd: t1: not a directory\n");
    t("cd /disk; cd -; cd", 0, "/home\n");
    t("cd /; cd home/docs; pwd; cd; pwd", 0, "/home/docs\n/home\n");
    t("echo hi > docs", 1, NULL); CHECK(strstr(out, "is a folder"), "%s", out);

    /* globs */
    t("echo docs/*.txt", 0, "docs/a.txt docs/both.txt docs/err.txt\n");
    t("echo docs/[ab]*", 0, "docs/a.txt docs/both.txt\n");
    t("echo d*/", 0, "deep/ docs/\n");
    t("echo /h*/d*s/e*", 0, "/home/docs/err.txt\n");
    t("echo nomatch*", 0, "nomatch*\n");
    t("echo 'docs/*' docs/\\*", 0, "docs/* docs/*\n");
    t("cd docs; echo *; echo .*; cd ..", 0, "a.txt both.txt err.txt\n.hidden\n");
    t("cat docs/a*", 0, "replaced\n");

    /* pipes */
    t("printf 2>/dev/null; echo 'c\nb\na' | sort", 0, "a\nb\nc\n");
    t("seq 5 | tail -n 2", 0, "4\n5\n");
    t("seq 10 | head -3", 0, "1\n2\n3\n");
    t("seq 3 | sort -r | head -n 1", 0, "3\n");
    t("seq 12 | grep 1 | wc -l", 0, "4\n");
    t("echo 'b\na\nb\nb\nc' | sort | uniq -c", 0, "      1 a\n      3 b\n      1 c\n");
    t("echo 'x:y:z' | cut -d : -f 2,3", 0, "y:z\n");
    t("echo hello | tr a-z A-Z", 0, "HELLO\n");
    t("echo hello | tr -d l", 0, "heo\n");
    t("echo abc | rev", 0, "cba\n");
    t("echo 'one two three' | wc -w", 0, "3\n");
    t("echo 10 9 100 | tr ' ' '\\n' | sort -n", 0, "9\n10\n100\n");
    t("seq 3 | tee docs/tee.txt | wc -l; cat docs/tee.txt", 0, "3\n1\n2\n3\n");
    t("echo a b | xargs echo got", 0, "got a b\n");
    t("ls docs | grep txt | xargs echo", 0, "a.txt both.txt err.txt tee.txt\n");
    t("echo hi | cat - docs/a.txt", 0, "hi\nreplaced\n");
    t("seq 3 | sort > docs/s.txt; cat docs/s.txt", 0, "1\n2\n3\n");
    t("cat docs/a.txt | grep nope; echo $?", 0, "1\n");
    t("cat docs/nope | cat", 0, "cat: docs/nope: no such file or directory\n");
    t("echo x | nosuchcmd | cat", 0, NULL);                  /* a pipe's status is its last command's */ CHECK(strstr(out, "command not found"), "%s", out);
    t("echo x |", 2, "kamenos: | needs a command after it\n");
    t("| echo x", 2, "kamenos: | needs a command before it\n");
    t("echo x | | cat", 2, NULL);
    t("seq 2 | ! grep 3", 0, "");

    /* && || ; and ! */
    t("true && echo yes", 0, "yes\n");
    t("false && echo yes", 1, "");
    t("false || echo no", 0, "no\n");
    t("true || echo no", 0, "");
    t("false && echo a || echo b", 0, "b\n");
    t("true && false || echo c; echo d", 0, "c\nd\n");
    t("false; true && echo after-semi", 0, "after-semi\n");
    t("test -f docs/a.txt && echo file", 0, "file\n");
    t("[ -d docs ] && [ 3 -lt 10 ] && echo ok", 0, "ok\n");
    t("[ abc = abc ] && [ x != y ] && echo eq", 0, "eq\n");
    t("[ -z '' ] && [ -n x ] && echo zn", 0, "zn\n");
    t("! false && echo negated", 0, "negated\n");
    t("[ 1 -eq x ]", 2, NULL);
    t("test 1 -lt", 2, NULL);
    t("echo a &&", 2, "kamenos: && needs a command after it\n");
    t("|| echo a", 2, NULL);
    t("echo a ;; echo b", 0, "a\nb\n");
    t("; echo lead;", 0, "lead\n");
    t("sleep 1 &", 2, NULL); CHECK(strstr(out, "background"), "%s", out);

    /* text tools on files */
    put("/home/notes.txt", "Apple pie\nbanana\nCherry\napple tart\n");
    t("grep apple notes.txt", 0, "apple tart\n");
    t("grep -i apple notes.txt", 0, "Apple pie\napple tart\n");
    t("grep -n -v apple notes.txt", 0, "1:Apple pie\n2:banana\n3:Cherry\n");
    t("grep -c a notes.txt", 0, "2\n");
    t("grep '^b.*a$' notes.txt", 0, "banana\n");
    t("grep 'C[a-z]*y' notes.txt", 0, "Cherry\n");
    t("grep 'an+a' notes.txt", 0, "banana\n");
    t("grep -l pie notes.txt docs/a.txt", 0, "notes.txt\n");
    t("grep -r replaced docs", 0, "docs/a.txt:replaced\ndocs/both.txt:replaced\n");
    t("grep zzz notes.txt", 1, "");
    t("grep x nothere", 2, NULL);
    t("sort -f notes.txt", 0, "Apple pie\napple tart\nbanana\nCherry\n");
    t("sort notes.txt | head -1", 0, "Apple pie\n");
    t("wc notes.txt", 0, "      4       6      35 notes.txt\n");
    t("wc -l notes.txt docs/a.txt", 0, "      4 notes.txt\n      1 docs/a.txt\n      5 total\n");
    t("cat -n docs/s.txt", 0, "     1  1\n     2  2\n     3  3\n");
    t("cut -c 1-3 notes.txt", 0, "App\nban\nChe\napp\n");
    t("head -n 1 notes.txt docs/a.txt", 0, "Apple pie\n");
    t("echo hi | hexdump", 0, "00000000  68 69 0a                                          |hi.|\n");
    t("find docs -name '*.txt' | sort", 0, "docs/a.txt\ndocs/both.txt\ndocs/err.txt\ndocs/s.txt\ndocs/tee.txt\n");
    t("find . -type d -maxdepth 1 | sort", 0, ".\n./deep\n./docs\n");
    t("find /disk", 0, "/disk\n/disk/t.txt\n");
    has("tree deep", 0, "\xE2\x94\x94\xE2\x94\x80\xE2\x94\x80 er");
    has("tree deep", 0, "2 folders, 0 files");
    has("du -s docs", 0, "\tdocs\n");
    has("df -h", 0, "/disk\n");
    t("basename /a/b/c.txt .txt; dirname /a/b/c.txt; dirname c; realpath ../x", 0, "c\n/a/b\n.\n/x\n");
    t("seq 3 1", 0, "");
    t("seq 2 2 7", 0, "2\n4\n6\n");
    t("seq 5 -2 1", 0, "5\n3\n1\n");
    t("seq 1 0 3", 1, NULL);
    t("cat", 2, NULL); CHECK(strstr(out, "nothing to read"), "%s", out);
    t("ls -z", 2, NULL); CHECK(strstr(out, "no option -z"), "%s", out);

    /* scripts, sh -c, variables, extra commands, help */
    put("/home/s.sh", "echo start\r\nN=7\nfalse || echo recovered\nexit 4\necho never\n");
    t("sh s.sh; echo status=$? N=$N", 0, "start\nrecovered\nstatus=4 N=7\n");
    t("./s.sh | head -1", 0, "start\n");
    t("sh -c 'echo inner; exit 5'; echo after=$?", 0, "inner\nafter=5\n");
    CHECK(!S.want_exit, "exit inside sh -c closed the terminal");
    put("/home/loop.sh", "sh loop.sh\n");
    t("sh loop.sh", 1, NULL); CHECK(strstr(out, "8 deep"), "%s", out);
    t("export A=1 B=two; env | grep '^[AB]='", 0, "A=1\nB=two\n");
    t("unset A; echo [$A]", 0, "[]\n");
    t("export 1bad=x", 1, NULL);
    t("hello | wc -l", 0, "1\n");
    t("hello", 3, "hello from an added command\n");
    t("type ls hello nope", 1, NULL);
    has("help", 0, "  grep ");
    has("help", 0, "  hello ");
    run("help");
    {   /* the command list is in name order, added commands among the rest */
        char prev[32] = "", cur[32]; int listed = 0, sorted = 1;
        for (char *l = strstr(out, "\n  "); l && l[1] == ' ' && l[2] == ' '; l = strchr(l + 1, '\n')) {
            if (l[3] == ' ') continue;                          /* the rest of a description that did not fit on its line */
            if (sscanf(l + 3, "%31s", cur) != 1) break;
            if (listed++ && strcmp(prev, cur) >= 0) sorted = 0;
            strcpy(prev, cur);
        }
        CHECK(sorted && listed > 40, "help lists %d commands, in order: %d", listed, sorted);
    }
    for (int cols = 20; cols <= 120; cols += 25) {   /* help fits the window: no line is wider, and no word is cut */
        int widest = 0, n = 0; S.cols = cols; run("help");
        for (char *l = out, *e; (e = strchr(l, '\n')); l = e + 1) { int w = sh_u8width(l, (int)(e - l)); if (w > widest) widest = w; n++; }
        CHECK(widest <= cols && n > 45, "help at %d columns has a line of %d", cols, widest);
        static char flat[sizeof out]; size_t k = 0;         /* the same text with each line break and its indent as one space: the words must all be whole */
        for (const char *q = out; *q; ) { if (*q == '\n') { while (*q == '\n' || *q == ' ') q++; flat[k++] = ' '; } else flat[k++] = *q++; }
        flat[k] = 0;
        CHECK(strstr(flat, "-f ignoring case. ") && strstr(flat, "a | b (b reads what a prints), a && b (b only if a worked)") && strstr(flat, "Up and Down go through the history. "),
              "help at %d columns cut a word:\n%s", cols, out);
    }
    S.cols = 30; run("help"); CHECK(strstr(out, "  wc        Count lines, words\n            and bytes.\n"), "wrapped description:\n%s", out);
    t("help | grep '^  sort '", 0, "  sort      Print lines in order: -r backwards, -n by number, -u once each, -f ignoring case.\n");   /* piped: one line each */
    S.cols = 80;
    has("help grep", 0, "usage: grep");
    t("help nope", 1, NULL);
    t("nosuch arg", 127, NULL);
    t("docs", 127, NULL);
    t("./docs", 126, NULL);
    t("clear", 0, ""); CHECK(S.want_clear, "clear did not ask for a clear"); S.want_clear = false;
    t("exit 9", 9, ""); CHECK(S.want_exit, "exit did not ask to close"); S.want_exit = false;
    t("echo a; exit; echo b", 0, "a\n"); S.want_exit = false;

    /* ls in columns for the terminal, one per line elsewhere */
    vfs_mkdir("/home/many");
    for (int i = 0; i < 30; i++) { char p[64]; snprintf(p, sizeof p, "/home/many/file%02d", i); vfs_write_all(p, "", 0); }
    S.cols = 40;
    run("ls many");
    { int lines = 0; for (char *p = out; *p; p++) lines += *p == '\n'; CHECK(lines == 6, "30 names in 40 columns took %d lines:\n%s", lines, out); }
    CHECK(!strncmp(out, "file00  file06  file12  file18  file24\n", 39), "column order:\n%s", out);
    put("/home/many/a-much-longer-name", "");
    run("ls many"); CHECK(!strncmp(out, "a-much-longer-name  file10  file21\nfile00              file11", 59), "uneven columns:\n%s", out);   /* 18+6+6 wide; 4 columns would need 42 */
    run("ls many | wc -l"); CHECK(!strcmp(out, "31\n"), "%s", out);

    /* history and completion */
    sh_hist_add(&S, "echo one"); sh_hist_add(&S, "echo one"); sh_hist_add(&S, "  "); sh_hist_add(&S, "ls");
    CHECK(S.nhist == 2, "history has %d entries, want 2", S.nhist);
    fis("/home/.history", "echo one\nls\n");
    { sh_t s2; sh_init(&s2, "/home"); sh_hist_load(&s2); CHECK(s2.nhist == 2 && !strcmp(s2.hist[1], "ls"), "reloaded %d", s2.nhist); sh_free(&s2); }
    char ins[256]; sbuf_t list = { 0 }; int n;
    n = sh_complete(&S, "ec", 2, ins, sizeof ins, &list); CHECK(n == 1 && !strcmp(ins, "ho "), "ec -> %d [%s]", n, ins);
    n = sh_complete(&S, "cat no", 6, ins, sizeof ins, &list); CHECK(n == 1 && !strcmp(ins, "tes.txt "), "no -> %d [%s]", n, ins);
    n = sh_complete(&S, "cd do", 5, ins, sizeof ins, &list); CHECK(n == 1 && !strcmp(ins, "cs/"), "do -> %d [%s]", n, ins);
    n = sh_complete(&S, "cat docs/", 9, ins, sizeof ins, &list); CHECK(n == 5 && !ins[0] && list.len, "docs/ -> %d [%s]", n, ins);
    list.len = 0;
    n = sh_complete(&S, "cat docs/b", 10, ins, sizeof ins, &list); CHECK(n == 1 && !strcmp(ins, "oth.txt "), "docs/b -> [%s]", ins);
    n = sh_complete(&S, "cat many/f", 10, ins, sizeof ins, &list); CHECK(n == 30 && !strcmp(ins, "ile"), "many/f -> %d [%s]", n, ins);
    n = sh_complete(&S, "ls | so", 7, ins, sizeof ins, &list); CHECK(n == 2 && !strcmp(ins, "") , "so -> %d [%s]", n, ins);   /* sort, source */
    n = sh_complete(&S, "cat ~/no", 8, ins, sizeof ins, &list); CHECK(n == 1 && !strcmp(ins, "tes.txt "), "~/no -> [%s]", ins);
    put("/home/my file.txt", "x");
    n = sh_complete(&S, "cat my", 6, ins, sizeof ins, &list); CHECK(n == 1 && !strcmp(ins, "\\ file.txt "), "my -> [%s]", ins);
    t("cat my\\ file.txt; echo", 0, "x\n");
    n = sh_complete(&S, "cat 'my", 7, ins, sizeof ins, &list); CHECK(n == 1 && !strcmp(ins, " file.txt' "), "'my -> [%s]", ins);
    n = sh_complete(&S, "zz", 2, ins, sizeof ins, &list); CHECK(n == 0, "zz -> %d", n);
    sb_free(&list);

    /* more commands; what they must print was taken from the GNU tools on the build machine (/tmp/gen.py at the time) */
    t("mkdir nc", 0, "");
    vfs_write_all("/home/nc/a.txt", "apple\nbanana\ncherry\ndate\n", 25);
    vfs_write_all("/home/nc/b.txt", "apple\nblueberry\ncherry\ndate\nelder\n", 34);
    vfs_write_all("/home/nc/c.txt", "x\n\ny\n", 5);
    vfs_write_all("/home/nc/t.txt", "a\tb\n\tlong word\tz\n", 17);
    vfs_write_all("/home/nc/s.bin", "ab\x01hello\x02xyz\x03longer text\n\x04" "four", 30);
    vfs_write_all("/home/nc/p.txt", "one\ntwo\nthree\nfour\nfive\nsix\n", 28);
    vfs_write_all("/home/nc/q.txt", "zero\none\nthree\nFOUR\nfive\nsix\nseven\n", 35);
    t("tac nc/a.txt", 0, "date\ncherry\nbanana\napple\n");
    t("seq 3 | tac", 0, "3\n2\n1\n");
    t("nl nc/c.txt", 0, "     1\tx\n       \n     2\ty\n");
    t("fold -w 3 nc/a.txt", 0, "app\nle\nban\nana\nche\nrry\ndat\ne\n");
    t("expand nc/t.txt", 0, "a       b\n        long word       z\n");
    t("paste nc/a.txt nc/b.txt", 0, "apple\tapple\nbanana\tblueberry\ncherry\tcherry\ndate\tdate\n\telder\n");
    t("paste -d , nc/a.txt nc/b.txt nc/c.txt", 0, "apple,apple,x\nbanana,blueberry,\ncherry,cherry,y\ndate,date,\n,elder,\n");
    t("comm nc/a.txt nc/b.txt", 0, "\t\tapple\nbanana\n\tblueberry\n\t\tcherry\n\t\tdate\n\telder\n");
    t("comm -12 nc/a.txt nc/b.txt", 0, "apple\ncherry\ndate\n");
    t("comm -3 nc/a.txt nc/b.txt", 0, "banana\n\tblueberry\n\telder\n");
    t("comm -23 nc/a.txt nc/b.txt", 0, "banana\n");
    t("diff nc/a.txt nc/b.txt", 1, "2c2\n< banana\n---\n> blueberry\n4a5\n> elder\n");
    t("diff nc/b.txt nc/a.txt", 1, "2c2\n< blueberry\n---\n> banana\n5d4\n< elder\n");
    t("diff nc/a.txt nc/a.txt", 0, "");
    t("diff -q nc/a.txt nc/b.txt", 1, "Files nc/a.txt and nc/b.txt differ\n");
    t("diff nc/p.txt nc/q.txt", 1, "0a1\n> zero\n2d2\n< two\n4c4\n< four\n---\n> FOUR\n6a7\n> seven\n");
    t("diff nc/q.txt nc/p.txt", 1, "1d0\n< zero\n2a2\n> two\n4c4\n< FOUR\n---\n> four\n7d6\n< seven\n");
    t("diff nc/c.txt nc/a.txt", 1, "1,3c1,4\n< x\n< \n< y\n---\n> apple\n> banana\n> cherry\n> date\n");
    t("seq 5 | diff - nc/c.txt", 1, "1,5c1,3\n< 1\n< 2\n< 3\n< 4\n< 5\n---\n> x\n> \n> y\n");
    t("cmp nc/a.txt nc/b.txt", 1, "nc/a.txt nc/b.txt differ: char 8, line 2\n");
    t("cmp nc/a.txt nc/a.txt", 0, "");
    t("cmp -s nc/a.txt nc/b.txt", 1, "");
    t("md5sum nc/a.txt", 0, "ca4ab6b3e6bdc3e5cf556a12049090a8  nc/a.txt\n");
    t("sha256sum nc/a.txt nc/b.txt", 0, "e9fcb817f8b335b9bbdf3ac8459b9876aaccc97d15740b23cbbf9acd09586650  nc/a.txt\nb2f71d9f0047f84efc4c8d31fbd0588515cac224ac7cabc01082599973eec0ff  nc/b.txt\n");
    t("cksum nc/a.txt", 0, "3064777568 25 nc/a.txt\n");
    t("seq 1000 | md5sum", 0, "53d025127ae99ab79e8502aae2d9bea6  -\n");
    t("seq 1000 | sha256sum", 0, "67d4ff71d43921d5739f387da09746f405e425b07d727e4c69d029461d1f051f  -\n");
    t("seq 1000 | cksum", 0, "1830648734 3893\n");
    t("seq 14 | md5sum", 0, "91aa56e1e59478af510ed3c66d5fbaad  -\n");
    t("seq 22 | sha256sum", 0, "a28bd7bc951b1286d9462fc11cf77ebbaac80966e9bcd3cac74aed2b950e390a  -\n");
    t("seq 23 | sha256sum", 0, "46f42a523234c4b2fe58b3ed744eaf3699d25b070c61525350d9ab90a1afdd8b  -\n");
    t("base64 nc/a.txt", 0, "YXBwbGUKYmFuYW5hCmNoZXJyeQpkYXRlCg==\n");
    t("seq 40 | base64", 0, "MQoyCjMKNAo1CjYKNwo4CjkKMTAKMTEKMTIKMTMKMTQKMTUKMTYKMTcKMTgKMTkKMjAKMjEKMjIK\nMjMKMjQKMjUKMjYKMjcKMjgKMjkKMzAKMzEKMzIKMzMKMzQKMzUKMzYKMzcKMzgKMzkKNDAK\n");
    t("seq 40 | base64 | base64 -d | tail -n 2", 0, "39\n40\n");
    t("echo -n ab | base64", 0, "YWI=\n");
    t("echo -n a | base64", 0, "YQ==\n");
    t("echo YWI= | base64 -d", 0, "ab");
    t("printf '%5d|%-5s|%x|%X|%03d\\n' 42 ab 255 255 7", 0, "   42|ab   |ff|FF|007\n");
    t("printf '%s-%s\\n' a b c d", 0, "a-b\nc-d\n");
    t("printf 'no newline'", 0, "no newline");
    t("printf '%s\\t%c%%\\n' word xyz", 0, "word\tx%\n");
    t("printf '%d\\n'", 0, "0\n");
    t("expr 2 + 3 \"*\" 4", 0, "14\n");
    t("expr 7 / 2", 0, "3\n");
    t("expr 7 % 3", 0, "1\n");
    t("expr 1 - 1", 1, "0\n");
    t("expr \"(\" 2 + 3 \")\" \"*\" 4", 0, "20\n");
    t("expr 5 \">\" 3", 0, "1\n");
    t("expr 5 \"<=\" 3", 1, "0\n");
    t("expr 0 - 9", 0, "-9\n");
    t("factor 360 97 1", 0, "360: 2 2 2 3 3 5\n97: 97\n1:\n");
    t("factor 999999999989", 0, "999999999989: 999999999989\n");
    t("strings nc/s.bin", 0, "hello\nlonger text\nfour\n");
    t("strings -n 3 nc/s.bin", 0, "hello\nxyz\nlonger text\nfour\n");
    t("cmp nc/a.txt nc/c.txt", 1, "nc/a.txt nc/c.txt differ: char 1, line 1\n");
    t("echo apple > nc/short.txt; cmp nc/short.txt nc/a.txt", 1, "cmp: nc/short.txt ends first\n");
    t("cmp nc/a.txt nc/nope", 2, NULL);
    t("diff nc/a.txt nc/nope", 2, NULL);
    t("diff -q nc/a.txt nc/a.txt && echo same", 0, "same\n");
    t("cal", 0, "   December 2025\nMo Tu We Th Fr Sa Su\n 1  2  3  4  5  6  7\n 8  9 10 11 12 13 14\n15 16 17 18 19 20 21\n22 23 24 25 26 27 28\n29 30 31\n");
    t("cal 2 2024", 0, "   February 2024\nMo Tu We Th Fr Sa Su\n          1  2  3  4\n 5  6  7  8  9 10 11\n12 13 14 15 16 17 18\n19 20 21 22 23 24 25\n26 27 28 29\n");
    t("cal 2 1900 | tail -n 1", 0, "26 27 28\n");
    t("cal 2026 | wc -l", 0, "98\n");                       /* 12 x 2 heading lines, 63 week rows, 11 blank lines */
    t("cal 13 2026", 2, NULL);
    t("file nc nc/a.txt nc/s.bin", 0, "nc: folder\nnc/a.txt: text\nnc/s.bin: data\n");
    t("touch nc/e; file nc/e; file nc/nope", 1, NULL);
    CHECK(strstr(out, "nc/e: empty\n"), "%s", out);
    t("whoami; hostname", 0, NULL); { char w[80]; snprintf(w, sizeof w, "%s\n%s\n", S.user, S.host); CHECK(!strcmp(out, w), "%s", out); }
    t("printenv PWD", 0, "/home\n");
    t("printenv NOPE", 1, "");
    t("expr 1 / 0", 2, NULL);
    t("expr 2 +", 2, NULL);
    t("expr 2 3", 2, NULL);
    t("expr -9223372036854775807 - 1 / -1", 0, NULL);        /* no overflow trap */
    t("printf '%q' x", 2, NULL);
    t("printf '%d\\n' abc", 1, NULL);
    t("factor 0", 1, NULL);
    t("fold -w 0 nc/a.txt", 2, NULL);
    t("comm nc/a.txt", 2, NULL);
    t("tac", 2, NULL);
    t("echo '@@@' | base64 -d", 1, NULL);
    t("seq 300 > nc/n1; seq 300 | grep -v 7 > nc/n2; diff nc/n1 nc/n2 | grep -c '^<'", 0, "57\n");
    t("diff nc/n2 nc/n1 | grep -c '^>'", 0, "57\n");
    t("diff nc/n1 nc/n2 | grep -c '^>'", 1, "0\n");
    t("help diff", 0, NULL);

    /* a pipe carrying a lot, and output that is too big */
    put("/home/original", "keep");
    int budget = 6;
    S.ctx = &budget; S.yield = stop_job;
    t("seq 100000 | sort > original; touch unexpected", 130, "");
    CHECK(S.cancelled && !exists("/home/unexpected"), "cancellation did not stop the rest of the line");
    S.yield = NULL; S.ctx = NULL; S.cancelled = false;
    fis("/home/original", "keep");
    has("seq 1000000 > original", 1, "4 MiB");
    fis("/home/original", "keep");
    t("seq 100000 | wc -l", 0, "100000\n");
    t("seq 100000 | tail -n 1", 0, "100000\n");
    t("seq 100000 > /home/big.txt; wc -c big.txt", 0, " 588895 big.txt\n");
    t("seq 2000000 | wc -l", 0, NULL);                         /* stopped at the 4 MiB limit; says so */
    CHECK(strstr(out, "4 MiB"), "no note about the limit: %s", out);
    t("cat big.txt big.txt big.txt big.txt big.txt big.txt big.txt big.txt > /disk/full.txt", 1, NULL);   /* /disk is 4 MiB */
    CHECK(strstr(out, "no space") || strstr(out, "4 MiB"), "%s", out);
    CHECK(!exists("/disk/full.txt"), "a failed write left a file behind");

    S.fs_dirty = false;
    t("ls >/dev/null", 0, ""); CHECK(!S.fs_dirty, "ls marked the filesystem changed");
    t("touch zz", 0, ""); CHECK(S.fs_dirty, "touch did not mark the filesystem changed");

    sh_free(&S);
    printf("shtest: %d checks, %d failed\n", checks, fails);
    return fails != 0;
}
