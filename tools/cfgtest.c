/* Host test for kernel/config.c: defaults and presets are in range, save/load round-trips, hostile files are survived. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdarg.h>
#include "desk.h"
void *kmalloc(size_t n) { return malloc(n); }
void *kmalloc_try(size_t n) { return malloc(n); }
void kfree(void *p) { free(p); }
u64 clock_epoch(void) { return 1; }
int ksnprintf(char *b, size_t c, const char *f, ...) { va_list ap; va_start(ap, f); int n = vsnprintf(b, c, f, ap); va_end(ap); return n; }
int kbd_layout, kbd_layout_alt, tz_offset_min;
static int got_delay, got_rate, got_bright, got_night, got_gray;
void kbd_set_repeat(int d, int r) { got_delay = d; got_rate = r; }
void gfx_set_filters(int b, int n, int g) { got_bright = b; got_night = n; got_gray = g; }
static int rd(blkdev_t *d, u64 b, u32 n, void *buf) { memcpy(buf, (u8 *)d->priv + b * FFS_BS, (size_t)n * FFS_BS); return 0; }
static int wr(blkdev_t *d, u64 b, u32 n, const void *buf) { memcpy((u8 *)d->priv + b * FFS_BS, buf, (size_t)n * FFS_BS); return 0; }
static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)
static void put(const char *text) { int r = vfs_write_all("/etc/kamenos.conf", text, (u32)strlen(text)); CHECK(r == 0, "writing test config: %d", r); }
int main(void) {
    static blkdev_t dev; dev.nblocks = 1024; dev.read = rd; dev.write = wr; dev.priv = calloc(dev.nblocks, FFS_BS);
    CHECK(ffs_format(&dev, "t") == 0, "format"); ffs_t *fs = ffs_mount(&dev); CHECK(fs, "mount"); vfs_mount("/", fs);
    config_t a, b;

    cfg_load();                                                   /* no file at all */
    cfg_defaults(); a = cfg; cfg_apply();
    CHECK(!memcmp(&a, &cfg, sizeof cfg), "the defaults are changed by clamping, so some default is out of range");
    CHECK(kbd_layout == cfg.layout && kbd_layout_alt == cfg.layout_alt && tz_offset_min == cfg.tz && got_delay == cfg.rep_delay && got_rate == cfg.rep_rate &&
          got_bright == cfg.brightness && got_night == cfg.night && got_gray == cfg.gray, "apply did not push the values to the drivers");
    for (int t = 0; t < NTHEMES; t++) {
        cfg_defaults(); cfg_theme(t); a = cfg; cfg_apply();
        CHECK(!memcmp(&a, &cfg, sizeof cfg), "preset %d (%s) has a value outside the allowed range", t, theme_names[t]);
        CHECK(cfg.theme == t && (cfg.win_bg >> 24) == 0xFF && cfg.win_bg != cfg.win_fg, "preset %d colours", t);
    }

    cfg_defaults(); cfg_theme(4);                                 /* round trip with non-default values in every kind of field */
    cfg.accent = 0xFF123456; cfg.tz = -300; cfg.layout_alt = -1; cfg.night = 35; cfg.workspaces = 6; cfg.font_face = 2; cfg.radius = 0; cfg.cursor_scale = 3;
    memset(cfg.hostname, 0, sizeof cfg.hostname); strcpy(cfg.hostname, "box");
    memset(cfg.wallpaper, 0, sizeof cfg.wallpaper); strcpy(cfg.wallpaper, "/home/My Pictures/a = b.bmp");
    memset(cfg.homepage, 0, sizeof cfg.homepage);                 /* an empty string must survive too */
    cfg_apply(); a = cfg;
    CHECK(cfg_save() == 0, "save");
    cfg_defaults(); cfg_load(); b = cfg;
    CHECK(!memcmp(&a, &b, sizeof a), "settings changed across save and load");
    if (memcmp(&a, &b, sizeof a)) for (size_t i = 0; i < sizeof a; i++) if (((u8 *)&a)[i] != ((u8 *)&b)[i]) { printf("  first difference at byte offset %zu\n", i); break; }
    CHECK(tz_offset_min == -300 && kbd_layout_alt == -1 && got_night == 35, "loaded values not pushed to the drivers");
    u32 len = 0; char *text = vfs_read_all("/etc/kamenos.conf", &len);
    CHECK(text && strstr(text, "accent=123456\n") && strstr(text, "tz=-300\n") && strstr(text, "wallpaper=/home/My Pictures/a = b.bmp\n") && strstr(text, "homepage=\n"), "saved file text");
    int lines = 0; for (u32 i = 0; text && i < len; i++) lines += text[i] == '\n';
    free(text);

    char longname[400]; memset(longname, 'h', sizeof longname - 1); longname[sizeof longname - 1] = 0;
    char *bad = malloc(4096);
    snprintf(bad, 4096, "\n\n=\n==x\nnonsense line\n#theme=3\nunknown_key=5\ntheme=99\nborder_w=-7\nfont_size=abc\nrep_rate=\ntitle_h=30x\npanel_h=99999999999999999999\n"
             "accent=zzzzzz\nwin_bg=12345\nwin_fg=#0a0B0c\nbase_bg=1234567\ntz=-9999\r\nlayout_alt=-1  \r\nnight=50\r\nhostname=%s\nhomepage=http://example.org/a=b\ncursor_scale=2", longname);
    put(bad); free(bad);
    cfg_defaults(); a = cfg; cfg_load();
    CHECK(cfg.theme == NTHEMES - 1, "out-of-range theme should clamp to the last preset, got %d", cfg.theme);
    CHECK(cfg.border_w == 1 && cfg.tz == -720, "negative values should clamp: border_w %d, tz %d", cfg.border_w, cfg.tz);
    CHECK(cfg.font_size == a.font_size && cfg.rep_rate == a.rep_rate && cfg.title_h == a.title_h && cfg.panel_h == a.panel_h, "malformed numbers should keep the defaults: %d %d %d %d", cfg.font_size, cfg.rep_rate, cfg.title_h, cfg.panel_h);
    CHECK(cfg.accent == a.accent && cfg.win_bg == a.win_bg && cfg.base_bg == a.base_bg, "malformed colours should keep the defaults");
    CHECK(cfg.win_fg == 0xFF0A0B0C, "a #-prefixed mixed-case colour should parse, got %08x", cfg.win_fg);
    CHECK(cfg.layout_alt == -1 && cfg.night == 50, "CRLF and trailing blanks should be trimmed: layout_alt %d, night %d", cfg.layout_alt, cfg.night);
    CHECK(strlen(cfg.hostname) == sizeof cfg.hostname - 1, "an overlong string should be truncated to fit, got length %zu", strlen(cfg.hostname));
    CHECK(!strcmp(cfg.homepage, "http://example.org/a=b"), "a value containing '=' should be kept whole, got %s", cfg.homepage);
    CHECK(cfg.cursor_scale == 2, "the last line has no newline and should still be read, got %d", cfg.cursor_scale);

    put("hostname=\n"); cfg_load();
    CHECK(!strcmp(cfg.hostname, "kamenos"), "an empty hostname should fall back to the default");
    CHECK(vfs_write_all("/etc/kamenos.conf", "", 0) == 0, "truncate"); cfg_defaults(); a = cfg; cfg_load();
    CHECK(!memcmp(&a, &cfg, sizeof cfg), "an empty file should give the defaults");
    if (fails) printf("cfgtest: %d FAILED\n", fails); else printf("cfgtest: PASS (%d settings lines saved, config_t is %zu bytes)\n", lines, sizeof cfg);
    return fails != 0;
}
