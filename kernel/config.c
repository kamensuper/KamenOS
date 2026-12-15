/* KamenOS - settings: theme presets, defaults, and the /etc/kamenos.conf key=value file */
#include "desk.h"

#define CFG_PATH "/etc/kamenos.conf"
config_t cfg;
const char *theme_names[NTHEMES] = { "Granite", "Sandstone", "Slate", "Obsidian", "Basalt", "Classic", "High Contrast" };

struct preset {
    u32 accent, win_bg, win_fg, base_bg, base_fg, title1, title2, title_fg, ititle1, ititle2, ititle_fg, border, panel_bg, panel_fg, desk1, desk2;
    u8 title_h, border_w, radius, shadow, btn_style, btn_left, title_align, title_gloss, widget_radius, title_bold;
};
/* btn_style: 0 round coloured, 1 flat square, 2 glyph only, 3 bevelled.  title_align: 0 left, 1 centre, 2 right. */
static const struct preset presets[NTHEMES] = {
    { 0xA8554A, 0xE6E3DF, 0x242120, 0xFAF9F7, 0x1C1A19, 0x8C8782, 0x66615C, 0xFFFFFF, 0xD6D2CD, 0xC2BDB7, 0x6B6661, 0x4A4642, 0xD9D5D0, 0x242120, 0x4A4744, 0x1F1D1C, 26, 4, 3, 14, 1, 0, 0, 0, 2, 1 },
    { 0xA8602A, 0xEFE6D6, 0x2E2518, 0xFFFBF2, 0x2A2116, 0x93703F, 0x76562C, 0xFFFFFF, 0xE4D8C2, 0xD6C8AE, 0x7A6A52, 0x7A5A32, 0xE2D5BD, 0x2E2518, 0x8C6A3E, 0x3E2C16, 26, 3, 4, 12, 1, 0, 0, 1, 3, 1 },
    { 0x4F6D8A, 0xDDE2E6, 0x1B2128, 0xFFFFFF, 0x1B2128, 0x6C7F91, 0x4B5D6E, 0xFFFFFF, 0xCBD1D7, 0xB9C0C8, 0x5F6A75, 0x3A4651, 0xCDD4DA, 0x1B2128, 0x3F4F5E, 0x151C23, 24, 4, 3, 10, 1, 0, 0, 1, 2, 1 },
    { 0xC2413B, 0x1C1B1F, 0xE8E6EA, 0x121115, 0xE8E6EA, 0x4A3F52, 0x2C2531, 0xFFFFFF, 0x26232A, 0x221F26, 0x8A8590, 0x0B0A0D, 0x19171C, 0xE8E6EA, 0x2B2230, 0x08070A, 24, 3, 0, 12, 3, 1, 0, 1, 0, 1 },
    { 0xD9953F, 0x2D2F31, 0xE4E2DE, 0x1F2022, 0xE4E2DE, 0x45484B, 0x333537, 0xFFFFFF, 0x2E3032, 0x2B2D2F, 0x8F9296, 0x151617, 0x26282A, 0xE4E2DE, 0x2A2C2E, 0x0D0E0F, 26, 3, 4, 16, 1, 0, 0, 0, 3, 1 },
    { 0x000080, 0xC0C0C0, 0x000000, 0xFFFFFF, 0x000000, 0x000080, 0x1084D0, 0xFFFFFF, 0x808080, 0xB5B5B5, 0xC0C0C0, 0xC0C0C0, 0xC0C0C0, 0x000000, 0x008080, 0x008080, 20, 4, 0, 0, 3, 0, 0, 0, 0, 1 },
    { 0xFFFF00, 0x000000, 0xFFFFFF, 0x000000, 0xFFFFFF, 0xFFFF00, 0xFFFF00, 0x000000, 0x000000, 0x000000, 0xFFFFFF, 0xFFFFFF, 0x000000, 0xFFFFFF, 0x000000, 0x000000, 28, 4, 0, 0, 1, 0, 0, 0, 0, 1 },
};

enum { T_INT, T_COL, T_STR };
typedef struct { const char *key; u8 type; u16 off, size; int lo, hi; } cfield_t;
#define CI(n, lo, hi) { #n, T_INT, offsetof(config_t, n), sizeof(int), lo, hi }
#define CC(n) { #n, T_COL, offsetof(config_t, n), sizeof(u32), 0, 0 }
#define CS(n) { #n, T_STR, offsetof(config_t, n), sizeof(((config_t *)0)->n), 0, 0 }
static const cfield_t fields[] = {
    CI(theme, 0, NTHEMES - 1),
    CC(accent), CC(win_bg), CC(win_fg), CC(base_bg), CC(base_fg), CC(title1), CC(title2), CC(title_fg), CC(ititle1), CC(ititle2), CC(ititle_fg),
    CC(border), CC(panel_bg), CC(panel_fg), CC(desk1), CC(desk2),
    CI(font_face, 0, 2), CI(font_size, 10, 20), CI(title_bold, 0, 1), CI(title_h, 18, 40), CI(border_w, 1, 8), CI(radius, 0, 12), CI(shadow, 0, 24),
    CI(btn_style, 0, 3), CI(btn_left, 0, 1), CI(title_align, 0, 2), CI(title_gloss, 0, 1), CI(widget_radius, 0, 8),
    CI(panel_layout, 0, 3), CI(panel_h, 22, 48), CI(panel_alpha, 40, 100), CI(clock_24h, 0, 1), CI(clock_secs, 0, 1), CI(clock_date, 0, 1), CI(workspaces, 1, 6),
    CS(wallpaper), CI(wall_mode, 0, 4), CI(desk_icons, 0, 1), CI(icon_size, 32, 64),
    CI(focus_follows, 0, 1), CI(snap, 0, 1),
    CI(mouse_speed, 1, 20), CI(mouse_accel, 0, 1), CI(left_handed, 0, 1), CI(wheel_reverse, 0, 1), CI(cursor_scale, 1, 3), CI(cursor_dark, 0, 1), CI(dbl_ms, 200, 900),
    CI(rep_delay, 150, 1500), CI(rep_rate, 2, 60), CI(layout, 0, 2), CI(layout_alt, -1, 2),
    CI(brightness, 20, 100), CI(night, 0, 100), CI(gray, 0, 1), CI(tz, -720, 840),
    CI(term_scheme, 0, 3), CI(term_size, 10, 20), CI(ed_size, 10, 20), CI(ed_lines, 0, 1),
    CS(hostname), CS(homepage),
};

void cfg_theme(int preset) {
    const struct preset *p = &presets[CLAMP(preset, 0, NTHEMES - 1)];
    cfg.theme = CLAMP(preset, 0, NTHEMES - 1);
    const u32 *src = &p->accent; u32 *dst = &cfg.accent;             /* the 16 colours are laid out in the same order in both structs */
    for (int i = 0; i < 16; i++) dst[i] = src[i] | 0xFF000000u;
    cfg.title_h = p->title_h; cfg.border_w = p->border_w; cfg.radius = p->radius; cfg.shadow = p->shadow; cfg.btn_style = p->btn_style;
    cfg.btn_left = p->btn_left; cfg.title_align = p->title_align; cfg.title_gloss = p->title_gloss; cfg.widget_radius = p->widget_radius; cfg.title_bold = p->title_bold;
}
void cfg_defaults(void) {
    memset(&cfg, 0, sizeof cfg);
    cfg_theme(0);
    cfg.font_face = FACE_SANS; cfg.font_size = 13;
    cfg.panel_layout = 0; cfg.panel_h = 28; cfg.panel_alpha = 100; cfg.clock_24h = 1; cfg.clock_date = 1; cfg.workspaces = 4;
    strlcpy(cfg.wallpaper, "/usr/share/backgrounds/strata.bmp", sizeof cfg.wallpaper);
    cfg.wall_mode = 0; cfg.desk_icons = 1; cfg.icon_size = 48;
    cfg.snap = 1;
    cfg.mouse_speed = 10; cfg.mouse_accel = 1; cfg.cursor_scale = 1; cfg.dbl_ms = 450;
    cfg.rep_delay = 400; cfg.rep_rate = 30; cfg.layout = 0; cfg.layout_alt = 1;
    cfg.brightness = 100; cfg.tz = 0;
    cfg.term_size = 13; cfg.ed_size = 13; cfg.ed_lines = 1;
    strlcpy(cfg.hostname, "kamenos", sizeof cfg.hostname);
    strlcpy(cfg.homepage, "about:home", sizeof cfg.homepage);
}
void cfg_apply(void) {
    for (int i = 0; i < ARRAY_LEN(fields); i++) {
        void *p = (u8 *)&cfg + fields[i].off;
        if (fields[i].type == T_INT) { int *v = p; *v = CLAMP(*v, fields[i].lo, fields[i].hi); }
        else if (fields[i].type == T_COL) *(u32 *)p |= 0xFF000000u;
        else ((char *)p)[fields[i].size - 1] = 0;
    }
    if (!cfg.hostname[0]) strlcpy(cfg.hostname, "kamenos", sizeof cfg.hostname);
    kbd_layout = cfg.layout; kbd_layout_alt = cfg.layout_alt;
    kbd_set_repeat(cfg.rep_delay, cfg.rep_rate);
    gfx_set_filters(cfg.brightness, cfg.night, cfg.gray);
    tz_offset_min = cfg.tz;
}

/* strict parsers: a malformed value leaves the default in place */
static bool parse_int(const char *s, int *out) {
    bool neg = *s == '-'; long v = 0; int digits = 0;
    if (neg) s++;
    for (; *s >= '0' && *s <= '9'; s++, digits++) { v = v * 10 + (*s - '0'); if (v > 100000000) return false; }
    if (!digits || *s) return false;
    *out = (int)(neg ? -v : v);
    return true;
}
static bool parse_col(const char *s, u32 *out) {
    u32 v = 0; int digits = 0;
    if (*s == '#') s++;
    for (; *s; s++, digits++) {
        int d = *s >= '0' && *s <= '9' ? *s - '0' : *s >= 'a' && *s <= 'f' ? *s - 'a' + 10 : *s >= 'A' && *s <= 'F' ? *s - 'A' + 10 : -1;
        if (d < 0 || digits >= 6) return false;
        v = v << 4 | (u32)d;
    }
    if (digits != 6) return false;
    *out = v | 0xFF000000u;
    return true;
}
static void set_field(const char *key, const char *val) {
    for (int i = 0; i < ARRAY_LEN(fields); i++) {
        if (strcmp(fields[i].key, key)) continue;
        void *p = (u8 *)&cfg + fields[i].off;
        if (fields[i].type == T_INT) parse_int(val, p);
        else if (fields[i].type == T_COL) parse_col(val, p);
        else { memset(p, 0, fields[i].size); strlcpy(p, val, fields[i].size); }
        return;
    }
}
void cfg_load(void) {
    cfg_defaults();
    u32 len; char *text = vfs_read_all(CFG_PATH, &len);
    if (text) {
        for (char *l = text; *l;) {
            char *e = l; while (*e && *e != '\n') e++;
            char *next = *e ? e + 1 : e;
            while (e > l && (e[-1] == '\r' || e[-1] == ' ' || e[-1] == '\t')) e--;
            *e = 0;
            char *eq = strchr(l, '=');
            if (*l != '#' && eq) { *eq = 0; set_field(l, eq + 1); }
            l = next;
        }
        kfree(text);
    }
    cfg_apply();
}
int cfg_save(void) {
    size_t cap = 256 + (size_t)ARRAY_LEN(fields) * 160, n = 0;
    char *buf = kmalloc(cap);
    n += (size_t)ksnprintf(buf + n, cap - n, "# KamenOS settings. Edit with the Settings application, or by hand: one key=value per line.\n");
    for (int i = 0; i < ARRAY_LEN(fields); i++) {
        void *p = (u8 *)&cfg + fields[i].off;
        if (fields[i].type == T_INT) n += (size_t)ksnprintf(buf + n, cap - n, "%s=%d\n", fields[i].key, *(int *)p);
        else if (fields[i].type == T_COL) n += (size_t)ksnprintf(buf + n, cap - n, "%s=%06x\n", fields[i].key, *(u32 *)p & 0xFFFFFF);
        else n += (size_t)ksnprintf(buf + n, cap - n, "%s=%s\n", fields[i].key, (char *)p);
    }
    vfs_mkdir("/etc");
    int r = vfs_write_all(CFG_PATH, buf, (u32)n);
    kfree(buf);
    return r;
}
