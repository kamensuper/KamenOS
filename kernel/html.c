/* A small flow layout for the basic HTML used by FrogFind and its reader.
   Runs and strings have fixed budgets; no scripts, frames or active content. */
#include "html.h"

static bool space(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
static int lower(int c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static int entity(const char *s, int n) {
    static const struct { const char *s; int cp; } known[] = {
        {"amp",38},{"lt",60},{"gt",62},{"quot",34},{"apos",39},{"nbsp",32},{"copy",169},
        {"ndash",8211},{"mdash",8212},{"hellip",8230},{"lsquo",8216},{"rsquo",8217},
        {"ldquo",8220},{"rdquo",8221},{"bull",8226},{"laquo",171},{"raquo",187}
    };
    if (n && *s == '#') {
        int i = 1, cp = 0, base = 10;
        if (i < n && lower(s[i]) == 'x') { base = 16; i++; }
        for (; i < n; i++) {
            int c = lower(s[i]), d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : 16;
            if (d >= base) return 0;
            cp = cp * base + d;
            if (cp > 65535) return '?';
        }
        return cp >= 32 ? cp : ' ';
    }
    for (int i = 0; i < ARRAY_LEN(known); i++) if ((int)strlen(known[i].s) == n && !strncmp(known[i].s, s, n)) return known[i].cp;
    return 0;
}
static int decode(char *out, int cap, const char *s, const char *end) {
    int n = 0;
    while (s < end && n < cap - 1) {
        if (*s == '&') {
            const char *e = s + 1;
            while (e < end && e - s <= 12 && *e != ';') e++;
            int cp = e < end && *e == ';' ? entity(s + 1, e - s - 1) : 0;
            if (cp) {
                char enc[4]; int l = utf8_enc(enc, cp);
                if (n + l >= cap) break;
                memcpy(out + n, enc, l); n += l; s = e + 1; continue;
            }
        }
        out[n++] = *s++;
    }
    out[n] = 0; return n;
}
static bool attr(const char *p, const char *end, const char *name, char *dst, size_t cap) {
    dst[0] = 0;
    while (p < end) {
        while (p < end && (space(*p) || *p == '/')) p++;
        const char *key = p;
        while (p < end && !space(*p) && *p != '=') p++;
        int n = p - key;
        while (p < end && space(*p)) p++;
        if (p == end || *p != '=') continue;
        p++; while (p < end && space(*p)) p++;
        char q = p < end && (*p == '\'' || *p == '"') ? *p++ : 0;
        const char *val = p;
        while (p < end && (q ? *p != q : !space(*p))) p++;
        int i = 0; while (i < n && name[i] && name[i] == lower(key[i])) i++;
        if (i == n && !name[i]) {
            if ((size_t)(p - val) >= cap) return false;
            decode(dst, cap, val, p); return true;
        }
        if (q && p < end) p++;
    }
    return false;
}
typedef struct {
    page_t *p; const char *url;
    int x, y, line, h, start, href, center, bold, small, heading, fonts, zoom;
    u32 color[12]; bool gap, pre, form;
} flow_t;
static int save(page_t *p, const char *s, int n) {
    if (p->used + n + 1 > (int)sizeof p->pool) { p->clipped = true; return 0; }
    int pos = p->used; memcpy(p->pool + pos, s, n); p->pool[pos + n] = 0; p->used += n + 1;
    return pos;
}
static void newline(flow_t *f, int spacing) {
    page_t *p = f->p;
    if (f->start != p->count) {
        for (int i = f->start; i < p->count; i++) {
            rect_t *r = &p->run[i].box;
            if (f->center) r->x += (p->width - f->x) / 2;
            r->y += (f->h - r->h) / 2;
        }
        f->y += f->h + 4;
    } else if (spacing < 0) f->y += 12;
    f->y += MAX(spacing, 0); f->x = f->h = 0; f->start = p->count; f->gap = false;
}
static void add(flow_t *f, int kind, const char *s, int n, int width, int height, int image, font_t *font) {
    page_t *p = f->p;
    if (p->count >= ARRAY_LEN(p->run)) { p->clipped = true; return; }
    int gap = f->x && f->gap ? 5 : 0;
    if (f->x + gap + width > p->width) { newline(f, 0); gap = 0; }
    u32 ink = f->href ? RGB(15,99,164) : f->color[f->fonts];
    if (f->fonts && f->color[f->fonts] == RGB(0,128,0)) ink = RGB(16,116,66);
    p->run[p->count++] = (run_t){ R(f->x + gap, f->y, width, height), save(p, s, n), f->href, kind, image, font, ink };
    f->x += gap + width; f->h = MAX(f->h, height); f->gap = false;
}
static void text(flow_t *f, const char *s, const char *end, bool plain) {
    int size = f->heading ? (f->heading == 1 ? 30 : f->heading == 2 ? 22 : 18) : f->small ? 12 : 15;
    font_t *font = font_get(f->pre ? FACE_MONO : FACE_SANS, f->bold || f->heading, CLAMP(size + f->zoom, 10, 32));
    while (s < end && !f->p->clipped) {
        if (space(*s)) {
            if (f->pre && *s == '\n') newline(f, -1); else f->gap = true;
            s++; continue;
        }
        const char *a = s;
        while (s < end && !space(*s) && s - a < 2048) s++;
        while (s < end && ((u8)*s & 192) == 128) s++;
        char word[2060]; int n;
        if (plain) { n = MIN((int)(s - a), 2059); memcpy(word, a, n); word[n] = 0; }
        else n = decode(word, sizeof word, a, s);
        for (int i = 0; i < n;) {
            int k = text_fit(font, word + i, f->p->width);
            if (k <= 0) break;
            add(f, RUN_TEXT, word + i, k, text_wn(font, word + i, k), font_h(font), -1, font);
            i += k;
        }
    }
}
static void tag(flow_t *f, const char *t, bool close, const char *attrs, const char *end) {
    page_t *p = f->p; char val[URL_MAX], tmp[URL_MAX];
    int delta = close ? -1 : 1;
    if (!strcmp(t,"br")) newline(f, -1);
    else if (!strcmp(t,"hr")) { newline(f, 7); add(f, RUN_RULE, "", 0, p->width, 1, -1, NULL); newline(f, 5); }
    else if (!strcmp(t,"center")) { newline(f, 0); f->center = MAX(0, f->center + delta); }
    else if (!strcmp(t,"b") || !strcmp(t,"strong")) f->bold = MAX(0, f->bold + delta);
    else if (!strcmp(t,"small")) f->small = MAX(0, f->small + delta);
    else if (!strcmp(t,"font")) {
        if (close) { if (f->fonts) f->fonts--; }
        else if (f->fonts < 11) {
            u32 ink = f->color[f->fonts];
            if (attr(attrs, end, "color", val, sizeof val) && val[0] == '#' && strlen(val) == 7) ink = 0xff000000 | parse_hex(val + 1);
            f->color[++f->fonts] = ink;
        }
    } else if (t[0] == 'h' && t[1] >= '1' && t[1] <= '6' && !t[2]) { newline(f, 6); f->heading = close ? 0 : t[1] - '0'; }
    else if (!strcmp(t,"p") || !strcmp(t,"blockquote")) newline(f, 6);
    else if (!strcmp(t,"pre")) { newline(f, 5); f->pre = !close; }
    else if (!strcmp(t,"li")) { newline(f, 2); if (!close) { text(f, "-", "-" + 1, true); f->gap = true; } }
    else if (!strcmp(t,"div") || !strcmp(t,"tr") || !strcmp(t,"article") || !strcmp(t,"section")) newline(f, 0);
    else if (!strcmp(t,"td") || !strcmp(t,"th")) f->gap = true;
    else if (!strcmp(t,"a")) {
        f->href = 0;
        if (!close && attr(attrs, end, "href", val, sizeof val) && url_resolve(tmp, f->url, val)) f->href = save(p, tmp, strlen(tmp));
    } else if (!strcmp(t,"form")) {
        newline(f, 4); f->form = false;
        if (close || *p->field || (attr(attrs, end, "method", val, sizeof val) && strcasecmp(val, "get"))) return;
        attr(attrs, end, "action", val, sizeof val);
        f->form = url_resolve(p->action, f->url, val);
    } else if (!close && f->form && !strcmp(t,"input")) {
        attr(attrs, end, "type", val, sizeof val);
        if ((!*val || !strcasecmp(val,"text") || !strcasecmp(val,"search")) && !*p->field && attr(attrs, end, "name", p->field, sizeof p->field)) {
            attr(attrs, end, "value", p->value, sizeof p->value);
            add(f, RUN_INPUT, "", 0, MIN(330, p->width), 31, -1, NULL);
        } else if (!strcasecmp(val,"submit") && *p->field) {
            if (!attr(attrs, end, "value", tmp, 128)) strlcpy(tmp, "Search", 128);
            add(f, RUN_SUBMIT, tmp, strlen(tmp), 100, 31, -1, NULL);
        }
    } else if (!close && !strcmp(t,"img")) {
        int i = f->line++;
        if (i < ARRAY_LEN(p->images) && attr(attrs, end, "src", val, sizeof val) && url_resolve(tmp, f->url, val) &&
            (strncmp(f->url, "https://", 8) || !strncmp(tmp, "https://", 8))) {
            page_image_t *img = &p->images[i]; strlcpy(img->url, tmp, sizeof img->url); p->nimages = i + 1;
            int w = img->surf ? img->surf->w : 160, h = img->surf ? img->surf->h : 48;
            if (w > p->width) { h = MAX(1, h * p->width / w); w = p->width; }
            attr(attrs, end, "alt", tmp, 256);
            add(f, RUN_IMAGE, tmp, strlen(tmp), w, h, i, NULL);
        } else if (attr(attrs, end, "alt", tmp, 256)) text(f, tmp, tmp + strlen(tmp), true);
    }
}
void html_layout(page_t *p, const char *url, const char *body, bool plain, int width, int zoom) {
    p->used = 1; p->count = 0; p->width = width; p->zoom = zoom; p->clipped = false;
    p->title[0] = p->action[0] = p->field[0] = p->value[0] = 0;
    flow_t f = { .p = p, .url = url, .color = { RGB(38,44,53) }, .zoom = zoom, .pre = plain };
    const char *s = body; char skip[16] = "";
    while (*s && !p->clipped) {
        if (plain || *s != '<') {
            const char *a = s; while (*s && (plain || *s != '<')) s++;
            if (!strcmp(skip, "title")) decode(p->title, sizeof p->title, a, s);
            else if (!*skip) text(&f, a, s, plain);
            continue;
        }
        if (!strncmp(s,"<!--",4)) { const char *e = strstr(s + 4,"-->"); if (!e) break; s = e + 3; continue; }
        s++; bool close = *s == '/'; if (close) s++;
        char t[24]; int k = 0;
        while (*s && *s != '>' && *s != '/' && !space(*s)) { if (k < 23) t[k++] = lower(*s); s++; }
        t[k] = 0; const char *attrs = s; char quote = 0;
        while (*s && (*s != '>' || quote)) {
            if (quote && *s == quote) quote = 0; else if (!quote && (*s == '\'' || *s == '"')) quote = *s;
            s++;
        }
        if (*skip) { if (close && !strcmp(t,skip)) *skip = 0; }
        else if (!close && (!strcmp(t,"style") || !strcmp(t,"script") || !strcmp(t,"title") || !strcmp(t,"svg"))) strlcpy(skip, t, sizeof skip);
        else tag(&f, t, close, attrs, s);
        if (*s) s++;
    }
    newline(&f, 0); p->height = f.y + 32;
}
