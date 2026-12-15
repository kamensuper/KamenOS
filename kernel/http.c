/* Bounded HTTP/1.x framing, shared by the desktop browser and curl. */
#include "web.h"

static bool equal(const char *a, size_t n, const char *b) {
    if (strlen(b) != n) return false;
    for (size_t i = 0; i < n; i++) {
        char c = a[i]; if (c >= 'A' && c <= 'Z') c += 32;
        if (c != b[i]) return false;
    }
    return true;
}
static bool copy(char *d, size_t cap, const char *s, size_t n) {
    if (n >= cap) return false;
    memcpy(d, s, n); d[n] = 0; return true;
}
bool url_parse(url_t *out, const char *url) {
    size_t n = strlen(url);
    if (n >= URL_MAX || n < 8) return false;
    for (const u8 *q = (const u8 *)url; *q; q++) if (*q <= ' ' || *q == 127 || *q == '\\') return false;
    out->tls = equal(url, 8, "https://");
    if (!out->tls && !equal(url, 7, "http://")) return false;
    const char *p = url + (out->tls ? 8 : 7), *a = p;
    while (*p && !strchr(":/?#", *p)) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9') || *p == '-' || *p == '.')) return false;
        p++;
    }
    if (p == a || !copy(out->host, sizeof out->host, a, p - a)) return false;
    out->port = out->tls ? 443 : 80;
    if (*p == ':') {
        out->port = 0;
        while (*++p >= '0' && *p <= '9') {
            out->port = 10 * out->port + *p - '0';
            if (out->port > 65535) return false;
        }
        if (!out->port || (*p && !strchr("/?#", *p))) return false;
    }
    const char *hash = strchr(p, '#');
    out->path[0] = '/';
    return copy(out->path + (*p != '/'), sizeof out->path - 1, p, hash ? (size_t)(hash - p) : strlen(p));
}
bool url_resolve(char *out, const char *base, const char *link) {
    url_t u;
    if (!*link) link = base;
    const char *p = link;
    while (*p && !strchr("/:?#", *p)) p++;
    if (*p == ':') {
        if (!url_parse(&u, link)) return false;
        strlcpy(out, link, URL_MAX); return true;
    }
    if (!url_parse(&u, base)) return false;
    const char *root = base + (u.tls ? 8 : 7);
    while (*root && !strchr("/?#", *root)) root++;
    if (!strncmp(link, "//", 2)) return ksnprintf(out, URL_MAX, "%s%s", u.tls ? "https:" : "http:", link) < URL_MAX && url_parse(&u, out);
    char path[URL_MAX];
    if (*link == '/') path[0] = 0;
    else {
        char *query = strchr(u.path, '?');
        if (*link != '#' && query) *query = 0;
        if (*link != '?' && *link != '#') strrchr(u.path, '/')[1] = 0;
        strlcpy(path, u.path, sizeof path);
    }
    if (strlen(path) + strlen(link) >= sizeof path) return false;
    strlcat(path, link, sizeof path);
    if (!copy(out, URL_MAX, base, root - base)) return false;
    size_t n = root - base, floor = n;
    for (p = path; *p == '/';) {
        const char *s = ++p;
        while (*p && !strchr("/?#", *p)) p++;
        size_t l = p - s;
        if (l == 2 && !strncmp(s, "..", 2)) { while (n > floor && out[--n] != '/') {} }
        else if (!(l == 1 && *s == '.')) {
            if (n + 1 + l >= URL_MAX) return false;
            out[n++] = '/'; memcpy(out + n, s, l); n += l;
        }
    }
    if (n == floor) out[n++] = '/';
    return copy(out + n, URL_MAX - n, p, strlen(p)) && url_parse(&u, out);
}
bool url_query(char *out, const char *base, const char *name, const char *text) {
    static const char hex[] = "0123456789ABCDEF";
    int n = ksnprintf(out, URL_MAX, "%s%c%s=", base, strchr(base, '?') ? '&' : '?', name);
    if (n >= URL_MAX) return false;
    for (const u8 *p = (const u8 *)text; *p; p++) {
        if (n + 3 >= URL_MAX) return false;
        u8 c = *p;
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || strchr("-_.~", c)) out[n++] = c;
        else if (c == ' ') out[n++] = '+';
        else { out[n++] = '%'; out[n++] = hex[c >> 4]; out[n++] = hex[c & 15]; }
    }
    out[n] = 0; return true;
}

static bool headers(http_t *h, const char *s, const char *end) {
    if (end - s < 12 || strncmp(s, "HTTP/1.", 7) || s[8] != ' ') return false;
    for (int i = 9; i < 12; i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        h->status = h->status * 10 + s[i] - '0';
    }
    h->length = -1;
    while (s < end) {
        const char *nl = strstr(s, "\r\n"); if (!nl) return false;
        s = nl + 2; if (s >= end) break;
        nl = strstr(s, "\r\n"); if (!nl) return false;
        const char *key = s, *v = s;
        while (v < nl && *v != ':') v++;
        if (v == nl) return false;
        size_t k = v++ - key;
        while (v < nl && (*v == ' ' || *v == '\t')) v++;
        while (nl > v && (nl[-1] == ' ' || nl[-1] == '\t')) nl--;
        size_t n = nl - v;
        if (equal(key, k, "content-length")) {
            if (!n || h->length >= 0) return false;
            h->length = 0;
            while (v < nl) {
                if (*v < '0' || *v > '9') return false;
                if (h->length <= (int)HTTP_LIMIT) h->length = h->length * 10 + *v - '0';
                v++;
            }
        } else if (equal(key, k, "transfer-encoding")) {
            if (!equal(v, n, "chunked")) return false;
            h->chunked = true;
        } else if (equal(key, k, "location")) {
            if (!copy(h->location, sizeof h->location, v, n)) return false;
        } else if (equal(key, k, "content-type")) copy(h->type, sizeof h->type, v, MIN(n, sizeof h->type - 1));
        else if (equal(key, k, "content-encoding") && !equal(v, n, "identity")) return false;
    }
    return h->status >= 200 && !(h->chunked && h->length >= 0);
}
/* The caller appends at the wire offset len, leaving room for a sentinel.
   Decode chunks in place, retaining cursors across arbitrary TCP boundaries. */
int http_parse(http_t *h, char *data, u32 len, bool head, bool eof) {
    data[len] = 0;
    if (!h->header) {
        char *end = strstr(data, "\r\n\r\n");
        if (!end) return eof || len >= HTTP_HEADERS ? -1 : 0;
        if (end + 4 - data > HTTP_HEADERS || !headers(h, data, end + 2)) return -1;
        h->header = end + 4 - data;
        if (head || h->status == 204 || h->status == 304) { h->length = 0; return 1; }
    }
    char *body = data + h->header; len -= h->header;
    if (!h->chunked) {
        if (h->length < 0) { if (!eof) return 0; h->length = len; }
        if (h->length > (int)HTTP_LIMIT) return -1;
        return len >= (u32)h->length ? 1 : eof ? -1 : 0;
    }
    while (h->src < len) {
        char *p = body + h->src;
        if (h->phase == 1) {
            u32 n = MIN(h->remaining, len - h->src);
            memmove(body + h->dst, p, n); h->dst += n; h->src += n;
            if (!(h->remaining -= n)) h->phase = 2;
        } else if (h->phase == 2) {
            if (len - h->src < 2) break;
            if (*p != '\r' || p[1] != '\n') return -1;
            h->src += 2; h->phase = 0;
        } else {
            char *nl = strstr(p, "\r\n");
            if (!nl) { if (len - h->src > 4096) return -1; break; }
            h->src = nl + 2 - body;
            if (h->phase == 3) {
                if (p == nl) { h->length = h->dst; return 1; }
                continue;
            }
            if (p == nl || *p == ';') return -1;
            while (p < nl && *p != ';') {
                int v = *p >= '0' && *p <= '9' ? *p - '0' : (*p | 32) >= 'a' && (*p | 32) <= 'f' ? (*p | 32) - 'a' + 10 : -1;
                if (v < 0 || h->remaining > HTTP_LIMIT / 16) return -1;
                h->remaining = h->remaining * 16 + v; p++;
            }
            if (h->remaining > HTTP_LIMIT - h->dst) return -1;
            h->phase = h->remaining ? 1 : 3;
        }
    }
    return eof ? -1 : 0;
}
