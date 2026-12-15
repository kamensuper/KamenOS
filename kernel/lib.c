/* KamenOS kernel - freestanding C library and logging */
#include "k.h"

void *memcpy(void *d, const void *s, size_t n) {
    void *r = d; size_t q = n >> 3, b = n & 7;
    __asm__ volatile("rep movsq" : "+D"(d), "+S"(s), "+c"(q) : : "memory");
    __asm__ volatile("rep movsb" : "+D"(d), "+S"(s), "+c"(b) : : "memory");
    return r;
}
void *memmove(void *d, const void *s, size_t n) {
    if (d == s || !n) return d;
    if ((u8 *)d < (const u8 *)s || (u8 *)d >= (const u8 *)s + n) return memcpy(d, s, n);
    u8 *dp = (u8 *)d + n - 1; const u8 *sp = (const u8 *)s + n - 1;
    __asm__ volatile("std; rep movsb; cld" : "+D"(dp), "+S"(sp), "+c"(n) : : "memory");
    return d;
}
void *memset(void *d, int c, size_t n) {
    void *r = d; u64 v = 0x0101010101010101ULL * (u8)c; size_t q = n >> 3, b = n & 7;
    __asm__ volatile("rep stosq" : "+D"(d), "+c"(q) : "a"(v) : "memory");
    __asm__ volatile("rep stosb" : "+D"(d), "+c"(b) : "a"(v) : "memory");
    return r;
}
void memset32(u32 *d, u32 v, size_t n) { __asm__ volatile("rep stosl" : "+D"(d), "+c"(n) : "a"(v) : "memory"); }
int memcmp(const void *a, const void *b, size_t n) {
    const u8 *x = a, *y = b;
    for (; n; n--, x++, y++) if (*x != *y) return *x - *y;
    return 0;
}
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
int strcmp(const char *a, const char *b) { while (*a && *a == *b) a++, b++; return (u8)*a - (u8)*b; }
int strncmp(const char *a, const char *b, size_t n) {
    for (; n; n--, a++, b++) { if (*a != *b) return (u8)*a - (u8)*b; if (!*a) return 0; }
    return 0;
}
static int lower(int c) { return (c >= 'A' && c <= 'Z') ? c + 32 : c; }
int strcasecmp(const char *a, const char *b) {
    while (*a && lower(*a) == lower(*b)) a++, b++;
    return lower((u8)*a) - lower((u8)*b);
}
char *strcpy(char *d, const char *s) { char *r = d; while ((*d++ = *s++)); return r; }
size_t strlcpy(char *d, const char *s, size_t cap) {
    size_t i = 0;
    if (cap) { for (; s[i] && i + 1 < cap; i++) d[i] = s[i]; d[i] = 0; }
    return i;
}
size_t strlcat(char *d, const char *s, size_t cap) { size_t n = strlen(d); return n < cap ? n + strlcpy(d + n, s, cap - n) : n; }
char *strchr(const char *s, int c) { for (;; s++) { if (*s == (char)c) return (char *)s; if (!*s) return NULL; } }
char *strrchr(const char *s, int c) { const char *r = NULL; for (;; s++) { if (*s == (char)c) r = s; if (!*s) return (char *)r; } }
char *strstr(const char *h, const char *n) {
    size_t l = strlen(n);
    if (!l) return (char *)h;
    for (; *h; h++) if (*h == *n && !strncmp(h, n, l)) return (char *)h;
    return NULL;
}
long atol(const char *s) {
    long v = 0; int neg = 0;
    while (*s == ' ') s++;
    if (*s == '-') neg = 1, s++; else if (*s == '+') s++;
    while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
    return neg ? -v : v;
}
u32 parse_hex(const char *s) {
    u32 v = 0;
    if (*s == '#') s++;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) s += 2;
    for (;; s++) {
        int c = lower(*s);
        if (c >= '0' && c <= '9') v = v * 16 + (c - '0');
        else if (c >= 'a' && c <= 'f') v = v * 16 + (c - 'a' + 10);
        else break;
    }
    return v;
}
int utf8_dec(const char **ps) {
    const u8 *s = (const u8 *)*ps; int c = *s++;
    if (c >= 0xF0) { c = '?'; while ((*s & 0xC0) == 0x80) s++; }
    else if (c >= 0xE0) { if ((s[0] & 0xC0) == 0x80 && (s[1] & 0xC0) == 0x80) { c = ((c & 15) << 12) | ((s[0] & 63) << 6) | (s[1] & 63); s += 2; } else c = '?'; }
    else if (c >= 0xC0) { if ((s[0] & 0xC0) == 0x80) { c = ((c & 31) << 6) | (s[0] & 63); s++; } else c = '?'; }
    else if (c >= 0x80) c = '?';
    *ps = (const char *)s;
    return c;
}
int utf8_enc(char *o, int cp) {
    if (cp < 0x80) { o[0] = (char)cp; return 1; }
    if (cp < 0x800) { o[0] = (char)(0xC0 | (cp >> 6)); o[1] = (char)(0x80 | (cp & 63)); return 2; }
    o[0] = (char)(0xE0 | (cp >> 12)); o[1] = (char)(0x80 | ((cp >> 6) & 63)); o[2] = (char)(0x80 | (cp & 63)); return 3;
}
int utf8_prev(const char *s, int i) { if (i > 0) i--; while (i > 0 && ((u8)s[i] & 0xC0) == 0x80) i--; return i; }
int utf8_next(const char *s, int i) { if (s[i]) i++; while (((u8)s[i] & 0xC0) == 0x80) i++; return i; }
static u32 rnd_state = 0x9E3779B9;
u32 krand(void) {
    rnd_state ^= (u32)rdtsc();
    rnd_state ^= rnd_state << 13; rnd_state ^= rnd_state >> 17; rnd_state ^= rnd_state << 5;
    return rnd_state;
}

/* ---- formatted output ---- */
struct obuf { char *b; size_t cap, len; };
static void oput(struct obuf *o, char c) { if (o->len + 1 < o->cap) o->b[o->len] = c; o->len++; }
static void onum(struct obuf *o, u64 v, int base, int upper, int width, int zero, int left, int neg) {
    char t[24]; int n = 0;
    const char *dg = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    do { t[n++] = dg[v % base]; v /= base; } while (v);
    int total = n + neg;
    if (!left && !zero) for (int i = total; i < width; i++) oput(o, ' ');
    if (neg) oput(o, '-');
    if (!left && zero) for (int i = total; i < width; i++) oput(o, '0');
    while (n) oput(o, t[--n]);
    if (left) for (int i = total; i < width; i++) oput(o, ' ');
}
int kvsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    struct obuf o = { buf, cap, 0 };
    for (; *fmt; fmt++) {
        if (*fmt != '%') { oput(&o, *fmt); continue; }
        fmt++;
        int left = 0, zero = 0, width = 0, prec = -1, lng = 0;
        for (;; fmt++) { if (*fmt == '-') left = 1; else if (*fmt == '0') zero = 1; else break; }
        if (*fmt == '*') { width = va_arg(ap, int); fmt++; }
        else while (*fmt >= '0' && *fmt <= '9') width = width * 10 + (*fmt++ - '0');
        if (*fmt == '.') {
            fmt++; prec = 0;
            if (*fmt == '*') { prec = va_arg(ap, int); fmt++; }
            else while (*fmt >= '0' && *fmt <= '9') prec = prec * 10 + (*fmt++ - '0');
        }
        while (*fmt == 'l' || *fmt == 'z') { lng++; fmt++; }
        switch (*fmt) {
        case 'd': case 'i': {
            i64 v = lng ? va_arg(ap, i64) : va_arg(ap, int);
            onum(&o, v < 0 ? (u64)-v : (u64)v, 10, 0, width, zero, left, v < 0); break;
        }
        case 'u': onum(&o, lng ? va_arg(ap, u64) : va_arg(ap, unsigned), 10, 0, width, zero, left, 0); break;
        case 'x': onum(&o, lng ? va_arg(ap, u64) : va_arg(ap, unsigned), 16, 0, width, zero, left, 0); break;
        case 'X': onum(&o, lng ? va_arg(ap, u64) : va_arg(ap, unsigned), 16, 1, width, zero, left, 0); break;
        case 'p': oput(&o, '0'); oput(&o, 'x'); onum(&o, va_arg(ap, u64), 16, 0, 0, 0, 0, 0); break;
        case 'c': oput(&o, (char)va_arg(ap, int)); break;
        case 's': {
            const char *s = va_arg(ap, const char *);
            if (!s) s = "(null)";
            int n = (int)strlen(s);
            if (prec >= 0 && n > prec) n = prec;
            if (!left) for (int i = n; i < width; i++) oput(&o, ' ');
            for (int i = 0; i < n; i++) oput(&o, s[i]);
            if (left) for (int i = n; i < width; i++) oput(&o, ' ');
            break;
        }
        case '%': oput(&o, '%'); break;
        case 0: fmt--; break;
        default: oput(&o, '%'); oput(&o, *fmt); break;
        }
    }
    if (cap) buf[o.len < cap ? o.len : cap - 1] = 0;
    return (int)o.len;
}
int ksnprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap; va_start(ap, fmt);
    int n = kvsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

/* ---- kernel log: serial port (if present) plus an in-memory ring for dmesg ---- */
#define KLOG_CAP 32768
char klog_buf[KLOG_CAP];
u32 klog_len;
static bool serial_ok;
void serial_init(void) {
    outb(0x3F9, 0); outb(0x3FB, 0x80); outb(0x3F8, 1); outb(0x3F9, 0); outb(0x3FB, 0x03);
    outb(0x3FA, 0xC7); outb(0x3FC, 0x1E); outb(0x3F8, 0xAE);          /* loopback probe */
    serial_ok = inb(0x3F8) == 0xAE;
    outb(0x3FC, 0x0F);
}
static void serial_putc(char c) {
    if (!serial_ok) return;
    for (int i = 0; i < 100000 && !(inb(0x3FD) & 0x20); i++) cpu_pause();
    outb(0x3F8, (u8)c);
}
void klog(const char *fmt, ...) {
    char line[320];
    u64 ms = time_ms();
    int n = ksnprintf(line, sizeof line, "[%4u.%03u] ", (unsigned)(ms / 1000), (unsigned)(ms % 1000));
    va_list ap; va_start(ap, fmt);
    n += kvsnprintf(line + n, sizeof line - n - 2, fmt, ap);
    va_end(ap);
    n = (int)strlen(line);
    line[n++] = '\n'; line[n] = 0;
    if (klog_len + n >= KLOG_CAP) {                 /* drop the oldest half */
        memmove(klog_buf, klog_buf + KLOG_CAP / 2, klog_len - KLOG_CAP / 2);
        klog_len -= KLOG_CAP / 2;
    }
    memcpy(klog_buf + klog_len, line, n); klog_len += n; klog_buf[klog_len] = 0;
    for (int i = 0; i < n; i++) { if (line[i] == '\n') serial_putc('\r'); serial_putc(line[i]); }
}
void gfx_panic(const char *msg);
void panic(const char *fmt, ...) {
    char msg[400];
    cli();
    va_list ap; va_start(ap, fmt);
    kvsnprintf(msg, sizeof msg, fmt, ap);
    va_end(ap);
    klog("PANIC: %s", msg);
    gfx_panic(msg);
    for (;;) __asm__ volatile("cli; hlt");
}
