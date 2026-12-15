/* Host-only: read a staged image as a guest would, via checked translations
 * from guest VAs, never by dereferencing those VAs on the host. */
#include "kwin_startup.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uchar.h>

static unsigned checks;
#define CHECK(e) do { ++checks; if (!(e)) { \
    fprintf(stderr, "startup failure: %s (%s:%d)\n", #e, __FILE__, __LINE__); \
    exit(1); } } while (0)

static uint8_t bytes[KWIN_STARTUP_MAX_BYTES + 1], mirror[KWIN_STARTUP_MAX_BYTES];
static const struct kwin_startup_layout zero;
static const char *args[] = {
    "-profile", "C:\\Test User\\Profile\\", "", "two\"quotes\"",
    "file:///C:/Test%20Pages/Caf\xc3\xa9-\xf0\x9f\x9a\x80.html"
};
static const char *env[] = {
    "TEMP=C:\\Temp", "userPROFILE=C:\\Test User", "ABCd=longer", "ABC=short",
    "localappdata=C:\\Test User\\Local", "appdata=C:\\Test User\\Roaming", "Empty=",
    "URL=a=b", "CJK=\xe4\xb8\xad\xe6\x96\x87"
};

static struct kwin_startup_request request(void) {
    return (struct kwin_startup_request){
        .base = UINT64_C(0x1a0000000), .image_base = UINT64_C(0x140000000),
        .image_bytes = 0x4000, .stack_limit = 0x6fff0000, .stack_top = 0x70000000,
        .pid = 1001, .tid = 2002,
        .image_path = "C:\\Programs\\Mozilla Firefox\\core\\firefox.exe",
        .directory = "C:\\Programs\\Mozilla Firefox\\core",
        .args = args, .arg_count = sizeof(args) / sizeof(*args),
        .env = env, .env_count = sizeof(env) / sizeof(*env)
    };
}

static uint16_t get16(const uint8_t *p) {
    return (uint16_t)(p[0] | p[1] << 8);
}

static uint64_t get64(const uint8_t *p) {
    uint64_t n = 0;
    for (unsigned i = 0; i < 8; ++i) n |= (uint64_t)p[i] << (8 * i);
    return n;
}

static const uint8_t *resolve(const struct kwin_startup_layout *l,
                              uint64_t guest_va, uint64_t count) {
    CHECK(guest_va >= l->teb && count <= l->bytes);
    CHECK(guest_va - l->teb <= l->bytes - count);
    return bytes + (guest_va - l->teb);
}

static void utf16(const uint8_t *p, const char16_t *s, size_t count) {
    for (size_t i = 0; i < count; ++i)
        CHECK(get16(p + 2 * i) == s[i]);
}

static void check_string(const struct kwin_startup_layout *l, const uint8_t *us,
                         const char16_t *expected) {
    size_t units = 0;
    while (expected[units]) ++units;
    CHECK(get16(us) == units * 2);
    CHECK(get16(us + 2) == units * 2 + 2);
    CHECK(!get16(us + 4) && !get16(us + 6));
    utf16(resolve(l, get64(us + 8), (units + 1) * 2), expected, units + 1);
}

static void walk(const struct kwin_startup_request *r) {
    struct kwin_startup_layout l, m;
    memset(bytes, 0x55, sizeof(bytes));
    CHECK(kwin_startup_measure(r, &m) == KWIN_STARTUP_OK);
    CHECK(m.bytes == 0x4000 && m.teb == r->base);
    CHECK(kwin_startup_pack(r, bytes, m.bytes, &l) == KWIN_STARTUP_OK);
    CHECK(!memcmp(&l, &m, sizeof(m)));
    CHECK(bytes[l.bytes] == 0x55);
    CHECK(l.rsp == r->stack_top - 40 && (l.rsp & 15) == 8);

    const uint8_t *teb = resolve(&l, r->base, 0x2000);
    CHECK(get64(teb + 8) == r->stack_top);
    CHECK(get64(teb + 16) == r->stack_limit);
    CHECK(get64(teb + 0x30) == r->base);
    CHECK(get64(teb + 0x40) == 1001 && get64(teb + 0x48) == 2002);
    CHECK(!get64(teb + 0x58) && !get64(teb + 0x68));
    for (unsigned i = 0; i < 64; ++i) CHECK(!get64(teb + 0x1480 + 8 * i));

    /* GS:0x60 -> PEB -> ProcessParameters, then UNICODE_STRING.Buffer. */
    CHECK(get64(teb + 0x60) == l.peb && l.peb == l.teb + 0x2000);
    const uint8_t *peb = resolve(&l, get64(teb + 0x60), 0x1000);
    CHECK(get64(peb + 0x10) == r->image_base);
    CHECK(!get64(peb + 0x18) && !get64(peb + 0x30)); /* no fake Ldr or heap */
    CHECK(get64(peb + 0x20) == l.params && l.params == l.teb + 0x3000);
    const uint8_t *pp = resolve(&l, get64(peb + 0x20), 0x480);
    CHECK((uint32_t)get64(pp) == l.environment - l.params);
    CHECK((uint32_t)(get64(pp) >> 32) == l.environment - l.params);
    CHECK(get64(pp + 8) == 1);
    CHECK(get64(pp + 0x68) == l.image_path);
    CHECK(get64(pp + 0x78) == l.command_line);
    check_string(&l, pp + 0x38, u"C:\\Programs\\Mozilla Firefox\\core\\");
    check_string(&l, pp + 0x60, u"C:\\Programs\\Mozilla Firefox\\core\\firefox.exe");
    check_string(&l, pp + 0x70,
        u"\"C:\\Programs\\Mozilla Firefox\\core\\firefox.exe\" \"-profile\" "
        u"\"C:\\Test User\\Profile\\\\\" \"\" \"two\\\"quotes\\\"\" "
        u"\"file:///C:/Test%20Pages/Caf\u00e9-\U0001f680.html\"");
    static const char16_t block[] = u"ABC=short\0ABCd=longer\0appdata=C:\\Test User\\Roaming\0"
        u"CJK=\u4e2d\u6587\0Empty=\0localappdata=C:\\Test User\\Local\0TEMP=C:\\Temp\0"
        u"URL=a=b\0userPROFILE=C:\\Test User\0";
    CHECK(get64(pp + 0x80) == l.environment);
    CHECK(get64(pp + 0x3f0) == sizeof(block) && l.environment_bytes == sizeof(block));
    utf16(resolve(&l, l.environment, sizeof(block)), block, sizeof(block)/sizeof(*block));
    CHECK(kwin_startup_pack(r, mirror, sizeof(mirror), &l) == KWIN_STARTUP_OK);
    CHECK(!memcmp(mirror, bytes, l.bytes));
    size_t end = (size_t)(l.environment - l.teb) + l.environment_bytes;
    for (size_t n = end; n < l.bytes; ++n) CHECK(bytes[n] == 0);
}

static void reject(const struct kwin_startup_request *r, enum kwin_startup_status why) {
    struct kwin_startup_layout l;
    memset(bytes, 0xa5, sizeof(bytes));
    memset(mirror, 0xa5, sizeof(mirror));
    memset(&l, 0xff, sizeof(l));
    CHECK(kwin_startup_measure(r, &l) == why && !memcmp(&l, &zero, sizeof(l)));
    CHECK(kwin_startup_pack(r, bytes, sizeof(bytes), &l) == why);
    CHECK(!memcmp(&l, &zero, sizeof(l)));
    CHECK(!memcmp(bytes, mirror, sizeof(mirror)) && bytes[sizeof(mirror)] == 0xa5);
}

static void invalid(void) {
    struct kwin_startup_request r = request();
    struct kwin_startup_layout l;
    reject(NULL, KWIN_STARTUP_ARGUMENT);
    CHECK(kwin_startup_measure(&r, NULL) == KWIN_STARTUP_ARGUMENT);
    CHECK(kwin_startup_pack(&r, NULL, 0, &l) == KWIN_STARTUP_ARGUMENT);
    CHECK(kwin_startup_pack(&r, bytes, sizeof(bytes), NULL) == KWIN_STARTUP_ARGUMENT);
    CHECK(kwin_startup_measure(&r, &l) == KWIN_STARTUP_OK);
    CHECK(kwin_startup_pack(&r, bytes, l.bytes - 1, &l) == KWIN_STARTUP_SPACE);
    CHECK(!memcmp(bytes, mirror, sizeof(mirror)) && !memcmp(&l, &zero, sizeof(l)));
#define BAD(expr, why) do {r = request(); expr; reject(&r, KWIN_STARTUP_##why); } while (0)
    BAD(r.base = 0, ADDRESS);
    BAD(r.base += 8, ADDRESS);
    BAD(r.base = UINT64_MAX - 4095, ADDRESS);
    BAD(r.base = (UINT64_C(1) << 47) - 0x3000, ADDRESS);
    BAD(r.base = r.image_base - 0x2000, ADDRESS);
    BAD(r.base = r.stack_limit - 0x4000, ADDRESS); /* covers guard only */
    BAD(r.base = r.stack_limit, ADDRESS);
    BAD(r.image_base = r.stack_limit - 0x1000, ADDRESS);
    BAD(r.image_bytes = 0, ADDRESS);
    BAD(r.image_bytes = UINT64_MAX, ADDRESS);
    BAD(r.image_base += 5, ADDRESS);
    BAD(r.stack_limit = 0x10000, ADDRESS);
    BAD(r.stack_top = r.stack_limit, ADDRESS);
    BAD(r.stack_top += 8, ADDRESS);
    BAD(r.stack_top = (UINT64_C(1) << 47), ADDRESS);
    BAD(r.pid = 0, ARGUMENT);
    BAD(r.tid = 0, ARGUMENT);
    BAD(r.args = NULL, ARGUMENT);
    BAD(r.env = NULL, ARGUMENT);
    BAD(r.arg_count = SIZE_MAX, LIMIT);
    BAD(r.env_count = SIZE_MAX, LIMIT);
    BAD(r.image_path = "C:", TEXT);
    BAD(r.directory = "C:\\bad\"path", TEXT);
    BAD(r.directory = "relative", TEXT);
    BAD(r.image_path = "C:\\folder\\", TEXT);
    BAD(r.image_path = "C:\\bad\"name.exe", TEXT);
    BAD(r.image_path = "C:\\bad\xed\xa0\x80.exe", TEXT);
    static const char *bad_utf8[] = { "\xc0\x80", "\xe0\x80\x80", "\xf0\x80\x80\x80",
        "\xc2", "\xe1\x82", "\xf0\x90\x80", "\xf4\x90\x80\x80", "\xff", "\x80", "\xc2x" };
    for (size_t i = 0; i < sizeof(bad_utf8)/sizeof(*bad_utf8); ++i)
        BAD(r.args = &bad_utf8[i]; r.arg_count = 1, TEXT);
    const char *dupes[] = {"PaTh=one", "path=two"};
    BAD(r.env = dupes; r.env_count = 2, ARGUMENT);
    const char *bad[] = {"=bad", "missing", "BAD NAME=X", NULL};
    BAD(r.env = bad; r.env_count = 1, ARGUMENT);
    BAD(r.env = bad + 1; r.env_count = 1, TEXT);
    BAD(r.env = bad + 2; r.env_count = 1, TEXT);
    BAD(r.args = bad + 3; r.arg_count = 1, ARGUMENT);
    BAD(r.env = bad + 3; r.env_count = 1, ARGUMENT);
#undef BAD
}

static void limits(void) {
    struct kwin_startup_request r = request();
    struct kwin_startup_layout l;
    r.arg_count = r.env_count = 0;
    r.args = r.env = NULL;
    r.image_path = "C:\\x";
    r.directory = "C:\\";
    r.base = (UINT64_C(1) << 47) - 0x4000;
    CHECK(kwin_startup_pack(&r, bytes, sizeof(bytes), &l) == KWIN_STARTUP_OK);
    CHECK(l.environment_bytes == 4 && !get64(resolve(&l, l.environment, 8)));
    check_string(&l, resolve(&l, l.params + 0x70, 16), u"\"C:\\x\"");
    check_string(&l, resolve(&l, l.params + 0x38, 16), u"C:\\");
    r.base = 0x10000;
    static char long_text[65536];
    memset(long_text, 'a', sizeof(long_text));
    /* "C:\\x" (6) + separator (1) + quotes (2) = 9; maximum 32766. */
    const char *arg = long_text;
    r.args = &arg;
    r.arg_count = 1;
    long_text[32757] = 0;
    CHECK(kwin_startup_pack(&r, bytes, sizeof(bytes), &l) == KWIN_STARTUP_OK);
    CHECK(get16(resolve(&l, l.params + 0x70, 2)) == 65532);
    CHECK(get16(resolve(&l, l.params + 0x72, 2)) == 65534);
    long_text[32757] = 'a';
    long_text[32758] = 0;
    reject(&r, KWIN_STARTUP_LIMIT);
    memset(long_text, '\\', sizeof(long_text) - 1);
    long_text[sizeof(long_text)-1] = 0;
    reject(&r, KWIN_STARTUP_LIMIT);
}

int main(void) {
    struct kwin_startup_request r = request();
    walk(&r);
    invalid();
    limits();
    printf("Win64 startup data: %u assertions passed (host decode only)\n", checks);
    return 0;
}
