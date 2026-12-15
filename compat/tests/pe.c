/* Host regression for the actual kernel PE planner. PE inputs remain
 * ordinary bytes throughout. No function pointers or executable pages. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "kwin_pe.h"
#include "kwin_fixtures.h"

static unsigned checks;
#define CHECK(test) do { ++checks; if (!(test)) { \
    fprintf(stderr, "PE test line %d failed: %s\n", __LINE__, #test); exit(1); } } while (0)

enum { NT = 0x80, OPT = NT + 24, SEC = OPT + 240, DIR = OPT + 112,
       DATA = 0x400, RELOC = 0x600, FILE_SIZE = 0x800, IMAGE_SIZE = 0x6000 };
static const uint64_t base = 0x400000;

static void put(uint8_t *p, uint64_t n, unsigned bytes) {
    for (unsigned i = 0; i < bytes; ++i) p[i] = (uint8_t)(n >> (8u*i));
}

static uint64_t get(const uint8_t *p, unsigned bytes) {
    uint64_t x = 0;
    while (bytes) x = 256*x + p[--bytes];
    return x;
}

static bool zeros(const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; ++i) if (p[i]) return false;
    return true;
}

static void rejected(const uint8_t *data, size_t size, int status) {
    struct kwin_pe_plan p;
    memset(&p, 0x7f, sizeof(p));
    CHECK(kwin_pe_parse(data, size, &p) == status);
    CHECK(zeros((const uint8_t *)&p, sizeof(p)));
}

static void probes(void) {
    struct kwin_pe_plan p;
    uint8_t image[0x3000], file[sizeof(kwin_writefile_pe)];
    CHECK(kwin_pe_parse(kwin_marker_pe, sizeof(kwin_marker_pe), &p) == KWIN_PE_OK);
    CHECK(p.image_base == base && p.entry_rva == 0x1000 && p.image_size == 0x2000);
    CHECK(p.section_count == 1 && p.sections[0].flags == (KWIN_PE_R | KWIN_PE_X));
    CHECK(kwin_pe_check_start(&p, false) == KWIN_PE_OK);
    memset(image, 0x55, sizeof(image));
    CHECK(kwin_pe_stage(kwin_marker_pe, sizeof(kwin_marker_pe), &p, base, image, 0x1fff) == KWIN_PE_BOUNDS);
    CHECK(kwin_pe_stage(kwin_marker_pe, sizeof(kwin_marker_pe), &p, base + 1, image, sizeof(image)) == KWIN_PE_ALIGNMENT);
    CHECK(kwin_pe_stage(kwin_marker_pe, sizeof(kwin_marker_pe), &p, base * 2, image, sizeof(image)) == KWIN_PE_RELOC);
    CHECK(image[0] == 0x55);
    CHECK(kwin_pe_stage(kwin_marker_pe, sizeof(kwin_marker_pe), &p, base, image, sizeof(image)) == KWIN_PE_OK);
    CHECK(!memcmp(image, kwin_marker_pe, 512) && zeros(image + 512, 0x1000 - 512));
    CHECK(!memcmp(image + 0x1000, kwin_marker_pe + 512, 512) && zeros(image + 0x1200, 0xe00));
    CHECK(image[0x2000] == 0x55);
    p.sections[0].flags |= KWIN_PE_W;
    CHECK(kwin_pe_stage(kwin_marker_pe, sizeof(kwin_marker_pe), &p, base, image, sizeof(image)) == KWIN_PE_ARGUMENT);
    CHECK(kwin_pe_parse(kwin_fault_pe, sizeof(kwin_fault_pe), &p) == KWIN_PE_OK);
    CHECK(kwin_pe_check_start(&p, false) == KWIN_PE_OK);
    CHECK(kwin_pe_parse(kwin_writefile_pe, sizeof(kwin_writefile_pe), &p) == KWIN_PE_OK);
    CHECK(p.import_rva == 0x2000 && p.import_size == 40 && p.sections[1].flags == KWIN_PE_R);
    CHECK(p.iat_rva == 0x2060 && p.iat_size == 32);
    CHECK(kwin_pe_check_start(&p, false) == KWIN_PE_IMPORTS);
    CHECK(kwin_pe_check_start(&p, true) == KWIN_PE_OK);
    CHECK(kwin_pe_stage(kwin_writefile_pe, sizeof(kwin_writefile_pe), &p, base, image, sizeof(image)) == KWIN_PE_OK);
    CHECK(!memcmp(image + 0x2000, kwin_writefile_pe + 1024, 512));
    memcpy(file, kwin_writefile_pe, sizeof(file));
    put(file + DIR + 8 + 4, 20, 4); /* no room for import terminator */
    rejected(file, sizeof(file), KWIN_PE_DIRECTORY);
    memcpy(file, kwin_writefile_pe, sizeof(file));
    put(file + DIR + 9*8, 0x2100, 4); /* static TLS is not available yet */
    put(file + DIR + 9*8 + 4, 40, 4);
    CHECK(kwin_pe_parse(file, sizeof(file), &p) == KWIN_PE_OK);
    CHECK(kwin_pe_check_start(&p, true) == KWIN_PE_UNSUPPORTED);
}

/* Extend the reviewed marker with a data section containing an absolute
 * pointer, a zero-fill tail, an unmapped gap and a separate .reloc page. */
static void fixture(uint8_t *f) {
    memset(f, 0, FILE_SIZE);
    memcpy(f, kwin_marker_pe, sizeof(kwin_marker_pe));
    put(f + NT + 6, 3, 2);
    put(f + NT + 22, 0x22, 2);
    put(f + OPT + 56, IMAGE_SIZE, 4);
    put(f + DIR + 5*8, 0x5000, 4);
    put(f + DIR + 5*8 + 4, 12, 4);
    for (unsigned i = 1; i < 3; ++i) {
        uint8_t *h = f + SEC + 40*i;
        memcpy(h, i == 1 ? ".data" : ".reloc", i == 1 ? 5 : 6);
        put(h + 8, i == 1 ? 0x1880 : 12, 4);
        put(h + 12, i == 1 ? 0x2000 : 0x5000, 4);
        put(h + 16, 512, 4);
        put(h + 20, i == 1 ? DATA : RELOC, 4);
        put(h + 36, i == 1 ? 0xc0000040u : 0x42000040u, 4);
    }
    put(f + DATA + 0x18, base + 0x1000, 8);
    put(f + RELOC, 0x2000, 4);
    put(f + RELOC + 4, 12, 4);
    put(f + RELOC + 8, 0xa018, 2);
}

static void layouts(void) {
    uint8_t f[FILE_SIZE], image[IMAGE_SIZE];
    struct kwin_pe_plan p;
    fixture(f);
    for (size_t n = 0; n < sizeof(f); ++n) {
        CHECK(kwin_pe_parse(f, n, &p) != KWIN_PE_OK);
        CHECK(!p.section_count && !p.image_size);
    }
    CHECK(kwin_pe_parse(f, sizeof(f), &p) == KWIN_PE_OK);
    CHECK(p.reloc_rva == 0x5000 && p.reloc_size == 12 && p.section_count == 3);
    CHECK(p.sections[1].size == 0x1880 && p.sections[1].flags == (KWIN_PE_R | KWIN_PE_W));
    CHECK(kwin_pe_check_start(&p, false) == KWIN_PE_OK);
    const uint64_t addresses[] = { base, base / 2, UINT64_C(0x180000000) };
    for (unsigned i = 0; i < 3; ++i) {
        memset(image, 0xf3, sizeof(image));
        CHECK(kwin_pe_stage(f, sizeof(f), &p, addresses[i], image, sizeof(image)) == KWIN_PE_OK);
        CHECK(get(image + 0x2018, 8) == addresses[i] + 0x1000);
        CHECK(get(f + DATA + 0x18, 8) == base + 0x1000);
        CHECK(zeros(image + 0x2200, 0x5000 - 0x2200));
        CHECK(!memcmp(image + 0x5000, f + RELOC, 512));
    }
    /* A null-only GNU ld-style descriptor list does not need a binder. */
    put(f + DIR + 8, 0x2040, 4);
    put(f + DIR + 12, 24, 4);
    CHECK(kwin_pe_parse(f, sizeof(f), &p) == KWIN_PE_OK);
    CHECK(!p.import_rva && !p.import_size && kwin_pe_check_start(&p, false) == KWIN_PE_OK);
    fixture(f);
    put(f + SEC + 40 + 16, 0, 4); /* A pure BSS section has no file backing. */
    put(f + SEC + 40 + 20, 0, 4);
    put(f + DIR + 5*8, 0, 8);
    CHECK(kwin_pe_parse(f, sizeof(f), &p) == KWIN_PE_OK);
    CHECK(kwin_pe_stage(f, sizeof(f), &p, base, image, sizeof(image)) == KWIN_PE_OK);
    CHECK(zeros(image + 0x2000, 0x3000));
    static const struct { unsigned off, len; uint64_t value; int rc; } cases[] = {
        { 60, 4, UINT32_MAX, KWIN_PE_BOUNDS },
        { NT + 4, 2, 0x14c, KWIN_PE_TARGET },
        { NT + 6, 2, 97, KWIN_PE_LIMIT },
        { OPT, 2, 0x10b, KWIN_PE_TARGET },
        { OPT + 16, 4, 0x2000, KWIN_PE_ENTRY },
        { OPT + 16, 4, 0x1fff, KWIN_PE_ENTRY },
        { OPT + 32, 4, 2048, KWIN_PE_ALIGNMENT },
        { OPT + 36, 4, 0, KWIN_PE_ALIGNMENT },
        { OPT + 56, 4, UINT32_MAX, KWIN_PE_LIMIT },
        { OPT + 60, 4, 0, KWIN_PE_BOUNDS },
        { OPT + 108, 4, 17, KWIN_PE_DIRECTORY },
        { SEC + 36, 4, 0xe0000020, KWIN_PE_PERMISSIONS },
        { SEC + 40 + 12, 4, 0x1000, KWIN_PE_OVERLAP },
        { SEC + 40 + 20, 4, 0x200, KWIN_PE_OVERLAP },
        { SEC + 40 + 20, 4, 0xfffffe00, KWIN_PE_BOUNDS },
        { DIR + 5*8, 4, 0x4000, KWIN_PE_DIRECTORY },
        { RELOC + 4, 4, 14, KWIN_PE_RELOC },
        { RELOC + 8, 2, 0x3018, KWIN_PE_RELOC },
        { RELOC + 10, 2, 0xa018, KWIN_PE_RELOC },
        { RELOC, 4, 0x4000, KWIN_PE_RELOC }
    };
    for (size_t i = 0; i < sizeof(cases)/sizeof(cases[0]); ++i) {
        fixture(f);
        put(f + cases[i].off, cases[i].value, cases[i].len);
        rejected(f, sizeof(f), cases[i].rc);
        CHECK(strcmp(kwin_pe_error(cases[i].rc), "unknown PE status"));
    }
}

/* Optional real-world inputs. Check every mapped byte after a rebase:
 * undo the individual DIR64s in the test copy, then compare sections
 * with the original file and check every zero-filled gap and tail. */
static void inspect(const char *path) {
    FILE *fp = fopen(path, "rb");
    CHECK(fp && !fseek(fp, 0, SEEK_END));
    long len = ftell(fp);
    CHECK(len > 0 && len <= (long)KWIN_PE_MAX_BYTES);
    rewind(fp);
    size_t n = (size_t)len;
    uint8_t *file = malloc(n);
    CHECK(file && fread(file, 1, n, fp) == n && !fclose(fp));
    struct kwin_pe_plan p;
    int rc = kwin_pe_parse(file, n, &p);
    if (rc) fprintf(stderr, "%s: %s\n", path, kwin_pe_error(rc));
    CHECK(rc == KWIN_PE_OK);
    uint8_t *image = malloc(p.image_size);
    CHECK(image);
    uint64_t delta = p.reloc_size ? UINT64_C(0x10000000) : 0;
    CHECK(kwin_pe_stage(file, n, &p, p.image_base + delta, image, p.image_size) == KWIN_PE_OK);
    unsigned total = 0;
    for (size_t off = 0; off < p.reloc_size;) {
        const uint8_t *block = image + p.reloc_rva + off;
        uint64_t page = get(block, 4), size = get(block + 4, 4);
        CHECK(size >= 8 && size <= p.reloc_size - off);
        for (size_t j = 8; j < size; j += 2) {
            uint64_t slot = get(block + j, 2);
            if (slot < 4096) continue;
            uint64_t target = page + slot % 4096;
            CHECK(slot / 4096 == 10 && target + 8 <= p.image_size);
            put(image + target, get(image + target, 8) - delta, 8);
            ++total;
        }
        off += size;
    }
    CHECK(!memcmp(image, file, p.headers_size));
    size_t end = p.headers_size;
    for (uint32_t i = 0; i < p.section_count; ++i) {
        const struct kwin_pe_section *s = &p.sections[i];
        CHECK(s->rva >= end && zeros(image + end, s->rva - end));
        CHECK(!s->file_size || !memcmp(image + s->rva, file + s->file_offset, s->file_size));
        end = s->rva + s->file_size;
    }
    CHECK(zeros(image + end, p.image_size - end));
    printf("PE data only: %s, %" PRIu32 " sections, %" PRIu32 " image bytes, %u DIR64, "
           "startup gate (binding allowed): %s\n", path, p.section_count, p.image_size, total,
           kwin_pe_error(kwin_pe_check_start(&p, true)));
    free(image);
    free(file);
}

int main(int argc, char **argv) {
    probes();
    layouts();
    for (int i = 1; i < argc; ++i) inspect(argv[i]);
    printf("PE host checks: %u passed, no PE code executed\n", checks);
    return 0;
}
