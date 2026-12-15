/* Host-only, pure data checks. This test never executes PE or bridge bytes.
 * cc -std=gnu11 -Ikernel compat/tests/kwin_bind_test.c kernel/kwin_bind.c \
 *    kernel/kwin_bridge.S -o build/kwin_bind_test
 * Add -DKWIN_BIND_FIXTURE -Ibuild kernel/kwin_pe.c to also exercise the
 * generated PE fixture through the real loader and binder.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kwin_bind.h"
#ifdef KWIN_BIND_FIXTURE
#include "kwin-fixtures/kwin_fixtures.h"
#endif

static unsigned checks;
#define CHECK(test) do { \
    checks++; \
    if (!(test)) { fprintf(stderr, "kwin_bind:%d failed: %s\n", __LINE__, #test); exit(1); } \
} while (0)
enum {
    BASE = 0x400000, SIZE = 0x3000, DIR = 0x2000, ILT = 0x2040, IAT = 0x2060,
    DLL = 0x2080, STD = 0x2090, WRITE = 0x20b0, EXIT = 0x20d0, END = 0x2200
};
static uint8_t bytes[SIZE], before[SIZE];
static struct kwin_pe_plan plan;

static void put32(uint8_t *p, uint32_t v) {
    for (unsigned i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (8*i));
}
static void put64(uint8_t *p, uint64_t v) {
    for (unsigned i = 0; i < 8; i++) p[i] = (uint8_t)(v >> (8*i));
}
static void ref(unsigned index, uint64_t value) {
    put64(bytes + ILT + index * 8, value);
    put64(bytes + IAT + index * 8, value);
}
static void reset(void) {
    plan = (struct kwin_pe_plan){
        .image_base = BASE, .image_size = SIZE, .headers_size = 512,
        .entry_rva = 0x1000, .import_rva = DIR, .import_size = 40,
        .iat_rva = IAT, .iat_size = 32, .section_count = 2,
        .sections = {{0x1000, 512, KWIN_PE_R | KWIN_PE_X, 512, 512},
                     {DIR, 4096, KWIN_PE_R, 1024, 512}}
    };
    memset(bytes, 0, SIZE);
    put32(bytes + DIR, ILT);
    put32(bytes + DIR + 12, DLL);
    put32(bytes + DIR + 16, IAT);
    ref(0, STD); ref(1, WRITE); ref(2, EXIT);
    strcpy((char *)bytes + DLL, "KerNEL32.dLl");
    bytes[STD] = 17; /* a nonzero hint is not an ordinal */
    strcpy((char *)bytes + STD + 2, "GetStdHandle");
    strcpy((char *)bytes + WRITE + 2, "WriteFile");
    strcpy((char *)bytes + EXIT + 2, "ExitProcess");
}
static void rejected(enum kwin_bind_status expected, unsigned line) {
    memcpy(before, bytes, SIZE);
    enum kwin_bind_status got = kwin_bind(&plan, bytes, SIZE);
    if (got != expected)
        fprintf(stderr, "case line %u: expected %s, got %s\n", line,
                kwin_bind_strerror(expected), kwin_bind_strerror(got));
    CHECK(got == expected);
    CHECK(!memcmp(before, bytes, SIZE));   /* no partial binding, even on a late error */
}
#define REJECT(rc) rejected((rc), __LINE__)
static void accepted(unsigned a, unsigned b, unsigned c) {
    memcpy(before, bytes, SIZE);
    put64(before + IAT, KWIN_BRIDGE_VA + a);
    put64(before + IAT + 8, KWIN_BRIDGE_VA + b);
    put64(before + IAT + 16, KWIN_BRIDGE_VA + c);
    CHECK(kwin_bind(&plan, bytes, SIZE) == KWIN_BIND_OK);
    CHECK(!memcmp(before, bytes, SIZE));  /* names, table terminator and text unchanged */
}
static void normal(void) {
    accepted(KWIN_GETSTD_OFF, KWIN_WRITEFILE_OFF, KWIN_EXITPROCESS_OFF);
}
static void positive(void) {
    reset(); normal();
    REJECT(KWIN_BIND_THUNK);              /* already bound */
    reset(); plan.sections[1].flags |= KWIN_PE_W; normal();
    reset(); put32(bytes + DIR, 0); normal();   /* no OriginalFirstThunk */
    reset(); plan.iat_rva = plan.iat_size = 0; normal();
    reset(); plan.import_size = END - DIR; normal();
    reset(); put32(bytes + DIR + 8, UINT32_MAX); normal();
    reset(); ref(0, EXIT); ref(2, STD);
    accepted(KWIN_EXITPROCESS_OFF, KWIN_WRITEFILE_OFF, KWIN_GETSTD_OFF);
    reset(); ref(0, EXIT); ref(1, 0); plan.iat_size = 16;
    memcpy(before, bytes, SIZE);
    put64(before + IAT, KWIN_BRIDGE_VA + KWIN_EXITPROCESS_OFF);
    CHECK(kwin_bind(&plan, bytes, SIZE) == KWIN_BIND_OK);
    CHECK(!memcmp(before, bytes, SIZE));
    reset(); plan.import_rva = plan.import_size = plan.iat_rva = plan.iat_size = 0;
    memcpy(before, bytes, SIZE);
    CHECK(kwin_bind(&plan, bytes, SIZE) == KWIN_BIND_OK);
    CHECK(!memcmp(before, bytes, SIZE));
}
static void negative(void) {
    reset(); CHECK(kwin_bind(NULL, bytes, SIZE) == KWIN_BIND_ARGUMENT);
    CHECK(kwin_bind(&plan, NULL, SIZE) == KWIN_BIND_ARGUMENT);
    CHECK(kwin_bind(&plan, bytes, SIZE - 1) == KWIN_BIND_ARGUMENT);
    reset(); plan.section_count = KWIN_PE_MAX_SECTIONS + 1; REJECT(KWIN_BIND_ARGUMENT);
    reset(); plan.image_base = UINT64_MAX; REJECT(KWIN_BIND_ARGUMENT);
    reset(); plan.image_base = KWIN_BRIDGE_VA; REJECT(KWIN_BIND_COLLISION);
    reset(); plan.image_base = KWIN_BRIDGE_VA - 4096; REJECT(KWIN_BIND_COLLISION);
    reset(); plan.import_rva = plan.import_size = 0; REJECT(KWIN_BIND_DESCRIPTOR);
    reset(); plan.import_size = 39; REJECT(KWIN_BIND_BOUNDS);
    reset(); plan.import_size = UINT32_MAX; REJECT(KWIN_BIND_BOUNDS);
    reset(); plan.import_rva = UINT32_MAX; REJECT(KWIN_BIND_BOUNDS);
    reset(); bytes[DIR+4] = 1; REJECT(KWIN_BIND_DESCRIPTOR);
    reset(); bytes[DIR+8] = 2; REJECT(KWIN_BIND_DESCRIPTOR);
    reset(); bytes[DIR+39] = 1; REJECT(KWIN_BIND_DESCRIPTOR);  /* missing null descriptor */
    reset(); put32(bytes + DIR + 16, 0); REJECT(KWIN_BIND_DESCRIPTOR);
    reset(); put32(bytes + DIR + 12, END - 12); REJECT(KWIN_BIND_BOUNDS);
    reset(); bytes[DLL] = 'x'; REJECT(KWIN_BIND_DLL);
    reset(); bytes[DLL + 12] = 'x'; REJECT(KWIN_BIND_DLL);
    reset(); bytes[EXIT + 2] = 'e'; REJECT(KWIN_BIND_SYMBOL); /* exact case, no partial write */
    reset(); bytes[EXIT + 13] = 'A'; REJECT(KWIN_BIND_SYMBOL);
    reset(); ref(1, UINT64_C(0x8000000000000001)); REJECT(KWIN_BIND_ORDINAL);
    reset(); ref(2, UINT64_C(0x100000000) + EXIT); REJECT(KWIN_BIND_THUNK);
    reset(); ref(1, 0x80000000u + WRITE); REJECT(KWIN_BIND_THUNK);
    reset(); ref(0, 0); REJECT(KWIN_BIND_THUNK);
    reset(); ref(2, STD); REJECT(KWIN_BIND_THUNK);
    reset(); ref(3, EXIT); REJECT(KWIN_BIND_LIMIT);
    reset(); put64(bytes + IAT + 24, 1); REJECT(KWIN_BIND_THUNK);  /* missing IAT terminator */
    reset(); put64(bytes + IAT + 16, 0); REJECT(KWIN_BIND_THUNK); /* short IAT */
    reset(); put32(bytes + DIR, IAT); REJECT(KWIN_BIND_ALIAS);
    reset(); plan.iat_rva += 8; REJECT(KWIN_BIND_THUNK);
    reset(); plan.iat_size = 24; REJECT(KWIN_BIND_THUNK);
    reset(); plan.sections[1].flags = KWIN_PE_W; REJECT(KWIN_BIND_BOUNDS);
    reset(); plan.sections[1].flags |= KWIN_PE_X; REJECT(KWIN_BIND_BOUNDS);
    reset(); ref(2, 0x1000); REJECT(KWIN_BIND_BOUNDS);     /* code */
    reset(); ref(2, 0x100); REJECT(KWIN_BIND_BOUNDS);      /* headers */
    reset(); ref(2, 0x1700); REJECT(KWIN_BIND_BOUNDS);     /* gap */
    reset(); ref(2, END); REJECT(KWIN_BIND_BOUNDS);        /* uninitialized tail */
    reset(); put32(bytes + DIR, END - 7); REJECT(KWIN_BIND_BOUNDS);
    reset(); put32(bytes + DIR + 16, UINT32_MAX - 3); REJECT(KWIN_BIND_BOUNDS);
    reset(); put32(bytes + DIR + 16, 0x1000); REJECT(KWIN_BIND_BOUNDS);
    reset(); ref(2, END - 13); memcpy(bytes + END - 13, bytes + EXIT, 13);
    REJECT(KWIN_BIND_SYMBOL);   /* terminating zero falls into virtual tail */
}
int main(void) {
    positive();
    negative();
    CHECK(sizeof(kwin_bridge_page) == KWIN_PE_PAGE);
    CHECK(kwin_bridge_page[KWIN_GETSTD_OFF] != 0xcc);
    CHECK(kwin_bridge_page[KWIN_WRITEFILE_OFF] != 0xcc);
    CHECK(kwin_bridge_page[KWIN_EXITPROCESS_OFF] != 0xcc);
    CHECK(kwin_bridge_page[KWIN_BRIDGE_BYTES-1] == 0xcc);
#ifdef KWIN_BIND_FIXTURE
    CHECK(kwin_pe_parse(kwin_writefile_pe, sizeof(kwin_writefile_pe), &plan) == KWIN_PE_OK);
    CHECK(kwin_pe_check_start(&plan, true) == KWIN_PE_OK);
    CHECK(kwin_pe_check_start(&plan, false) == KWIN_PE_IMPORTS);
    CHECK(plan.image_size == SIZE && plan.iat_rva == IAT);
    CHECK(kwin_pe_stage(kwin_writefile_pe, sizeof(kwin_writefile_pe), &plan,
                        BASE, bytes, sizeof(bytes)) == KWIN_PE_OK);
    normal();
    puts("kwin_bind: generated writefile.exe staged and bound (not executed)");
#endif
    printf("kwin_bind: %u checks passed\n", checks);
    return 0;
}
