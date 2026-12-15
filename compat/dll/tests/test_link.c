/* Host-only: PE images remain inert; test both multi-DLL input and failures. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kwin_bytes.h"

static unsigned checks;
#define CHECK(test) do { checks++; if (!(test)) { \
    fprintf(stderr,"kwin_link:%d assertion: %s\n",__LINE__,#test); exit(1); } } while (0)
static struct kwin_link_workspace work;
static struct kwin_pe_plan plan;
enum { LEN=0x4000, D=0x2000, ILT=0x2040, IAT=0x2080, A=0x20c0, B=0x20d0,
       FN=0x2100, FN2=0x2120, DATA_END=0x2400, NX=0x60000000 };
#define ORD (UINT64_C(1)<<63)
static uint8_t bytes[LEN], before[LEN];
static unsigned called;
static uint64_t resolve(void *ctx, const char *dll, const char *name, uint16_t ord) {
    (void)ctx;
    ++called;
    if (!strcmp(dll,"kernel32.dll") && name && !strcmp(name,"ExitProcess")) return NX+192;
    if (!strcmp(dll,"arith.dll")) {
        if (!name && ord==7) return NX+16;
        if (name && !strcmp(name,"AddBias")) return NX+32;
        if (name && !strcmp(name,"Bad")) return UINT64_MAX;
        if (name && !strcmp(name,"Null")) return 1;
    }
    return 0;
}
static void put32(uint8_t *b, uint32_t v) {
    for (unsigned j=0; j<4; ++j) b[j]=(uint8_t)(v>>(j*8));
}
static void sym(unsigned index, uint64_t ref) {
    kdput64(bytes+ILT+index*8,ref);
    kdput64(bytes+IAT+index*8,ref);
}
static void reset(void) {
    called=0;
    plan=(struct kwin_pe_plan){
        .image_base=0x400000, .headers_size=512, .image_size=LEN, .entry_rva=0x1000,
        .import_rva=D, .import_size=60, .iat_rva=IAT, .iat_size=40,
        .section_count=2, .sections={{0x1000,512,5,512,512},{D,4096,4,1024,DATA_END-D}}
    };
    memset(bytes,0,LEN);
    put32(bytes+D,ILT); put32(bytes+D+12,A); put32(bytes+D+16,IAT);
    put32(bytes+D+20,ILT+16); put32(bytes+D+32,B); put32(bytes+D+36,IAT+16);
    strcpy((char *)bytes+A,"KeRnEl32.dLl");
    strcpy((char *)bytes+B,"arITH.dLL");
    strcpy((char *)bytes+FN+2,"ExitProcess");
    strcpy((char *)bytes+FN2+2,"AddBias");
    sym(0,FN); sym(2,FN2); sym(3,ORD|7);
}
static int run(void) {
    return kwin_link_bind(&plan,bytes,LEN,resolve,NULL,&work);
}
static void reject(int want, int line) {
    memcpy(before,bytes,LEN);
    int got=run();
    if (got!=want) fprintf(stderr,"case at line %d: wanted %s got %s\n",
                           line,kwin_link_error(want),kwin_link_error(got));
    CHECK(got==want);
    CHECK(!memcmp(before,bytes,LEN));
}
#define REJECT(rc) reject((rc),__LINE__)
static void ok(void) {
    memcpy(before,bytes,LEN);
    kdput64(before+IAT,NX+192); kdput64(before+IAT+16,NX+32);
    kdput64(before+IAT+24,NX+16);
    CHECK(run()==KWIN_LINK_OK);
    CHECK(work.table_count==2 && work.slot_count==3 && called==3);
    CHECK(!memcmp(before,bytes,LEN));
}
static void test_synthetic(void) {
    reset(); ok(); REJECT(KWIN_LINK_THUNK);
    reset(); plan.sections[1].flags|=KWIN_PE_W; ok();
    reset(); put32(bytes+D,0); put32(bytes+D+20,0); ok();
    reset(); plan.iat_rva=plan.iat_size=0; ok();
    reset(); plan.import_size=DATA_END-D; ok();
    reset(); put32(bytes+D+8,UINT32_MAX); ok();
    reset(); plan.import_rva=plan.import_size=plan.iat_rva=plan.iat_size=0;
    CHECK(run()==KWIN_LINK_OK && !called);
    reset(); CHECK(kwin_link_bind(NULL,bytes,LEN,resolve,0,&work)==KWIN_LINK_ARGUMENT);
    CHECK(kwin_link_bind(&plan,bytes,LEN-1,resolve,0,&work)==KWIN_LINK_ARGUMENT);
    CHECK(kwin_link_bind(&plan,bytes,LEN,NULL,0,&work)==KWIN_LINK_ARGUMENT);
    CHECK(kwin_link_bind(&plan,bytes,LEN,resolve,0,NULL)==KWIN_LINK_ARGUMENT);
    CHECK(kwin_link_bind(&plan,(uint8_t *)&work,LEN,resolve,0,&work)==KWIN_LINK_ARGUMENT);
    reset(); plan.section_count=KWIN_PE_MAX_SECTIONS+1; REJECT(KWIN_LINK_ARGUMENT);
    reset(); plan.import_rva=plan.import_size=0; REJECT(KWIN_LINK_DESCRIPTOR);
    reset(); plan.import_size=UINT32_MAX; REJECT(KWIN_LINK_BOUNDS);
    reset(); plan.import_size=59; REJECT(KWIN_LINK_DESCRIPTOR);
    reset(); plan.import_rva=UINT32_MAX; REJECT(KWIN_LINK_BOUNDS);
    reset(); plan.iat_size=0; REJECT(KWIN_LINK_BOUNDS);
    reset(); plan.iat_size=39; REJECT(KWIN_LINK_THUNK);
    reset(); plan.iat_rva=0x1000; REJECT(KWIN_LINK_BOUNDS);
    reset(); bytes[D+4]=1; REJECT(KWIN_LINK_DESCRIPTOR);
    reset(); bytes[D+8]=1; REJECT(KWIN_LINK_DESCRIPTOR);
    reset(); bytes[D+59]=1; REJECT(KWIN_LINK_DESCRIPTOR);
    reset(); put32(bytes+D+36,0); REJECT(KWIN_LINK_DESCRIPTOR);
    reset(); put32(bytes+D+12,0x1000); REJECT(KWIN_LINK_BOUNDS);
    reset(); put32(bytes+D+16,0xffffffff); REJECT(KWIN_LINK_BOUNDS);
    reset(); put32(bytes+D+20,DATA_END-7); REJECT(KWIN_LINK_BOUNDS);
    reset(); bytes[FN2+2]='a'; REJECT(KWIN_LINK_UNRESOLVED); CHECK(called==2);
    reset(); bytes[B]='/'; REJECT(KWIN_LINK_DLL); CHECK(!called);
    reset(); strcpy((char *)bytes+B,"C:foo"); REJECT(KWIN_LINK_DLL);
    reset(); strcpy((char *)bytes+B,"a..dll"); REJECT(KWIN_LINK_DLL);
    reset(); strcpy((char *)bytes+B,"a."); REJECT(KWIN_LINK_DLL);
    reset(); bytes[B]=0; REJECT(KWIN_LINK_DLL);
    reset(); sym(3,ORD|6); REJECT(KWIN_LINK_UNRESOLVED); CHECK(called==3);
    reset(); sym(3,ORD|0x10007); REJECT(KWIN_LINK_THUNK);
    reset(); sym(3,UINT64_C(0x100000000)+FN); REJECT(KWIN_LINK_THUNK);
    reset(); sym(2,0); REJECT(KWIN_LINK_THUNK);
    reset(); sym(2,0x1000); REJECT(KWIN_LINK_BOUNDS);
    reset(); sym(2,0x80000000); REJECT(KWIN_LINK_THUNK);
    reset(); sym(2,0x120); REJECT(KWIN_LINK_BOUNDS);
    reset(); sym(2,DATA_END); REJECT(KWIN_LINK_BOUNDS);
    reset(); sym(2,DATA_END-5); memcpy(bytes+DATA_END-3,"abc",3); REJECT(KWIN_LINK_NAME);
    reset(); bytes[FN2+2]=0xff; REJECT(KWIN_LINK_NAME);
    reset(); bytes[FN2+2]=0; REJECT(KWIN_LINK_NAME);
    reset(); strcpy((char *)bytes+FN2+2,"Bad"); REJECT(KWIN_LINK_ADDRESS);
    reset(); strcpy((char *)bytes+FN2+2,"Null"); REJECT(KWIN_LINK_ADDRESS);
    reset(); put32(bytes+D+20,IAT+16); REJECT(KWIN_LINK_ALIAS);
    reset(); put32(bytes+D+20,0); put32(bytes+D+36,IAT); REJECT(KWIN_LINK_ALIAS);
    reset(); put32(bytes+D+20,IAT); put32(bytes+D+36,ILT); plan.iat_rva=plan.iat_size=0;
    REJECT(KWIN_LINK_ALIAS); CHECK(!called);
    reset(); plan.reloc_rva=IAT+1; plan.reloc_size=2; REJECT(KWIN_LINK_ALIAS);
    reset(); plan.sections[1].flags|=KWIN_PE_X; REJECT(KWIN_LINK_BOUNDS);
    reset(); plan.sections[1].flags=KWIN_PE_W; REJECT(KWIN_LINK_BOUNDS);
    reset(); bytes[IAT+8]=1; REJECT(KWIN_LINK_THUNK);
    reset(); bytes[IAT+24]=0; REJECT(KWIN_LINK_THUNK);
}
/* Every one-bit perturbation to the synthetic import section must either
 * fail without writing a byte or produce targets from the checked resolver. */
static void mutations(void) {
    unsigned failures=0;
    for (unsigned i=D;i<DATA_END;++i) for (unsigned j=0;j<8;++j) {
        reset(); bytes[i]^=(uint8_t)(1u<<j); memcpy(before,bytes,LEN);
        if (run()!=KWIN_LINK_OK) {
            CHECK(!memcmp(before,bytes,LEN)); failures++;
        } else {
            for (unsigned k=0;k<work.slot_count;k++)
                CHECK(work.slots[k].target==NX+192 || work.slots[k].target==NX+32 ||
                      work.slots[k].target==NX+16);
        }
    }
    CHECK(failures>100);
}
static uint64_t inventory(void *ctx, const char *dll, const char *name, uint16_t ord) {
    unsigned *count=ctx;
    CHECK(dll && *dll && (name ? !!*name : ord!=0));
    ++*count;
    /* Synthetic guest targets for inspecting table coverage only. */
    return 0x61000000ull+*count*8;
}
static void inspect(const char *path) {
    FILE *f=fopen(path,"rb"); CHECK(f!=NULL); CHECK(fseek(f,0,SEEK_END)==0);
    long n=ftell(f); CHECK(n>0 && n<=KWIN_PE_MAX_BYTES); rewind(f);
    uint8_t *buf=malloc((size_t)n); CHECK(buf && fread(buf,1,(size_t)n,f)==(size_t)n); fclose(f);
    CHECK(kwin_pe_parse(buf,(size_t)n,&plan)==0);
    CHECK(kwin_pe_check_start(&plan,true)==0);
    uint8_t *staged=malloc(plan.image_size); CHECK(staged);
    CHECK(kwin_pe_stage(buf,(size_t)n,&plan,plan.image_base,staged,plan.image_size)==0);
    unsigned count=0;
    int rc=kwin_link_bind(&plan,staged,plan.image_size,inventory,&count,&work);
    if (rc) fprintf(stderr,"inspect %s: %s\n",path,kwin_link_error(rc));
    CHECK(!rc && count==work.slot_count);
    printf("%s: %u DLL descriptors, %u imports parsed (inert)\n",path,work.table_count,count);
    free(staged); free(buf);
}
int main(int argc, char **argv) {
    test_synthetic(); mutations();
    for (int i=1;i<argc;++i) inspect(argv[i]);
    printf("kwin_link: %u checks, 8192 single-bit cases OK\n",checks);
    return 0;
}
