/* Host acceptance: real VM implementation with simulated CPU registers and
 * host-allocated direct-map backing. Guest code is not executed by this test. */
#include "kwin_process.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <uchar.h>

static unsigned checks, allocations;
static int fail_after = -1;
#define CHECK(e) do { ++checks; if (!(e)) { \
    fprintf(stderr, "process failure: %s (%s:%d)\n", #e, __FILE__, __LINE__); \
    exit(1); } } while (0)
#define ID(name, id) S_##name = id,
enum ids { KWIN_PROCESS_APIS(ID) };
#undef ID

u64 kwin_vm_test_cr3, kwin_vm_test_cr4, kwin_vm_test_efer;
bool kwin_vm_test_nx = true;
static _Alignas(4096) u64 root[512];
void *phys_to_virt(u64 p) { return (void *)(uintptr_t)p; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void klog(const char *fmt, ...) { (void)fmt; CHECK(false); }
void *kmalloc_try(size_t n) {
    if (!fail_after) return NULL;
    if (fail_after > 0) --fail_after;
    void *p = malloc(n);
    CHECK(p);
    ++allocations;
    return p;
}
void kfree(void *p) { CHECK(p && allocations); --allocations; free(p); }

#define PG UINT64_C(4096)
#define IMAGE UINT64_C(0x400000)
#define DLL UINT64_C(0x181000000)
#define TOP UINT64_C(0x70000000)
#define LOW (TOP - 16 * PG)
#define RW (KWIN_VM_R | KWIN_VM_W)
#define RX (KWIN_VM_R | KWIN_VM_X)
#define STACKOUT (LOW + PG - 2)
#define NAME (LOW + 6 * PG)
#define APP "C:\\Test App\\Entry.exe"
static const char *args[] = { "-safe", "a b" };
static const char *env[] = { "CJK=\xe4\xb8\xad\xe6\x96\x87", "X=ok", "EMPTY=", "TEMP=C:\\Temp" };
static const struct kwin_startup_module modules[] = {
    { APP, IMAGE, 0x3000, 0x1000 },
    { "C:\\Test App\\Sample.dll", DLL, 0x2000, 0x1000 }
};

static struct kwin_startup_request request(void) {
    return (struct kwin_startup_request){
        .base = KWIN_PROCESS_BASE, .image_base = IMAGE, .image_bytes = 3 * PG,
        .stack_limit = LOW, .stack_top = TOP, .pid = 1001, .tid = 2002,
        .image_path = APP, .directory = "C:\\Test App",
        .args = args, .arg_count = ARRAY_LEN(args), .env = env, .env_count = ARRAY_LEN(env),
        .modules = modules, .module_count = ARRAY_LEN(modules)
    };
}
static kwin_vm *construct(void) {
    kwin_vm *v = kwin_vm_create();
    CHECK(v && kwin_vm_map(v, IMAGE, PG, KWIN_VM_R, "MZ", 2));
    CHECK(kwin_vm_map(v, IMAGE + PG, PG, RX, NULL, 0));
    CHECK(kwin_vm_map(v, IMAGE + 2 * PG, PG, RW, NULL, 0));
    CHECK(kwin_vm_map(v, DLL, PG, KWIN_VM_R, "MZ", 2));
    CHECK(kwin_vm_map(v, DLL + PG, PG, RX, NULL, 0));
    CHECK(kwin_vm_map(v, LOW, PG, RW, NULL, 0));
    CHECK(kwin_vm_map(v, LOW + PG, 15 * PG, RW, NULL, 0));
    return v;
}

static u64 val(const kwin_vm *v, u64 address, size_t size) {
    u64 data = 0;
    CHECK(size <= 8 && kwin_vm_read(v, &data, address, size));
    return data;
}
static void check_wide(const kwin_vm *v, u64 va, const char16_t *wide) {
    for (unsigned i = 0; ; ++i) {
        CHECK(val(v, va + 2 * i, 2) == wide[i]);
        if (!wide[i]) break;
    }
}
static u64 call(struct kwin_process *p, u32 op, u64 a, u64 b, u64 c) {
    struct regs r = {.rax = op, .rcx = a, .rdx = b, .r8 = c, .rip = 0x401000, .cs = 0x23};
    CHECK(kwin_process_call(p, &r));
    CHECK(r.rcx == a && r.rdx == b && r.r8 == c && r.rip == 0x401000 && r.cs == 0x23);
    return r.rax;
}
#define CALL(name,a,b,c) call(p,S_##name,a,b,c)
#define ERR() CALL(GetLastError,0,0,0)
#define SET(x) CALL(SetLastError,x,0,0)

static void ldr(const struct kwin_process *p) {
    const kwin_vm *v = p->vm;
    u64 head = p->layout.ldr;
    CHECK(p->layout.module_count == 2);
    CHECK(head && head == val(v, p->layout.peb + 0x18, 8));
    CHECK(val(v, head, 4) == 0x58 && val(v, head + 4, 1) == 1);
    u64 a = val(v, head + 0x10, 8), b = val(v, a, 8);
    CHECK(a != b && b != head + 0x10);
    for (unsigned link = 0; link < 3; ++link) {
        u64 h = head + 0x10 + 16 * link;
        u64 x = a + 16 * link, y = b + 16 * link;
        if (link == 2) {
            CHECK(val(v, h, 8) == y && val(v, y + 8, 8) == h);
        } else {
            CHECK(val(v, h, 8) == x && val(v, x + 8, 8) == h);
            CHECK(val(v, x, 8) == y && val(v, y + 8, 8) == x);
        }
        CHECK(val(v, y, 8) == h && val(v, h + 8, 8) == y);
    }
    CHECK(val(v, a + 0x30, 8) == IMAGE && val(v, b + 0x30, 8) == DLL);
    CHECK(val(v, a + 0x38, 8) == IMAGE + PG && val(v, b + 0x38, 8) == DLL + PG);
    CHECK(val(v, a + 0x40, 4) == 3 * PG && val(v, b + 0x40, 4) == 2 * PG);
    check_wide(v, val(v, a + 0x50, 8), u"C:\\Test App\\Entry.exe");
    check_wide(v, val(v, a + 0x60, 8), u"Entry.exe");
    check_wide(v, val(v, b + 0x50, 8), u"C:\\Test App\\Sample.dll");
    check_wide(v, val(v, b + 0x60, 8), u"Sample.dll");
}

static void basics(struct kwin_process *p) {
    kwin_vm *v = p->vm;
    CHECK(!kwin_vm_check(v, p->layout.teb, 1, KWIN_VM_X));
    CHECK(!kwin_vm_check(v, p->layout.teb + p->layout.bytes, 1, KWIN_VM_X));
    CHECK(!kwin_vm_check(v, LOW - PG, 1, KWIN_VM_R));
    CHECK(CALL(GetCurrentProcessId,0,0,0) == 1001);
    CHECK(CALL(GetCurrentThreadId,0,0,0) == 2002);
    CHECK(CALL(GetCurrentProcess,0,0,0) == UINT64_MAX);
    CHECK(CALL(GetCurrentThread,0,0,0) == UINT64_MAX - 1);
    CHECK(CALL(GetProcessId,UINT64_MAX,0,0) == 1001);
    CHECK(CALL(GetThreadId,UINT64_MAX - 1,0,0) == 2002);
    CHECK(CALL(GetProcessIdOfThread,UINT64_MAX - 1,0,0) == 1001);
    CHECK(!CALL(GetThreadId,UINT64_MAX,0,0) && ERR() == 6);
    CHECK(!CALL(GetProcessId,77,0,0) && ERR() == 6);
    CHECK(!CALL(GetProcessIdOfThread,0,0,0) && ERR() == 6);
    CHECK(!SET(UINT64_MAX) && ERR() == UINT32_MAX);
    CHECK(val(v, p->layout.teb + 0x68, 4) == UINT32_MAX);
    CHECK(kwin_process_write_error(p, 0x1234) && ERR() == 0x1234);
    u32 e;
    CHECK(kwin_process_read_error(p, &e) && e == 0x1234);
    CHECK(!kwin_process_read_error(p, NULL));
    CHECK(CALL(GetCommandLineW,0,0,0) == p->layout.command_line);
    check_wide(v, p->layout.command_line, u"\"C:\\Test App\\Entry.exe\" \"-safe\" \"a b\"");
    CHECK(ERR() == 0x1234);
    CHECK(CALL(GetCurrentDirectoryW,0,0,0) == 12);
    CHECK(CALL(GetCurrentDirectoryW,11,STACKOUT,0) == 12);
    CHECK(val(v, STACKOUT, 2) == 0);
    CHECK(CALL(GetCurrentDirectoryW,12,STACKOUT,0) == 11);
    check_wide(v, STACKOUT, u"C:\\Test App");
    CHECK(!CALL(GetCurrentDirectoryW,12,IMAGE,0) && ERR() == 998);
    CHECK(!CALL(GetStartupInfoW,TOP - 103,0,0) && ERR() == 998);
    CHECK(!CALL(GetStartupInfoW,STACKOUT,0,0));
    CHECK(val(v, STACKOUT, 4) == 104);
    for (unsigned x = 4; x < 104; ++x) CHECK(!val(v, STACKOUT + x, 1));
    CHECK(!CALL(GetCurrentThreadStackLimits,STACKOUT,IMAGE,0) && ERR() == 998);
    CHECK(val(v, STACKOUT, 8) == 104);
    CHECK(!CALL(GetCurrentThreadStackLimits,STACKOUT,STACKOUT + 8,0));
    CHECK(val(v, STACKOUT, 8) == LOW && val(v, STACKOUT + 8, 8) == TOP);
    struct regs unk = {.rax = 0x100000200ull};
    CHECK(!kwin_process_call(p, &unk));
    /* A guest can mutate its in-memory PEB. This must not redirect
     * kernel copies or cross process boundaries. */
    u64 fake = UINT64_MAX;
    CHECK(kwin_vm_write(v, p->layout.peb + 0x20, &fake, 8));
    CHECK(CALL(GetCommandLineW,0,0,0) == p->layout.command_line);
    CHECK(CALL(GetCurrentDirectoryW,12,STACKOUT,0) == 11);
    check_wide(v, STACKOUT, u"C:\\Test App");
}

static void environment(struct kwin_process *p) {
    kwin_vm *v = p->vm;
    CHECK(kwin_vm_write(v, NAME, u"cJk", sizeof(u"cJk")));
    CHECK(CALL(GetEnvironmentVariableW,NAME,0,0) == 3);
    CHECK(CALL(GetEnvironmentVariableW,NAME,STACKOUT,2) == 3);
    CHECK(CALL(GetEnvironmentVariableW,NAME,STACKOUT,3) == 2);
    check_wide(v, STACKOUT, u"\u4e2d\u6587");
    CHECK(!CALL(GetEnvironmentVariableW,NAME,IMAGE,3) && ERR() == 998);
    CHECK(!CALL(GetEnvironmentVariableW,UINT64_MAX,STACKOUT,3) && ERR() == 998);
    CHECK(!CALL(GetEnvironmentVariableW,TOP - 1,STACKOUT,3) && ERR() == 998);
    CHECK(kwin_vm_write(v, NAME, u"EMpTy", sizeof(u"EMpTy")));
    CHECK(!CALL(GetEnvironmentVariableW,NAME,STACKOUT,1) && ERR() == 0);
    CHECK(val(v, STACKOUT, 2) == 0);
    CHECK(kwin_vm_write(v, NAME, u"NOPE", sizeof(u"NOPE")));
    CHECK(!CALL(GetEnvironmentVariableW,NAME,STACKOUT,1) && ERR() == 203);
    CHECK(kwin_vm_write(v, NAME, u"X", sizeof(u"X")));
    CHECK(CALL(GetEnvironmentVariableW,NAME,STACKOUT,3) == 2);
    check_wide(v, STACKOUT, u"ok");
    u64 address[KWIN_PROCESS_ENV_SLOTS];
    for (unsigned i = 0; i < KWIN_PROCESS_ENV_SLOTS; ++i) {
        address[i] = CALL(GetEnvironmentStringsW,0,0,0);
        CHECK(address[i] && address[i] != p->layout.environment);
        for (unsigned j = 0; j < i; ++j) CHECK(address[i] != address[j]);
        CHECK(!val(v, address[i] + p->layout.environment_bytes - 4, 4));
        check_wide(v, address[i], u"CJK=\u4e2d\u6587");
    }
    CHECK(!CALL(GetEnvironmentStringsW,0,0,0) && ERR() == 8);
    CHECK(!CALL(FreeEnvironmentStringsW,address[0] + 1,0,0) && ERR() == 87);
    CHECK(kwin_vm_write(v, address[0], u"x", 2));
    check_wide(v, address[1], u"CJK=\u4e2d\u6587");
    for (unsigned i = 0; i < KWIN_PROCESS_ENV_SLOTS; ++i) {
        CHECK(CALL(FreeEnvironmentStringsW,address[i],0,0) == 1);
        CHECK(!CALL(FreeEnvironmentStringsW,address[i],0,0) && ERR() == 87);
    }
    CHECK(CALL(GetEnvironmentStringsW,0,0,0) == address[0]);
    check_wide(v, address[0], u"CJK=\u4e2d\u6587");
    CHECK(CALL(FreeEnvironmentStringsW,address[0],0,0));
}

static void tls(struct kwin_process *p) {
    CHECK(!CALL(TlsGetValue,1,0,0) && ERR() == 87);
    for (unsigned i = 0; i < 64; ++i) {
        CHECK(CALL(TlsAlloc,0,0,0) == i);
        CHECK(!SET(7) && !CALL(TlsGetValue,i,0,0) && ERR() == 0);
        CHECK(CALL(TlsSetValue,i,UINT64_MAX - i,0) == 1);
        CHECK(val(p->vm, p->layout.teb + 0x1480 + 8 * i, 8) == UINT64_MAX - i);
        CHECK(CALL(TlsGetValue,i,0,0) == UINT64_MAX - i && ERR() == 0);
    }
    CHECK(CALL(TlsAlloc,0,0,0) == UINT32_MAX && ERR());
    CHECK(!CALL(TlsSetValue,64,0,0) && ERR() == 87);
    CHECK(!CALL(TlsFree,UINT32_MAX,0,0) && ERR() == 87);
    for (unsigned i = 0; i < 64; ++i) {
        CHECK(CALL(TlsFree,i,0,0));
        CHECK(!CALL(TlsFree,i,0,0) && ERR() == 87);
    }
    CHECK(!CALL(TlsAlloc,0,0,0) && !CALL(TlsGetValue,0,0,0) && !ERR());
}

static void failures(void) {
    struct kwin_process proc = {0}, *p = &proc;
    struct kwin_startup_request r = request();
    kwin_vm *vm = construct();
    CHECK(!kwin_process_map(p, NULL, &r));
    CHECK(!kwin_process_map(NULL, vm, &r));
    CHECK(!kwin_process_map(p, vm, NULL));
    unsigned saved = allocations;
    fail_after = 0;
    CHECK(!kwin_process_map(p, vm, &r));
    fail_after = 1;
    CHECK(!kwin_process_map(p, vm, &r));
    CHECK(allocations == saved);
    fail_after = -1;
    struct kwin_startup_module bad[2] = {modules[0], modules[1]};
    r.modules = bad;
#define BAD(x) do { bad[0] = modules[0]; bad[1] = modules[1]; x; \
    CHECK(!kwin_process_map(p, vm, &r)); CHECK(allocations == saved && !p->snapshot); } while (0)
    BAD(bad[0].name = "C:\\wrong.exe");
    BAD(bad[1].name = NULL);
    BAD(bad[1].name = "C:\\Test\\");
    BAD(bad[1].base = IMAGE);
    BAD(bad[1].base = 0x60000000);
    BAD(bad[1].base = LOW - PG);
    BAD(bad[1].base = KWIN_PROCESS_BASE);
    BAD(bad[1].entry_rva = 0x2000);
    BAD(bad[1].entry_rva = 0x100);
    BAD(bad[1].image_size = 0);
    BAD(bad[1].image_size = 0x2001);
    BAD(bad[0].image_size = 0x4000);
#undef BAD
    r = request();
    r.module_count = KWIN_STARTUP_MAX_MODULES + 1;
    CHECK(!kwin_process_map(p, vm, &r));
    r = request();
    r.base = LOW - 5 * PG; /* private environment copies would cover the guard */
    CHECK(!kwin_process_map(p, vm, &r));
    CHECK(kwin_vm_map(vm, LOW - PG, PG, RW, NULL, 0));
    r = request();
    CHECK(!kwin_process_map(p, vm, &r));
    CHECK(!kwin_process_ready(p));
    kwin_process_release(p);
    kwin_vm_destroy(vm);
    CHECK(!allocations);
}
static void fixture(void) {
    struct kwin_process proc = {0}, *p = &proc;
    kwin_vm *v = construct();
    CHECK(kwin_process_fixture(p, v, "C:\\KamenOS\\Signal.exe", IMAGE, 3 * PG, 0x1000, LOW, TOP));
    CHECK(kwin_vm_seal(v) && kwin_process_ready(p));
    check_wide(v, CALL(GetCommandLineW,0,0,0), u"\"C:\\KamenOS\\Signal.exe\" \"--diagnostic\"");
    CHECK(CALL(GetCurrentDirectoryW,260,STACKOUT,0) == 10);
    check_wide(v, STACKOUT, u"C:\\KamenOS");
    CHECK(!ERR());
    u64 head = p->layout.ldr + 0x30;
    CHECK(val(v, head, 8) == head && val(v, head + 8, 8) == head);
    kwin_process_release(p);
    kwin_vm_destroy(v);
    CHECK(!allocations);
}
int main(void) {
    kwin_vm_test_cr3 = virt_to_phys(root);
    struct kwin_process proc = {0}, *p = &proc;
    struct kwin_startup_request req = request();
    kwin_vm *vm = construct();
    CHECK(kwin_process_map(p, vm, &req));
    CHECK(!kwin_process_map(p, vm, &req) && !kwin_process_ready(p));
    struct regs reg = {.rax = S_GetLastError};
    CHECK(!kwin_process_call(p, &reg));
    CHECK(kwin_vm_seal(vm) && kwin_process_ready(p));
    ldr(p);
    basics(p);
    environment(p);
    tls(p);
    kwin_process_release(p);
    kwin_process_release(p);
    CHECK(!kwin_process_ready(p) && !kwin_process_call(p, &reg));
    kwin_vm_destroy(vm);
    CHECK(!allocations);
    failures();
    fixture();
    printf("Win64 process: %u checks, 20 services, guest VM copy/permissions, no leaked allocations\n", checks);
    return 0;
}
