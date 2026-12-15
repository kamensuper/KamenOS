/* Host-only characterization of one signed launcher argument. No Windows code
 * runs here. Exercise the real KamenOS loader provider, not a stand-in EXE.
 * This intentionally has no DLLs: separate bad flags from absent modules. */
#ifndef KWIN_VM_HOST_TEST
#error "Only compile as a standalone host test"
#endif
#include "compat/dll/kwin_dll_vm.h"
#include <stdio.h>
#include <stdlib.h>
#include <uchar.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "failed: %s\n", #x); exit(1); } } while (0)
#define ID(name, id, n) OP_##name = id,
enum { KWIN_DLL_APIS(ID) };
#undef ID

/* Same kernel host-test boundary as compat/firefox/tests/search.c. */
u64 kwin_vm_test_cr3, kwin_vm_test_cr4, kwin_vm_test_efer = 0x501;
bool kwin_vm_test_nx = true;
static _Alignas(4096) u64 root[512];
static unsigned live;
void *phys_to_virt(u64 addr) { return (void *)(uintptr_t)addr; }
u64 virt_to_phys(void *p) { return (u64)(uintptr_t)p; }
void *kmalloc_try(size_t n) { void *p = malloc(n); CHECK(p); ++live; return p; }
void kfree(void *p) { CHECK(p && live); free(p); --live; }
void klog(const char *fmt, ...) { (void)fmt; CHECK(false); }

static struct kwin_dll_registry registry;
static struct kwin_link_workspace workspace;
static const u64 address = 0x200000;
static const char16_t path[] = u"C:\\Mozilla\\nss3.dll";

static void query(kwin_vm *vm, u32 flags, u32 expected) {
    u64 params[12] = {address, 0, flags};
    u64 result = UINT64_MAX;
    u32 error = 0;
    CHECK(kwin_dll_call(&registry, vm, OP_LoadLibraryExW, params, &result, &error));
    CHECK(!result && error == expected && !registry.failed && registry.count == 1);
    printf("host only: LoadLibraryExW(..., NULL, 0x%x) -> NULL, last_error=%u\n", flags, error);
}

int main(void) {
    kwin_vm_test_cr3 = virt_to_phys(root);
    kwin_vm *vm = kwin_vm_create();
    CHECK(vm && kwin_vm_map(vm, address, 4096, KWIN_VM_R, path, sizeof path));
    CHECK(kwin_vm_seal(vm));
    /* Metadata only. Nothing staged, patched or executed. */
    CHECK(kwin_dll_init(&registry, "C:\\Mozilla\\firefox.exe", 0x140000000ULL,
                        0x10a000, 0x3aeb0, NULL, NULL) == KWIN_DLL_OK);
    CHECK(kwin_dll_link(&registry, &workspace) == KWIN_DLL_OK);
    query(vm, 0, 126);              /* missing module */
    query(vm, KDS_APP, 126);        /* recognized application search scope */
    query(vm, 8, 87);               /* actual R8D at firefox.exe +0x26686 */
    query(vm, 0x80000000u, 87);     /* unknown flags remain invalid */
    kwin_vm_destroy(vm);
    CHECK(!live);
    return 0;
}
