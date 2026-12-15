/* M19-Launcher-Route provider test, NOT guest or execution evidence.
 * Reuse the repository's exact five-image host setup; privately stage the
 * pinned originals, never execute a PE or modify its source bytes. */
#ifndef KWIN_VM_HOST_TEST
#error "Only compile as a standalone host test"
#endif
#define main upstream_late_suite
#include "compat/firefox/test_ff_late.c"
#undef main

static u64 first_folder(void) {
    const u64 handle = dynamic(0, 0x24a, APP + 0x6e468, 0, KDS_SYSTEM, 0);
    CHECK(handle == 0x4e137000 && !ptr_at(APP + 0x75258));
    CHECK(ptr_at(APP + 0x754a8) == APP + 0x62666);
    /* Model compiler delay stores only in the throwaway VM's RW/NX data.
     * Same mechanism as resolve_table() upstream, limited to this one cell. */
    put(APP + 0x75258, &handle, 8);
    const u64 thunk = dynamic(0, 0x242, handle, APP + 0x6e34c, 0, 0);
    CHECK(thunk == kwin_invoke_address(KFFD_SHGetKnownFolderPath));
    put(APP + 0x754a8, &thunk, 8);
    CHECK(kwin_ff_late_validate(&s));
    const u64 back_to_exe = APP + 0x29232;
    CHECK(kwin_ff_late_permits(&s, KFFD_SHGetKnownFolderPath, back_to_exe));
    struct regs r = frame(KFFD_SHGetKnownFolderPath, APP + 0x63020, 0x5100, 0, DATA);
    put(r.rsp, &back_to_exe, 8);
    CHECK(kwin_ff_late_call(&s, &proc, profile, &r));
    CHECK(!r.rax && ptr_at(DATA));
    CHECK(s.granted[0] == 1 && s.calls[0] == 1 && !s.granted[1]);
    return thunk;
}

static void second_lookup(u64 thunk) {
    const u64 handle = dynamic(1, 0x244, KFM_BASE + 0xa1a7c, 0, 0, 0);
    CHECK(handle == 0x4e137000);
    const u64 ret = KFM_BASE + 0x56eba;
    struct regs r = frame(0x242, handle, KFM_BASE + 0x9c98e, 0, 0);
    r.rsp = 0x6ffff068;
    put(r.rsp, &ret, 8);
    u64 args[12], value = 0;
    u32 error = 0xdeadbeef;
    CHECK(ptr_at(r.rsp) == ret && kwin_vm_check(vm, ret, 1, RX));
    CHECK(!kwin_vm_check(vm, ret, 1, KWIN_VM_W));
    CHECK(kwin_invoke_args(vm, &r, 2, args));
    CHECK(kwin_dll_call(&g, vm, 0x242, args, &value, &error));
    CHECK(value == thunk && error == 0xdeadbeef && kwin_ff_late_validate(&s));
    CHECK(!kwin_ff_late_observe(&s, &r, value));
    CHECK(!s.granted[1] && !s.calls[1] && kwin_ff_late_validate(&s));
    CHECK(!kwin_ff_late_permits(&s, KFFD_SHGetKnownFolderPath, KFM_BASE + 0x56ee3));
    CHECK(ptr_at(APP + 0x754a8) == thunk);
}

/* Independent controls, not a continuation of the stopped process. */
static void list_inputs(void) {
    u16 asset = UINT16_MAX;
    wide(WIDE, "C:\\Mozilla\\dependentlibs.list");
    CHECK(kwin_ffi_lookup_path(&ids, WIDE, &asset, true) == 2);
    wide(WIDE, "C:\\Mozilla\\mozglue.dll");
    CHECK(!kwin_ffi_lookup_path(&ids, WIDE, &asset, true) && asset == 1);
    const u32 before = g.modules[positions[1]].refs;
    CHECK(!dynamic(0, 0x24b, WIDE, 0, 8, 87));
    CHECK(g.modules[positions[1]].refs == before);
    CHECK(dynamic(0, 0x24b, WIDE, 0, 0, 0) == KFM_BASE);
    CHECK(dynamic(0, 0x245, KFM_BASE, 0, 0, 0) == 1);
    CHECK(g.modules[positions[1]].refs == before);
}

int main(int argc, char **argv) {
    CHECK(argc == 2);
    setup(argv[1]);
    second_lookup(first_folder());
    list_inputs();
    kwin_ff_late_release(&s);
    kwin_winrt_release(&com);
    kwin_userobjects_release(&objects);
    kwin_ff_registry_release(&keys);
    kfs_storage_release(&volume);
    kwin_ff_handles_release(&handles);
    kwin_profile_close(profile);
    finish();
    for (u32 j = 0; j < 5; ++j) { free(image[j]); free(assets[j]); }
    puts("Host ABI only: EXE delay S_OK; MOZ name resolves; observation rejects; no MOZ grant.");
    puts("Host controls only: list lookup=2; registered mozglue flags=8 -> 87; flags=0 -> module.");
    return 0;
}
