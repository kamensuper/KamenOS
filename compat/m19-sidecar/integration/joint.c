/* Host-only interaction check. Reuse the repository's hardware and panel
 * harness; link its production USER32, GDI, GUI, WM and checked VM together.
 * No PE runs, no HWND is created and there is no guest or screen capture. */
#define main upstream_gdi_suite
#include "../../gdi/test.c"
#undef main
#include "win_user32.h"

static u64 user(u32 selector, const u64 args[12]) {
    kwu_result r = {0};
    CHECK(kwu_call(vm, selector, args, &r));
    CHECK(!r.proc && !r.error && !r.wait && !r.sync);
    return r.value;
}
#define U(name,...) user(KWU_##name, (const u64[12]){__VA_ARGS__})

static u64 image(u64 dc, u64 slot) {
    u32 header[10] = {40,4,(u32)-4,1|(32u<<16)};
    u64 data = 0;
    CHECK(kwin_vm_write(vm, BASE, header, sizeof header));
    u64 bitmap = G(CreateDIBSection, dc, BASE, 0, slot, 0, 0);
    CHECK(bitmap && kwin_vm_read(vm, &data, slot, 8) && data);
    return bitmap;
}

int main(int argc, char **argv) {
    CHECK(argc == 2 && argv[1][0] >= '0' && argv[1][0] <= '3' && !argv[1][1]);
    unsigned mode = argv[1][0]-'0';
    static u32 frame[640*480];
    screen = (surf_t){frame,640,480,{0,0,640,480}};
    wm_init();
    const unsigned start = allocs;
    kwin_vm_test_cr3 = virt_to_phys(kernel_root);
    kwin_vm_test_efer = 0x501;
    vm = kwin_vm_create();
    CHECK(vm && kwin_vm_map(vm, BASE, PG, KWIN_VM_R|KWIN_VM_W, NULL, 0));
    CHECK(kwin_vm_map(vm, KWU_SCRATCH_VA, PG, KWIN_VM_R|KWIN_VM_W, NULL, 0));
    CHECK(kwu_map_callbacks(vm) && kwg_map_bitmap_pool(vm));
    CHECK(kwin_vm_seal(vm) && kwu_open(vm));

    /* A thread post is not native input. Keep the two device contexts alive
     * while polling, then check both pixel content and the original payload. */
    const u64 msg = BASE + 128, payload = 0x1234567887654321ULL;
    const u32 input = (0x1c07u << 16) | 1, posted = (0x98u << 16) | 1;
    CHECK(U(PostMessageW, 0, 0x8001, payload, 0x2468) == 1);
    u64 src = G(CreateCompatibleDC, 0), dst = G(CreateCompatibleDC, 0);
    CHECK(src && dst && src != dst);
    u64 a = image(src, BASE+48), b = image(dst, BASE+56);
    u64 old_a = G(SelectObject, src, a), old_b = G(SelectObject, dst, b);
    CHECK(old_a && old_b && a != b);
    CHECK(G(SetPixelV, src, 2, 1, 0x123456));
    u64 taken = U(PeekMessageW, msg, 0, 0, 0, input);
    CHECK(taken == ((mode & 1) ? 0u : 1u));
    CHECK(G(BitBlt, dst, 1, 2, 1, 1, src, 2, 1, 0xcc0020));
    CHECK(G(GetPixel, dst, 1, 2) == 0x123456);
    u64 caps = G(GetDeviceCaps, src, 38);
    CHECK(caps == ((mode & 2) ? 0x2809u : 0u));
    if (!taken) CHECK(U(PeekMessageW, msg, 0, 0, 0, posted) == 1);
    u64 body[4] = {0};
    CHECK(kwin_vm_read(vm, body, msg, sizeof body));
    CHECK(!body[0] && body[1] == 0x8001 && body[2] == payload && body[3] == 0x2468);
    CHECK(!U(PeekMessageW, msg, 0, 0, 0, 1));
    CHECK(G(SelectObject, src, old_a) == a && G(SelectObject, dst, old_b) == b);
    CHECK(G(DeleteObject, a) && G(DeleteObject, b));
    CHECK(G(DeleteDC, src) && G(DeleteDC, dst));
    kwu_close(vm);
    kwin_vm_destroy(vm);
    CHECK(!wm_count() && allocs == start);
    printf("host variant=%u input_took_post=%u RASTERCAPS=%#x copied_pixel=123456 checks=%u\n",
           mode, (unsigned)taken, (unsigned)caps, checks);
    return 0;
}
