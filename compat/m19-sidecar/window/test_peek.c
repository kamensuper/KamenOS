/* Add a queue-category regression to M18's checked VM/headless WM harness.
 * Unmodified M18 should return 19 only for the exact lost-wake signature.
 * The guest counterpart lives in the ordinary CPL3 lifecycle fixture. */
#define main user32_m18_suite
#include "test_user32.c"
#undef main

enum {
    REMOVE = 1, NOYIELD = 2,
    KEY = 1, MOUSEMOVE = 2, MOUSEBUTTON = 4,
    POST = 8, TIMER = 0x10, PAINT_QS = 0x20, SEND = 0x40, HOTKEY = 0x80,
    INPUT = KEY | MOUSEMOVE | MOUSEBUTTON | 0x400 | 0x800 | 0x1000,
    PM_INPUT = INPUT << 16,
    PM_POST = (POST | HOTKEY | TIMER) << 16,
    PM_PAINT = PAINT_QS << 16, PM_SEND = SEND << 16
};

static bool peek(u64 hwnd, u32 lo, u32 hi, u32 flags) {
    kwu_result r = CALL(PeekMessageW, MESSAGE, hwnd, lo, hi, flags);
    CHECK(!r.error && !r.wait && !r.proc && r.value <= 1);
    return r.value != 0;
}

static int hidden_wake(u64 atom) {
    const u64 payload = 0x1234567887654321ull;
    u64 hidden = CALL(CreateWindowExW, 0, atom, TITLE, 0, 0, 0, 10, 10,
                      UINT64_MAX - 2, 0, INSTANCE, 0).value;
    CHECK(hidden && !live_count && !CALL(IsWindowVisible, hidden).value);
    u32 wake = (u32)CALL(RegisterWindowMessageW, NAME).value;
    CHECK(wake >= 0xc000 && wake <= 0xffff);
    CHECK(CALL(PostMessageW, hidden, wake, payload, 0x2468).value);
    msg_t sentinel = {.msg = 0x1234, .wp = 0x5678};
    PUT(MESSAGE, sentinel);
    if (peek(0, 0, 0, PM_INPUT | REMOVE)) {
        msg_t stolen = read_message();
        CHECK(stolen.hwnd == hidden && stolen.msg == wake);
        CHECK(stolen.wp == payload && stolen.lp == 0x2468);
        CHECK(!peek(hidden, wake, wake, 0));
        puts("M18 LOST WAKE: PM_QS_INPUT | PM_REMOVE consumed the posted HWND_MESSAGE event");
        return 19;
    }
    msg_t untouched = read_message();
    CHECK(!memcmp(&sentinel, &untouched, sizeof sentinel));
    CHECK(!peek(hidden, 0, 0, PM_PAINT | REMOVE));
    CHECK(!peek(0, 0, 0, PM_SEND | REMOVE));
    /* Filtering observes QS_POSTMESSAGE but must not remove the post. */
    CHECK(CALL(MsgWaitForMultipleObjectsEx, 0, 0, 0, POST, 0).value == 258);
    CHECK(CALL(GetQueueStatus, POST).value == 0x00080000);
    CHECK(!peek(hidden, wake - 1, wake - 1, PM_POST | REMOVE));
    CHECK(peek(hidden, wake, wake, PM_POST | NOYIELD));
    CHECK(read_message().wp == payload);
    CHECK(CALL(MsgWaitForMultipleObjectsEx, 0, 0, 0, POST, 4).value == 0);
    CHECK(peek(hidden, wake, wake, PM_POST | REMOVE));
    kwu_result r = CALL(DispatchMessageW, MESSAGE);
    CHECK(r.proc == CODE && r.hwnd == hidden && r.msg == wake);
    CHECK(r.wp == payload && r.lp == 0x2468);
    CHECK(!peek(0, 0, 0, 0));
    CHECK(CALL(DestroyWindow, hidden).value);
    return 0;
}

static void mixed_queue(u64 atom) {
    u64 hwnd = CREATE(atom, VISIBLE).value;
    CHECK(hwnd && live_count == 1);
    dispatch(hwnd, 7); dispatch(hwnd, 5); dispatch(hwnd, 24);

    /* A posted WM_KEYDOWN is still a post. The native event behind it must
     * be retrievable by an input-only pump without losing the posted item. */
    CHECK(CALL(PostMessageW, hwnd, 0x100, 'P', 1).value);
    CHECK(post(hwnd, 0x200, 0, 12) && post(hwnd, 0x100, 'N', 1));
    CHECK(!peek(UINT64_MAX, 0, 0, PM_INPUT | REMOVE));
    CHECK(peek(hwnd, 0x100, 0x100, PM_INPUT | REMOVE));
    CHECK(read_message().wp == 'N');
    CHECK(peek(hwnd, 0, 0, PM_INPUT | REMOVE));
    CHECK(read_message().msg == 0x200);
    CHECK(!peek(hwnd, 0, 0, PM_INPUT | REMOVE));
    CHECK(peek(hwnd, 0, 0, PM_PAINT | REMOVE));
    CHECK(read_message().msg == 15 && CALL(ValidateRect, hwnd, 0).value);
    CHECK(peek(hwnd, 0, 0, PM_POST | REMOVE));
    CHECK(read_message().wp == 'P');
    CHECK(!peek(0, 0, 0, 0));

    CHECK(CALL(SetTimer, hwnd, 11, 10, 0).value == 11);
    ticks += 10;
    CHECK(!peek(hwnd, 0, 0, PM_INPUT | PM_PAINT | REMOVE));
    CHECK(CALL(GetQueueStatus, TIMER).value == 0x00100010);
    CHECK(peek(hwnd, 0, 0, PM_POST | REMOVE));
    CHECK(read_message().msg == 0x113 && read_message().wp == 11);
    CHECK(CALL(KillTimer, hwnd, 11).value);
    CHECK(post(hwnd, 16, 0, 0));  /* native coalesced close */
    CHECK(!peek(hwnd, 0, 0, PM_INPUT | REMOVE));
    CHECK(peek(hwnd, 0, 0, PM_POST | PM_PAINT | REMOVE));
    CHECK(read_message().msg == 16);
    CHECK(CALL(DestroyWindow, hwnd).value);
    CHECK(!CALL(PostQuitMessage, 42).value);
    CHECK(peek(0, 0x400, 0x401, REMOVE));
    CHECK(read_message().msg == 18 && read_message().wp == 42);
    CHECK(!peek(0, 0, 0, 0));
}

int main(int argc, char **argv) {
    if (argc == 2 && !strcmp(argv[1], "--m18-suite")) return user32_m18_suite();
    CHECK(argc == 1);
    startup();
    u64 atom = CALL(RegisterClassW, CLASS).value;
    CHECK(atom);
    int rc = hidden_wake(atom);
    if (!rc) {
        mixed_queue(atom);
        CHECK(CALL(UnregisterClassW, atom, INSTANCE).value);
    }
    kwu_close(vm);
    kwin_vm_destroy(vm);
    CHECK(!allocs && !post && !bound && !live_count);
    if (!rc) printf("USER32 PM_QS PASS: %lu checks; posted wake, native input, paint, timer, close\n", checks);
    return rc;
}
