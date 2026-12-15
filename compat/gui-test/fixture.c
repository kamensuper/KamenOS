/* Signal: a freestanding, ordinary Win64 GUI program. It is built with
 * MinGW-w64's Windows headers and import libraries. There are no private
 * KamenOS imports, port operations, syscalls or test-only hypercalls.
 * The executable remains useful without an inherited stdout handle.
 */
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdint.h>

_Static_assert(sizeof(void *) == 8 && sizeof(WCHAR) == 2, "Win64 ABI required");
_Static_assert(sizeof(WNDCLASSW) == 72 && sizeof(PAINTSTRUCT) == 72, "Win64 window layout");
_Static_assert(sizeof(MSG) == 48, "Win64 message layout");

static const WCHAR app_class[] = L"SignalWindow";
static const WCHAR title[] = L"Signal.exe  /  Win64";
static HANDLE output;
static LARGE_INTEGER started;
static BOOL awake, painted, repainted, clicked, key_seen;
static unsigned generation, last_paint;
static const RECT pad = {24, 78, 456, 196};
static const COLORREF amber = RGB(255, 190, 85), mint = RGB(74, 226, 189);
static const COLORREF ink = RGB(15, 29, 48), text = RGB(237, 244, 251);
static const COLORREF muted = RGB(167, 188, 208);

static void trace(const char *line, DWORD n) {
    if (output && output != INVALID_HANDLE_VALUE) {
        DWORD done = 0;
        if (!WriteFile(output, line, n, &done, NULL) || done != n)
            output = NULL; /* No console on conventional graphical launches. */
    }
}
#define TRACE(s) trace(s "\n", (DWORD)sizeof(s))
#define REQUIRE(e, code) do { if (!(e)) { TRACE("FAIL-" #code); ExitProcess(code); } } while (0)

/* Validate the process *from within* the executable. TEB/PEB offsets
 * refer to the conventional x64 layout, not a KamenOS-owned structure.
 * Compare command line contents rather than assuming a specific path. */
static HINSTANCE check_process(void) {
    uintptr_t teb, peb;
    /* The SDK __readgsqword macro models its displacement as a low
       address and triggers GCC 14's spurious -Warray-bounds check. */
    __asm__ volatile ("movq %%gs:0x30, %0" : "=r"(teb));
    __asm__ volatile ("movq %%gs:0x60, %0" : "=r"(peb));
    REQUIRE(teb && peb, 101);
    REQUIRE(*(const uintptr_t *)(teb + 0x30) == teb, 102);
    REQUIRE(*(const uintptr_t *)(teb + 0x60) == peb, 103);
    DWORD pid = GetCurrentProcessId(), tid = GetCurrentThreadId();
    REQUIRE(pid && tid && *(const uintptr_t *)(teb + 0x40) == pid, 104);
    REQUIRE(*(const uintptr_t *)(teb + 0x48) == tid, 105);
    HINSTANCE base = *(HINSTANCE *)(peb + 0x10);
    REQUIRE(base && *(const WORD *)base == 0x5a4d, 106);
    uintptr_t params = *(const uintptr_t *)(peb + 0x20);
    const WCHAR *cmd = GetCommandLineW();
    REQUIRE(params && cmd && cmd[0], 107);
    WORD bytes = *(const WORD *)(params + 0x70);
    const WCHAR *serialized = *(const WCHAR *const *)(params + 0x78);
    REQUIRE(bytes >= 2 && !(bytes & 1) && serialized, 108);
    for (unsigned i = 0; i < bytes / 2; ++i)
        REQUIRE(cmd[i] && cmd[i] == serialized[i], 109);
    REQUIRE(cmd[bytes / 2] == 0 && serialized[bytes / 2] == 0, 110);
    SetLastError(0x1234);
    REQUIRE(GetLastError() == 0x1234 && *(const DWORD *)(teb + 0x68) == 0x1234, 111);
    DWORD slot = TlsAlloc();
    REQUIRE(slot != TLS_OUT_OF_INDEXES && !TlsGetValue(slot), 112);
    REQUIRE(TlsSetValue(slot, (LPVOID)cmd) && TlsGetValue(slot) == cmd, 113);
    REQUIRE(TlsFree(slot), 114);
    LARGE_INTEGER hz, current;
    REQUIRE(QueryPerformanceFrequency(&hz) && hz.QuadPart > 0, 115);
    REQUIRE(QueryPerformanceCounter(&started) && QueryPerformanceCounter(&current)
            && current.QuadPart >= started.QuadPart, 116);
    TRACE("STARTUP-OK");
    return base;
}

static void fill(HDC dc, const RECT *r, COLORREF rgb) {
    HBRUSH b = CreateSolidBrush(rgb);
    REQUIRE(b != NULL, 120);
    REQUIRE(FillRect(dc, r, b), 121);
    REQUIRE(DeleteObject(b), 122);
}
static void label(HDC dc, int x, int y, const WCHAR *s, COLORREF rgb) {
    int n = 0;
    while (s[n]) ++n;
    REQUIRE(SetTextColor(dc, rgb) != CLR_INVALID, 123);
    REQUIRE(TextOutW(dc, x, y, s, n), 124);
}

static void draw(HWND w) {
    PAINTSTRUCT ps;
    HDC dc = BeginPaint(w, &ps);
    REQUIRE(dc != NULL, 125);
    RECT client;
    REQUIRE(GetClientRect(w, &client), 126);
    fill(dc, &client, ink);
    REQUIRE(SetBkMode(dc, TRANSPARENT) != 0, 127);
    COLORREF accent = awake ? mint : amber;
    const RECT edge = {0, 0, 480, 4};
    fill(dc, &edge, accent);
    label(dc, 24, 22, L"S I G N A L", text);
    label(dc, 351, 22, L"PE32+  /  x64", muted);
    label(dc, 24, 47, awake ? L"Your input reached the Windows app." :
                             L"Click the panel or press Space.", muted);
    fill(dc, &pad, accent);
    LOGFONTW spec = {0};
    spec.lfHeight = -24;
    spec.lfWeight = FW_BOLD;
    HFONT heading = CreateFontIndirectW(&spec);
    REQUIRE(heading != NULL, 134);
    HGDIOBJ normal = SelectObject(dc, heading);
    REQUIRE(normal != NULL && normal != HGDI_ERROR, 135);
    label(dc, 44, 102, awake ? L"Signal received" : L"Send a signal", ink);
    REQUIRE(SelectObject(dc, normal) == (HGDIOBJ)heading, 136);
    REQUIRE(DeleteObject(heading), 137);
    label(dc, 44, 143, awake ? L"Click again to reset" : L"Waiting for input", ink);
    /* A pulse drawn with ordinary GDI, deliberately not a bitmap. */
    static const BYTE envelope[] = {8, 18, 30, 52, 28, 12, 24, 72, 44, 18, 8, 14};
    HBRUSH bar = CreateSolidBrush(ink);
    REQUIRE(bar != NULL, 128);
    for (unsigned i = 0; i < sizeof(envelope); ++i) {
        int half = awake ? envelope[i] / 2 : 2 + i % 3;
        int x = 278 + 13 * i;
        RECT r = {x, 137 - half, x + 7, 137 + half};
        REQUIRE(FillRect(dc, &r, bar), 129);
    }
    REQUIRE(DeleteObject(bar), 130);
    label(dc, 24, 216, L"Windows API  /  USER32 + GDI32", text);
    label(dc, 24, 241, L"Close the window to return to the desktop.", muted);
    REQUIRE(EndPaint(w, &ps), 131);
    if (!painted) {
        TRACE("PAINT-READY");
        painted = TRUE;
    } else if (last_paint != generation) {
        TRACE("PAINT-CHANGED");
        repainted = TRUE;
    }
    last_paint = generation;
}

static void change(HWND w) {
    LARGE_INTEGER now;
    REQUIRE(QueryPerformanceCounter(&now) && now.QuadPart >= started.QuadPart, 117);
    started = now;
    awake = !awake;
    ++generation;
    REQUIRE(InvalidateRect(w, NULL, FALSE), 132);
}

static LRESULT CALLBACK window_proc(HWND w, UINT msg, WPARAM wp, LPARAM lp) {
    switch (msg) {
    case WM_PAINT:
        draw(w);
        return 0;
    case WM_LBUTTONDOWN: {
        const int x = (short)LOWORD(lp), y = (short)HIWORD(lp);
        if (x >= pad.left && x < pad.right && y >= pad.top && y < pad.bottom) {
            TRACE("CLICK");
            clicked = TRUE;
            change(w);
        }
        return 0;
    }
    case WM_KEYDOWN:
        if (wp == VK_SPACE && !(lp & (1L << 30))) {
            TRACE("SPACE");
            key_seen = TRUE;
            change(w);
            return 0;
        }
        break;
    case WM_CLOSE:
        TRACE("CLOSE");
        REQUIRE(DestroyWindow(w), 133);
        return 0;
    case WM_DESTROY:
        TRACE("DESTROY");
        PostQuitMessage(painted && repainted && (clicked || key_seen) ? 42 : 0);
        return 0;
    }
    return DefWindowProcW(w, msg, wp, lp);
}

void WINAPI WinMainCRTStartup(void) {
    output = GetStdHandle(STD_OUTPUT_HANDLE);
    HINSTANCE module = check_process();
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = window_proc;
    wc.hInstance = module;
    wc.lpszClassName = app_class;
    REQUIRE(RegisterClassW(&wc), 140);
    HWND w = CreateWindowExW(0, app_class, title,
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 480, 280, NULL, NULL, module, NULL);
    REQUIRE(w != NULL, 141);
    ShowWindow(w, SW_SHOW); /* Returns whether the window was previously visible. */
    TRACE("WINDOW-OPEN");
    MSG msg;
    BOOL r;
    while ((r = GetMessageW(&msg, NULL, 0, 0)) > 0) {
        DispatchMessageW(&msg);
    }
    REQUIRE(r == 0 && msg.message == WM_QUIT, 142);
    TRACE("QUIT");
    ExitProcess((UINT)msg.wParam);
}
