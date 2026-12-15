# USER32: a posted wake must survive an input-only peek

Scope: **one service fix**, not Gecko admission or browser proof. The proposal
`peek-message.patch` touches only `kernel/win_user32.c` in a temporary build.
Replay from the untouched M18 checkout (commit
`a27f3a930d1dd6ef671d34c9a9d37f27dd81d4bb`) or pass `--source DIR`
pointing to the separately staged main-team M19-Launcher-Route tree. No signed
application files are needed, and the runners do not alter the source checkout.

## Finding and boundary

The imported-name audit identifies `PeekMessageW` in XUL's USER32 delay
table. That is not evidence that XUL ran or used a particular flag. The
existing one-thread lab implements two distinct paths:

- `RegisterClassW` / `GetClassInfoW` → `CreateWindowExW(HWND_MESSAGE)` →
  `PostMessageW` → queue wait → peek/get/dispatch → `DestroyWindow`.
  These hidden windows deliberately allocate no native surface.
- A top-level window goes through native creation, accepted
  `WM_NCCREATE` and `WM_CREATE`, show, damage and `WM_PAINT` with
  `BeginPaint` / `EndPaint`. See `kernel/win_user32.c` (M18: 499–566,
  605–660, 751–833, 1356–1374). Paint dispatched through the ordinary
  pump and synchronous `UpdateWindow` have different return paths.

The optional signed startup bridge permits only `PeekMessageW` and
`DefWindowProcW` through this GUI route, not every implementation in the
lab (`compat/firefox/kwin_ff_ui.c:109–111,169–171`). Borrowed user-object
queries are separate. The main team's signed loader and admission remain
unchanged. Neither these callbacks nor the fixture's visible window prove
a Firefox window, XUL execution or a rendered local page.

M18's `get_message` reads only the low remove bit. A keyboard/mouse-only
peek can therefore remove the posted wake from an event window. The patch
applies the high-word queue mask to existing source tags, coalesced close,
paint and due timers. It preserves zero-mask behavior, numeric/handle filters,
the existing quit path and posted-message observation semantics. It does
not add cross-thread delivery, raw input, hotkeys or admission grants.
References: [PeekMessageW](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-peekmessagew)
and [GetQueueStatus](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-getqueuestatus).

## Replay

From the checkout root with the sidecar present, set `SRC` to an unmodified
source tree, `OUT` to a new private output prefix, and the OVMF paths to
a matching 4 MiB code/variables pair. Host: GNU patch, Python 3.9+, GCC
including ASan/UBSan. Guest: normal KamenOS ISO prerequisites with verified
`limine/` and `vendor/`, MinGW-w64 GCC 14 POSIX, binutils 2.44, MinGW headers
12, QEMU x86-64 TCG, xorriso and OVMF. No downloads or guest networking.

```sh
SRC=${SRC:-"$PWD"}
D=compat/m19-sidecar/window
python3 -B "$D/check.py" --source "$SRC"
python3 -B "$D/guest.py" --source "$SRC" --compile-only
python3 -B "$D/guest.py" --source "$SRC" --control --jobs 2 --out "$OUT/stock"
python3 -B "$D/guest.py" --source "$SRC" --jobs 2 --out "$OUT/fixed" \
  --both --ovmf-code "$OVMF_CODE" --ovmf-vars "$OVMF_VARS"
```

The host control requires the specific lost-wake signature (exit 19), then
the full 65,613-check suite and 510 targeted checks pass on the proposal
under both optimization and sanitizers. The guest runner extends the
hash-checked `compat/user32/lifecycle.c` in a disposable copy using only
ordinary imported Win32 operations. It retains the original PE validation
and Signal.exe hash pin, recreating this lab build prerequisite when absent.

On the supplied M19 source, BIOS with the original provider failed exactly
at assertion 308 twice. The identical guest PE with the proposed provider
passed normal, timeout, early-exit and recovery on BIOS and UEFI. The two
normal passes per boot require real PS/2 input, queue filtering, timer
delivery, clipped paint, and clean teardown. The expected-negative control
exits QEMU after verifying failure, not via a guest terminal shutdown.
The positive run requires terminal shutdown. Keep only the sanitized
`bios/report.json` and `uefi/report.json` for handoff. No screenshots.
PE import-library ordering can vary with the MinGW build directory; compare
the recorded hashes within a run, not against a fixed synthetic PE hash.
