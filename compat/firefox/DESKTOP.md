# Optional post-desktop USER32 bridge

This adapter connects an admitted Win64 process to KamenOS' existing
USER32 event queue, compositor, window classes, message-only windows and
GDI backing surfaces. It does not paint a substitute browser, issue a
synthetic window request, provide a fallback framebuffer, or count a host
window as a guest window. A successful setup does not prove that Mozilla
called a GUI API.

## Admission

* Compile `kwin_ff_ui.c` with `KWIN_FF_GUI_ENABLED`. The independent
  `KWIN_FF_GDI_ENABLED` option also requires `kwin_ff_gdi.c` and reserves
  4 MiB of non-executable bitmap space; it does not grant those imports.
  Do not enable a GUI lab fixture in the signed profile.
* Start with a zeroed `struct kwin_ff_ui`. Only **after** real `wm_init()`
  and the VM's invocation map, call `kwin_ff_ui_prepare(&ui,vm)` before
  late-import planning and sealing. On any failure discard the candidate
  VM. The display, RX callback gate and RW scratch pages are mapped at the
  standard KWU addresses. A VM may have only one active UI owner.
* Provide `&ui` to the private late-load resolver. The startup adapter
  admits only exact named `user32.dll!PeekMessageW` (0x107) and
  `DefWindowProcW` (0x10a) from the pinned mozglue delay table. The outer
  dispatcher must still verify the caller, slot and import grant. General
  GUI lookup and the internal completion gate are not exported by this
  two-entry route. The separate borrowed USEROBJECT name/type queries
  confer no desktop creation or switching rights.
* After sealing and before executing guest code, bind with
  `kwin_ff_ui_bind(&ui,process,kwin_ff_live_target,live_context)`.
  Resolution is unavailable between sealing and binding. A call requires
  this owner, the primary thread view and stack, guest trap state, current
  CR3 and the interrupted guest TEB. The predicate rechecks actual callback
  targets, not arbitrary return PCs, against the signed program's
  authority. Nothing here authorizes a worker window or a cross-VM call.
* Route the two authorized selectors through `kwin_ff_ui_startup_call`.
  General `kwin_ff_ui_call` also handles the separate KWU synchronous
  return gate for applications that are granted full window services.
  Blocking a scheduled process on a GUI wait is deliberately unsupported;
  the startup pair has no such requirement.
* Check `kwin_ff_ui_idle` before clean teardown. Call
  `kwin_ff_ui_release(&ui)` on **all** paths before destroying the VM,
  including timeout, early exit and fault paths. Release cancels any
  outstanding callback frames and closes native surfaces.

## Regression (not a Firefox launch)

With MinGW-w64, QEMU, OVMF and the normal build dependencies, from the
project root, using a fresh output directory:

```sh
python3 -B compat/firefox/tests/boot_ui.py --out /tmp/kwu-check \
  --both --ovmf-code "$OVMF_CODE" --ovmf-vars "$OVMF_VARS"
```

Add `--gdi` with the optional raster bridge and choose a different output
directory. The script builds only a private source copy. It reuses the
existing fixed Win64 lifecycle program and its own image-bound test
predicate, never the signed launcher. It tests denial before the desktop
exists, pre-seal versus sealed resolution, invalid names/ordinals and
duplicate binds, then exercises the queue, real keyboard/mouse interrupts,
window callbacks, painting, timeout, early exit and repeat. Each firmware
output includes `serial.log`, `report.json`, `bridge.json` and the normal
desktop evidence. No browser operation may be inferred from those runs.

## Signed EXE profile

Use the trusted, private inputs described by the signed Firefox launcher.
The paths must be absolute; keep both the original inputs and generated
ISO local. This target does not bundle an installer in a source patch.

```sh
make -j3 kwin-firefox-desktop-iso FF_RELEASE="$FF_RELEASE" FF_INPUTS="$FF_INPUTS"
python3 -B compat/firefox/tests/boot_desktop.py \
  --iso build/kamenos-win64-desktop.iso --out /tmp/kwin-desktop-bios
python3 -B compat/firefox/tests/boot_desktop.py \
  --iso build/kamenos-win64-desktop.iso --out /tmp/kwin-desktop-uefi \
  --ovmf-code "$OVMF_CODE" --ovmf-vars "$OVMF_VARS"
```

With the independent raster module installed, pass `KWIN_FF_GDI=1` to
the desktop **build** to also reserve its DIB space; this does not add
late-load grants. `kwin-firefox-exe-iso` remains the earlier, non-GUI
profile by default. A mode stamp forces rebuilds when switching profiles
in an existing tree. Do not combine with the independent GUI lab.

The post-desktop build recognizes the same exact EXE command, once,
after WM initialization. It uses the same verified EXE and DLL entry
conditions, callback authority, syscall gates and import policy. A
`KWIN-UI: bound=1` record indicates availability, never a call. Compare
the final UI counters and `KWIN-EXE` records separately. The test waits
for the EXE stop marker, checks the two TLS callbacks and application
entry, then verifies a keyboard shutdown. A blocked application can
satisfy this regression; no window or page is inferred. The screenshot
shows the desktop **after** the attempt, not a browser screenshot.
