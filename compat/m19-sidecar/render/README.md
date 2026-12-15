# M19 rendering: what can actually reach the screen?

**No Gecko rendering call was observed.** The pinned M18 evidence and the
supplied M19-Launcher-Route evidence both end in the launcher, before XUL.
The original offline launch target is about:blank, not a local file. Import
tables identify possible code paths; they do not prove which one Gecko will
take. This lane changes neither signed admission nor the loader.

## Signed-input audit

From an M18 source root at a27f3a930d1dd6ef671d34c9a9d37f27dd81d4bb
or an independently staged M19-Launcher-Route source root, overlay this
directory. Use read-only five-file launcher inputs from the existing signed
release preparation and xul.dll from that exact verified core. No downloads,
PE execution or write to the input directory occur here.

```sh
R=compat/m19-sidecar/render
python3 -B "$R/audit.py" "$FF_INPUTS" "$FF_RELEASE/core/xul.dll"
```

The two revisions gave identical reports using the M18 GDI/PE readers:
XUL SHA-256 `f03eff796427769e02711488eae56fb7fd45a82f408ac84ef013ff79f9f19a17`.
The first five images have zero ordinary or delayed GDI32 references. XUL
has zero ordinary and 76 distinct delayed GDI32 imports. In priority order:

1. **Binding first.** The ordinary imports include
   `api-ms-win-shcore-scaling-l1-1-1.dll!GetDpiForMonitor` and
   `GetScaleFactorForMonitor`, and `windowscodecs.dll!WICConvertBitmapSource`.
   No corresponding named provider is present in the two kernel/compat C
   trees. The main team's XUL binder needs real provider decisions even if a
   particular page never calls them. This is not a trace of a failing call.
   GetDeviceCaps at 96 DPI is not an implementation of the monitor contracts.
2. **Real window and damage.** The optional GUI has names for 11 of the 15
   selected USER32 paint imports, including BeginPaint/EndPaint,
   InvalidateRect, GetUpdateRect, GetDC/ReleaseDC and GetClientRect. It lacks
   GetWindowDC, GetWindowRgn, RedrawWindow and UpdateLayeredWindow. A DC on
   an owned ordinary HWND is not a desktop DC or a layered window.
3. **Present actual pixels.** 18/20 GDI surface names match. Existing
   CreateCompatibleDC + CreateDIBSection + SelectObject + BitBlt or direct
   StretchDIBits are testable CPU paths, not a requirement to synthesize a
   PE call. CreateDCW and CreateICW are absent. The native DIB section path
   is BI_RGB 32 bpp, no external section or offset. Direct StretchDIBits
   also accepts padded 24 bpp. Copies are SRCCOPY only, COLORONCOLOR for
   scaling. Two 800×600 32-bit DIBs fit the existing 4 MiB process pool;
   two 1024×768 do not. This says nothing about Gecko's actual allocation
   count or client size. StretchBlt is tested by the probe but **not** a
   GDI32 import in this XUL.
4. **Text.** 11/13 font names match. The existing DejaVu-derived atlas
   supports limited face/size selection, text metrics, local glyph IDs,
   identity-transform raster masks and ExtTextOutW. GetFontData and
   GetOutlineTextMetricsA are absent. The atlas cannot supply SFNT tables,
   TrueType IDs, shaping or native outlines. No DWrite or D2D1 import was
   seen in these XUL tables; dynamic discovery is not ruled out.
5. **Damage state and other paths.** 12/20 clip/state names match. KamenOS
   clips to rectangles, not arbitrary paths; no world transforms, graphics
   mode or GetRandomRgn. Path operations match 3/14, printing/pixel-format
   operations 0/9. Delayed MSIMG32 AlphaBlend/GradientFill, D3D11, DXGI,
   DWM and theme operations must not be inferred from plain GDI support.

The 44/76 GDI name matches are **not grants**. The optional GDI adapter
reviews 62 GDI32 and six USER32 selectors. The signed startup route through
`compat/firefox/kwin_ff_late.c` and `kwin_ff_ui_startup_import/call` in
`kwin_ff_ui.c` only exposes PeekMessageW and DefWindowProcW on that GUI
path. Enabling KWIN_FF_GDI allocates a pool, not additional authority.
After the main team admits XUL, measure the first authenticated renderer
lookup/return and originating thread before choosing further work.

## One isolated capability proposal

`rastercaps.diff` targets only `kernel/win_gdi.c:device_caps`. Neither
replay applies it to shared source. GetDeviceCaps is a delayed XUL import;
**index 38 is a tested GDI mismatch, not a proven Firefox dependency**.
The baseline reports no raster capabilities despite transferring real
pixels. The proposed mask 0x2809 represents BitBlt, a bitmap above 64 KiB,
StretchBlt and StretchDIBits in the existing bounded software path.
It does not claim arbitrary raster operations, halftone, palette,
SetDIBits/SetDIBitsToDevice, GPU support or alpha blending. See Microsoft's
[GetDeviceCaps contract](https://learn.microsoft.com/en-us/windows/win32/api/wingdi/nf-wingdi-getdevicecaps)
and [WinSDK flag definitions](https://github.com/microsoft/win32metadata/blob/main/generation/WinSDK/RecompiledIdlHeaders/um/wingdi.h#L1972-L1989).

### Static call-site cross-check

```sh
python3 -B compat/m19-sidecar/render/caps_site.py "$FF_RELEASE/core/xul.dll"
```

With GNU objdump 2.44, both source revisions verified one direct reference
to the delay IAT entry for GetDeviceCaps, inside a single **pinned** x64
runtime-function record. The integer argument immediately before this
call is 38 (RASTERCAPS). The local arithmetic selects RC_BITBLT (0x1)
and, in a conditional block, RC_STRETCHBLT (0x800) and RC_STRETCHDIB
(0x2000). This is stronger than a name match but **not** a recorded call,
a caller reachability proof, or a claim that the first page requires all
three capabilities. RC_BITMAP64 (0x8) follows from the tested bitmap
size, not this call-site analysis. No instruction dump is emitted.
An unrecognized input was rejected before disassembly.
References: [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format)
and [Win64 argument and register rules](https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention).

### Reproduce offline

Use a **disposable, clean full source copy** with matching limine/ and
vendor/ dependencies. Host: GNU make, GCC/binutils with ASan and UBSan,
GNU patch, sha256sum, Python 3, Pillow, DejaVu fonts. The first two commands
are upstream controls; the third builds an isolated proposal under build/.

```sh
set -eu
make -s -C compat/gdi check sanitize
make -s -C compat/gdi -f ../firefox/tests/ff_gdi.mk check-gdi-bridge
make -s -C compat/gdi -f ../m19-sidecar/render/host.mk render-check
```

Expected per source tree: upstream 1,814 and 534 checks, each normal and
sanitized. Before: 122 checks, raster result 0, expected probe exit 38.
After: 123 checks and 0x2809, exit 0 in normal and sanitizer builds.
Both check unsupported ROP and HALFTONE rejection, top-down channel order,
pool limits, front-buffer update clipping, stale DC rejection and cleanup.

### Guest gate, not Firefox acceptance

Requires x86_64-w64-mingw32-gcc with Win32 headers/libraries, QEMU x86-64 TCG,
xorriso and matching OVMF_CODE / OVMF_VARS 4 MiB templates. The build reuses
the existing checked GUI lab and the exact PE validator with a dedicated
15-name fixture import list. No Signal.exe is needed or replaced. Run
sequentially from each disposable source root:

```sh
set -eu
R=compat/m19-sidecar/render
out=$(mktemp -d)
for v in before after; do
  make -s -j2 -f Makefile -f "$R/guest.mk" KWIN_GUI=1 M19_RENDER="$v" m19-render-iso
done
cmp build/m19-render/guest-before/RasterCaps.exe build/m19-render/guest-after/RasterCaps.exe
for v in before after; do
  for fw in bios uefi; do
    python3 -B "$R/guest.py" boot "$v" "$fw" "$out/$v-$fw"
  done
done
python3 -B "$R/guest.py" controls "$out"
```

This checks a CPL3 Win64 program using **memory DCs**, the exact embedded
image, M1 protections, no guest windows, expected results and terminal
shutdown. No virtual NIC, writable guest disk, screenshot or browser is
involved. Keep the ISO, PE, firmware copy and private logs out of commits.
An expected baseline exit 38 is a reproduced issue, not a capability pass.

### Verified checkpoint: supplied M19-Launcher-Route

Four QEMU 10.0.13 TCG boots, one identical MinGW PE (SHA-256
`8051938920173882832c91435306a602852ea585f9e78774a48d088c6f6a8f56`).
All four recorded CPL3, 35 calls and zero windows. The parser rejected
48/48 altered or mislabelled controls. The hashes identify these runs;
timing changes serial digests. Both M18 and M19 passed the host tests
above and produced identical audit JSON (SHA-256
`d6721ea198ac75b3354ad03426b73e2619597c2b73baa0d448a1dc4ed44db47d`).

| Source | Firmware | Mask | Exit | Serial SHA-256 |
| --- | --- | --- | ---: | --- |
| before | BIOS | 0 | 38 | `f25a113b5c0197e9ed9ff1c786864a94bb642633ac56fce051a36ec11cf5a3b5` |
| before | UEFI | 0 | 38 | `5cddb14f9386a5cbe16b2b441c2ccd8eaa0016c1911d845c16522885c13fb485` |
| after | BIOS | 0x2809 | 0 | `99d2233d68f2cbf129a364a440547daa0c56070c0dfb0323312e7b1acb137c0a` |
| after | UEFI | 0x2809 | 0 | `8f63e5f1752e9875ae195baa9543d86a38131ba18dd3ad8fc588bc943520b624` |

### Matched M18 controls

Four further CPL3 boots on the pinned original source gave the same
mask/exit transitions and the same 35 calls and zero windows per run.
The PE digest matched the M19 fixture; 48/48 altered controls were rejected.

| Source | Firmware | Mask | Exit | Serial SHA-256 |
| --- | --- | --- | ---: | --- |
| before | BIOS | 0 | 38 | `d16cea9c40486988f112a3d7111dbac29f552bb840d44a158875132e95c881ee` |
| before | UEFI | 0 | 38 | `21d00389fbd16561b173126d898329ecf4ea48b4cfe3b2b20986beeaf46263c8` |
| after | BIOS | 0x2809 | 0 | `cd9b99d76d218d445d006ee8c96335a6c37d737548790e91a098c1e309311f61` |
| after | UEFI | 0x2809 | 0 | `2ec378177159bf2163c2e1bcb1093618a89564ca4cb01357f191f04a88c11a1e` |
