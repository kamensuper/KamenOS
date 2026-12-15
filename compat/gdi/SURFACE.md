# Win64 raster services for the KamenOS GUI runner

**These tests do not launch Firefox.** Surface.exe is a standalone source-built PE, not a browser, a splash screen, an HTML renderer or a substitute for Gecko. No release binary is in this patch. Apply this overlay to the Sections-Verified KamenOS source (or use the equivalent unified patch, not both).

## What changed

The pinned Windows x64 Firefox 157.0 `xul.dll` has 76 named GDI32 delay imports. None of the five startup files has a GDI32 import (ordinary or delayed). The GUI runner now exposes 44 names from that 76-name set, compared with 22 before. These are bounded implementations, **not** a percentage of application readiness. The Firefox loader cannot call this route until its process, window lifetime, message pump, provider registration and delay resolution are integrated.

Selectors 0x1bc–0x1d1 are appended to `KWIN_GDI_APIS`, with no new guest address ranges. The MS x64 calling convention, checked guest copies, non-executable 4 MiB DIB pool at 0x62000000 and existing isolated GUI owner remain unchanged. No change to signed PE admission, executable pages or sandbox settings.

- Bitmap copies: CreateBitmap (32-bit native), CreateDIBitmap (BI_RGB 24/32), GetDIBits (header query, scan ranges, top-down/bottom-up, padded 24/32-bit output), GetObjectW (BITMAP, DIBSECTION, logical fonts, brushes and pens). Only a process's own DIB may expose its **guest** bit pointer. No native pointers appear in output.
- Graphics state: SaveDC/RestoreDC preserve selections, colors, alignment, position and application clipping over 16 levels. Saved references protect object lifetimes. Removing the application clip cannot widen BeginPaint's update rectangle.
- Regions: CreateRectRgn, GetRgnBox, GetRegionData, OffsetRgn, GetClipRgn, SelectClipRgn, ExtSelectClipRgn (AND/COPY), ExtCreateRegion (one rectangle or empty). Complex paths and transformed regions are rejected, not substituted with bounding boxes.
- Text: GetTextMetricsA/W, GetCharWidth32A (Windows-1252), GetFontUnicodeRanges, GetGlyphIndicesW, GetGlyphOutlineW (identity matrix, raster masks/metrics only), SetTextAlign and ExtTextOutW with checked per-glyph advances, opaque fill and clipping. Uses the same DejaVu-derived raster atlas for metrics, glyph masks and painting. Unknown glyphs are marked or fall back to '?'. The IDs are local to the raster atlas, not TrueType indices. No SFNT tables, DirectWrite, native outlines, complex shaping or GPU rendering are claimed.

## Reproduce

From the source root, with the regular build tools, Python 3 + Pillow, DejaVu, MinGW-w64 x64 (Windows headers and libraries), QEMU x86_64 TCG, xorriso, Limine, and an OVMF code/template pair. The UEFI runs require environment variables OVMF_CODE and OVMF_VARS pointing to matching firmware files. Set each output path to a fresh directory. Do not mix lab flags. No disk, network or shared folder is attached.

```sh
set -eu
out=$(mktemp -d)
make -C compat/gdi check sanitize
make -j2 -f Makefile -f compat/gdi/surface.mk KWIN_GUI=1 kwin-surface-iso
for fw in bios uefi; do
    opts=''
    if [ "$fw" = uefi ]; then opts='--uefi'; fi
    python3 -B compat/gdi/boot_surface.py build/kamenos-win64-surface.iso "$out/surface-$fw" $opts
done
make -j2 kwin-viewer-iso
python3 -B compat/viewer-test/boot_viewer.py build/kamenos-win64-viewer.iso "$out/viewer-bios"
python3 -B compat/viewer-test/boot_viewer.py build/kamenos-win64-viewer.iso "$out/viewer-uefi" \
    --uefi --ovmf-code "$OVMF_CODE" --ovmf-vars "$OVMF_VARS"
```

The optional name audit requires the five read-only inputs prepared by `compat/firefox-acceptance/prepare.py --launcher-closure` and the unmodified private `core/xul.dll` extracted from the same verified installer. The pinned digest is checked by the tool. No Mozilla files are needed for the graphics checks.

```sh
python3 -B compat/gdi/surface_imports.py "$FF_INPUTS" "$PRIVATE/core/xul.dll"
```

Host checks exercise production VM copies, fonts, compositor and object cleanup with ASan/UBSan as well as a normal build. The separate guest test validates the compiled PE import list, checks the exact PE occurs once in the ISO, observes three real framebuffer states after virtual mouse/keyboard input, checks the CPL3 exit, and requests normal terminal shutdown. The regression with the older independent Viewer.exe additionally checks wallpaper pixels, zoom, switching images, resizing and restoring. Never infer that a successful test loaded xul.dll.
