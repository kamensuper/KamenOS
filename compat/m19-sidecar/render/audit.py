#!/usr/bin/env python3
"""Read only pinned Firefox inputs; group static first-paint candidates, not calls."""
import argparse
from collections import defaultdict
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'compat/gdi'))
from surface_imports import VerifiedImports, inventory, require

# Work order for a software page, NOT an assertion about execution order.
GDI = {
    'surface': '''BitBlt CreateBitmap CreateCompatibleBitmap CreateCompatibleDC CreateDCW
        CreateDIBSection CreateDIBitmap CreateICW DeleteDC DeleteObject GdiFlush
        GetCurrentObject GetDIBits GetDeviceCaps GetObjectW GetPixel GetStockObject
        SelectObject SetStretchBltMode StretchDIBits''',
    'font': '''CreateFontIndirectW ExtTextOutW GetCharWidth32A GetFontData
        GetFontUnicodeRanges GetGlyphIndicesW GetGlyphOutlineW GetOutlineTextMetricsA
        GetTextMetricsA GetTextMetricsW SetBkMode SetTextAlign SetTextColor''',
    'clip_state': '''CreateRectRgn ExtCreateRegion ExtSelectClipRgn GetClipBox
        GetClipRgn GetGraphicsMode GetICMProfileW GetRandomRgn GetRegionData GetRgnBox
        GetWorldTransform IntersectClipRect ModifyWorldTransform OffsetRgn RestoreDC
        SaveDC SelectClipRgn SetGraphicsMode SetMapMode SetWorldTransform''',
    'path': '''BeginPath CloseFigure CreateSolidBrush EndPath ExtCreatePen FillPath
        LineTo MoveToEx PolyBezierTo SelectClipPath SetMiterLimit SetPolyFillMode
        StrokePath WidenPath''',
    'printing_pixel_formats': '''AbortDoc ChoosePixelFormat EndDoc EndPage ExtEscape
        SetPixelFormat StartDocW StartPage SwapBuffers''',
}
PAINT = set('''BeginPaint EndPaint FillRect GetClientRect GetDC GetSysColor GetUpdateRect
    GetWindowDC GetWindowRgn InvalidateRect RedrawWindow ReleaseDC UpdateLayeredWindow
    UpdateWindow ValidateRect'''.split())
OTHER = {'api-ms-win-shcore-scaling-l1-1-1.dll', 'windowscodecs.dll', 'dwrite.dll',
         'd2d1.dll', 'd3d11.dll', 'd3dcompiler_47.dll', 'dxgi.dll', 'msimg32.dll',
         'dwmapi.dll', 'uxtheme.dll', 'usp10.dll', 'dcomp.dll'}


def compare(names, selectors):
    return {'gui_name_only': sorted(names & selectors), 'absent_from_gui': sorted(names - selectors)}


def report(inputs, xul):
    # Reuse M18's five-file verification and exact SHA-checked XUL reader.
    baseline = inventory(inputs, xul)
    pe = VerifiedImports(xul)
    by_table = {}
    for kind, delayed in [('ordinary', False), ('delayed', True)]:
        table = defaultdict(set)
        for dll, name in pe.entries(delayed):
            table[dll].add(name)
        by_table[kind] = table
    delayed = by_table['delayed']
    selected = [name for names in GDI.values() for name in names.split()]
    require(len(selected) == len(set(selected)) and set(selected) == delayed['gdi32.dll'],
            'GDI groups no longer partition the pinned delay table')
    require(PAINT <= delayed['user32.dll'], 'unexpected USER32 paint table')
    matched = set(baseline['gui_name_matches'])
    require(matched | set(baseline['missing']) == set(selected), 'GDI reader disagreement')
    user = (ROOT / 'kernel/win_user32.h').read_text().split('#define KWU_OPS(X)', 1)[1]
    brushes = (ROOT / 'kernel/win_gdi.h').read_text().split('#define KWIN_GDI_USER_APIS(X)', 1)[1]
    # Only unconditional USER32 paint names and the raster bridge's USER32 set.
    known_user = set(re.findall(r'^\s*X\((\w+),', user + '\n' + brushes, re.M))
    return {
        'scope': 'PE names and optional GUI selectors only. No Firefox grants, calls or page proof.',
        'xul_sha256': baseline['xul_sha256'],
        'first_five_gdi32': {k: v for k, v in baseline.items() if isinstance(v, dict) and k != 'xul.dll'},
        'xul_gdi32': dict(baseline['xul.dll'], gui_name_count=len(matched),
                          absent_count=len(selected) - len(matched)),
        'gdi32_delayed': {k: compare(set(names.split()), matched) for k, names in GDI.items()},
        'user32_delayed_paint_subset': compare(PAINT, known_user),
        'related_graphics_imports': {kind: {dll: sorted(table[dll]) for dll in sorted(OTHER) if dll in table}
                                      for kind, table in by_table.items()},
    }


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('inputs', type=Path)
    parser.add_argument('xul', type=Path)
    a = parser.parse_args()
    print(json.dumps(report(a.inputs, a.xul), indent=2, sort_keys=True))
