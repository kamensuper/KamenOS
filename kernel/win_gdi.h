/* Win64 desktop graphics. X(name, selector, Win64 argument count).
 * Keep each symbol in the DLL Win32 callers actually import it from. */
#pragma once
#define KWIN_GDI_APIS(X)                       \
    X(CreateSolidBrush,       0x180, 1)         \
    X(DeleteObject,           0x181, 1)         \
    X(SetBkMode,              0x182, 2)         \
    X(SetTextColor,           0x183, 2)         \
    X(TextOutW,               0x184, 5)         \
    X(GetStockObject,         0x185, 1)         \
    X(SelectObject,           0x186, 2)         \
    X(SetBkColor,             0x187, 2)         \
    X(GetBkMode,              0x188, 1)         \
    X(GetTextColor,           0x189, 1)         \
    X(GetBkColor,             0x18a, 1)         \
    X(GetTextExtentPoint32W,  0x18b, 4)         \
    X(CreatePen,              0x18c, 3)         \
    X(Rectangle,              0x18d, 5)         \
    X(SetPixel,               0x18e, 4)         \
    X(GetPixel,               0x18f, 3)         \
    X(SetPixelV,              0x190, 4)         \
    X(MoveToEx,               0x191, 4)         \
    X(LineTo,                 0x192, 3)         \
    X(SetDCBrushColor,        0x193, 2)         \
    X(SetDCPenColor,          0x194, 2)         \
    X(GetDCBrushColor,        0x195, 1)         \
    X(GetDCPenColor,          0x196, 1)         \
    X(GetDeviceCaps,          0x197, 2)         \
    X(CreateFontIndirectW,    0x198, 1)         \
    X(GetCurrentObject,       0x199, 2)         \
    X(GetObjectType,          0x19a, 1)         \
    X(GetCurrentPositionEx,   0x19b, 2)         \
    X(CreateCompatibleDC,     0x1b0, 1)         \
    X(CreateCompatibleBitmap, 0x1b1, 3)         \
    X(CreateDIBSection,       0x1b2, 6)         \
    X(DeleteDC,               0x1b3, 1)         \
    X(BitBlt,                 0x1b4, 9)         \
    X(StretchBlt,             0x1b5, 11)        \
    X(StretchDIBits,          0x1b6, 13)        \
    X(SetStretchBltMode,      0x1b7, 2)         \
    X(GetStretchBltMode,      0x1b8, 1)         \
    X(GdiFlush,               0x1b9, 0)         \
    X(IntersectClipRect,      0x1ba, 5)         \
    X(GetClipBox,             0x1bb, 2)         \
    X(GetObjectW,             0x1bc, 3)         \
    X(GetDIBits,              0x1bd, 7)         \
    X(SaveDC,                 0x1be, 1)         \
    X(RestoreDC,              0x1bf, 2)         \
    X(CreateRectRgn,          0x1c0, 4)         \
    X(GetRgnBox,              0x1c1, 2)         \
    X(GetRegionData,          0x1c2, 3)         \
    X(OffsetRgn,              0x1c3, 3)         \
    X(GetClipRgn,             0x1c4, 2)         \
    X(SelectClipRgn,          0x1c5, 2)         \
    X(ExtSelectClipRgn,       0x1c6, 3)         \
    X(ExtCreateRegion,        0x1c7, 3)         \
    X(CreateBitmap,           0x1c8, 5)         \
    X(CreateDIBitmap,         0x1c9, 6)         \
    X(GetTextMetricsA,        0x1ca, 2)         \
    X(GetTextMetricsW,        0x1cb, 2)         \
    X(GetCharWidth32A,        0x1cc, 4)         \
    X(GetFontUnicodeRanges,   0x1cd, 2)         \
    X(GetGlyphIndicesW,       0x1ce, 5)         \
    X(SetTextAlign,           0x1cf, 2)         \
    X(ExtTextOutW,            0x1d0, 8)         \
    X(GetGlyphOutlineW,       0x1d1, 7)
#define KWIN_GDI_USER_APIS(X)                  \
    X(FillRect,               0x1a0, 3)         \
    X(DrawTextW,              0x1a1, 5)         \
    X(FrameRect,              0x1a2, 3)         \
    X(InvertRect,             0x1a3, 2)         \
    X(GetSysColor,            0x1a4, 1)         \
    X(GetSysColorBrush,       0x1a5, 1)
#ifndef __ASSEMBLER__
#include "win_user32.h"
#define KWG_ID(name, id, argc) KWG_##name = id,
enum kwg_selector { KWIN_GDI_APIS(KWG_ID) KWIN_GDI_USER_APIS(KWG_ID) };
#undef KWG_ID
#define KWG_DIB_BASE 0x62000000ULL
#define KWG_DIB_BYTES (4ULL * 1024 * 1024)
bool kwg_map_bitmap_pool(kwin_vm *vm);
bool kwg_call(kwin_vm *vm, u32 op, const u64 args[13], kwu_result *out);
#endif
