"""Generate an isolated allowlisted PE fixture from the local MinGW build."""
import hashlib
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'gui-test'))
import embed

def validate(data):
    embed.IMPORTS = {
        'KERNEL32.DLL': set('GetStdHandle WriteFile ExitProcess'.split()),
        'USER32.DLL': set('RegisterClassW CreateWindowExW ShowWindow GetMessageW DispatchMessageW '
                          'DefWindowProcW DestroyWindow PostQuitMessage BeginPaint EndPaint '
                          'InvalidateRect GetClientRect FillRect'.split()),
        'GDI32.DLL': set('BitBlt CreateBitmap CreateCompatibleBitmap CreateCompatibleDC CreateDIBSection '
                         'CreateDIBitmap CreateFontIndirectW CreateRectRgn CreateSolidBrush DeleteDC '
                         'DeleteObject ExtCreateRegion ExtSelectClipRgn ExtTextOutW GdiFlush GetCharWidth32A '
                         'GetClipRgn GetDIBits GetFontUnicodeRanges GetGlyphIndicesW GetGlyphOutlineW '
                         'GetObjectW GetPixel GetRegionData GetRgnBox GetTextMetricsA GetTextMetricsW '
                         'OffsetRgn RestoreDC SaveDC SelectClipRgn SelectObject SetBkMode SetTextAlign '
                         'SetTextColor'.split())
    }
    return embed.validate(data)

if __name__=='__main__':
    source,dest=map(Path,sys.argv[1:])
    data=source.read_bytes()
    imports=validate(data)
    lines=['static const u8 kwin_surface_pe[] = {']
    for i in range(0,len(data),16):
        lines.append('  '+','.join('0x%02x'%x for x in data[i:i+16])+',')
    lines+=['};','']
    dest.write_text('\n'.join(lines),encoding='ascii')
    print(f'Surface.exe: {len(data)} bytes, {sum(map(len,imports.values()))} imports, SHA256 {hashlib.sha256(data).hexdigest()}')
