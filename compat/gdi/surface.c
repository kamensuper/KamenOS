/* Native Win64 PE regression, not a browser. This program links real MinGW
 * import libraries and touches only public Win32 interfaces. */
#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
extern IMAGE_DOS_HEADER __ImageBase;
_Static_assert(sizeof(BITMAP)==32 && sizeof(DIBSECTION)==104 && sizeof(GLYPHMETRICS)==20,
               "requires Win64 bitmap structures");
_Static_assert(sizeof(TEXTMETRICW)==60 && sizeof(TEXTMETRICA)==56,"requires Win64 text");
static HANDLE console;
static unsigned phase,shown=99;
static DWORD image[256*96],scan[640];
static DWORD regions[128],ranges[128];

static void logline(const char *s,DWORD n) {
    DWORD written=0;
    if (!WriteFile(console,s,n,&written,NULL) || written!=n) ExitProcess(90);
}
#define TRACE(s) logline(s "\n",(DWORD)sizeof(s))
#define CHECK(e,n) do { if (!(e)) { TRACE("SURFACE-FAIL-" #n); ExitProcess(n); } } while (0)
static void fill(HDC dc,int x,int y,int w,int h,COLORREF color) {
    HBRUSH b=CreateSolidBrush(color);
    RECT r={x,y,x+w,y+h};
    CHECK(b && FillRect(dc,&r,b) && DeleteObject(b),100);
}

static void label(HDC dc,int x,int y,int size,LPCWSTR s,COLORREF color) {
    LOGFONTW spec={0};
    spec.lfHeight=-size;
    spec.lfWeight=size>=20?700:400;
    HFONT font=CreateFontIndirectW(&spec);
    CHECK(font,101);
    HGDIOBJ old=SelectObject(dc,font);
    CHECK(old && old!=HGDI_ERROR && SetTextColor(dc,color)!=CLR_INVALID,102);
    TEXTMETRICW w;
    TEXTMETRICA a;
    CHECK(GetTextMetricsW(dc,&w) && GetTextMetricsA(dc,&a),103);
    CHECK(w.tmHeight==a.tmHeight && w.tmAscent+w.tmDescent==w.tmHeight &&
          w.tmWeight==spec.lfWeight && w.tmAveCharWidth>0,104);
    int widths[26];
    CHECK(GetCharWidth32A(dc,'a','z',widths) && widths[8]<widths[22],105);
    DWORD length=GetFontUnicodeRanges(dc,NULL);
    CHECK(length>=32 && length<=sizeof ranges &&
          GetFontUnicodeRanges(dc,(LPGLYPHSET)ranges)==length && ranges[2]>=320,106);
    MAT2 m={.eM11={0,1},.eM22={0,1}};
    GLYPHMETRICS gm;
    DWORD bytes=GetGlyphOutlineW(dc,'K',GGO_GRAY8_BITMAP,&gm,0,NULL,&m);
    CHECK(bytes && bytes<sizeof scan && gm.gmBlackBoxX>0 &&
          GetGlyphOutlineW(dc,'K',GGO_GRAY8_BITMAP,&gm,sizeof scan,scan,&m)==bytes,107);
    WORD glyphs[80];
    int n=0;
    while (s[n]) ++n;
    CHECK(n<80 && GetGlyphIndicesW(dc,s,n,glyphs,GGI_MARK_NONEXISTING_GLYPHS)==(DWORD)n,108);
    for (int i=0;i<n;i++) CHECK(glyphs[i]!=0xffff,109);
    CHECK(SetTextAlign(dc,TA_LEFT|TA_BASELINE)!=GDI_ERROR,110);
    CHECK(ExtTextOutW(dc,x,y+w.tmAscent,ETO_GLYPH_INDEX,NULL,(WCHAR*)glyphs,n,NULL),111);
    CHECK(SelectObject(dc,old)==(HGDIOBJ)font && DeleteObject(font),112);
}
static void patch(HDC dc,COLORREF accent) {
    BITMAPINFO b={0};
    b.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);
    b.bmiHeader.biWidth=256; b.bmiHeader.biHeight=-96;
    b.bmiHeader.biPlanes=1; b.bmiHeader.biBitCount=32; b.bmiHeader.biCompression=BI_RGB;
    HDC src=CreateCompatibleDC(dc);
    void *bits=NULL;
    HBITMAP dib=CreateDIBSection(dc,&b,DIB_RGB_COLORS,&bits,NULL,0);
    DIBSECTION info;
    CHECK(src && dib && bits && GetObjectW(dib,sizeof info,&info)==sizeof info,113);
    CHECK(info.dsBm.bmBits==bits && info.dsBm.bmWidthBytes==1024 &&
          !info.dshSection && info.dsBmih.biHeight==-96,114);
    CHECK(GdiFlush(),115);
    DWORD rgb=((DWORD)GetRValue(accent)<<16)|((DWORD)GetGValue(accent)<<8)|GetBValue(accent);
    for (int y=0;y<96;y++) for (int x=0;x<256;x++) {
        DWORD pixel=(x>=16 && x<240 && y>=12 && y<84)?rgb:
          ((DWORD)(32+x/3)<<16)|((DWORD)(52+y)<<8)|(DWORD)(124+x/2);
        image[y*256+x]=((DWORD*)bits)[y*256+x]=0xff000000|pixel;
    }
    HBITMAP raw=CreateBitmap(256,96,1,32,image);
    HBITMAP ddb=CreateDIBitmap(dc,&b.bmiHeader,CBM_INIT,image,&b,DIB_RGB_COLORS);
    CHECK(raw && ddb,116);
    HGDIOBJ old=SelectObject(src,dib);
    CHECK(old && old!=HGDI_ERROR && BitBlt(dc,32,110,256,96,src,0,0,SRCCOPY),117);
    CHECK(SelectObject(src,raw)==(HGDIOBJ)dib && GetPixel(src,128,48)==accent,118);
    CHECK(SelectObject(src,ddb)==(HGDIOBJ)raw && GetPixel(src,1,1)==RGB(32,53,124),119);
    CHECK(BitBlt(dc,320,110,256,96,src,0,0,SRCCOPY),120);
    CHECK(SelectObject(src,old)==(HGDIOBJ)ddb,121);
    CHECK(GetDIBits(dc,ddb,48,1,scan,&b,DIB_RGB_COLORS)==1 && (scan[128]&0xffffff)==rgb,122);
    CHECK(DeleteObject(raw) && DeleteObject(ddb) && DeleteObject(dib) && DeleteDC(src),123);
}
static void clipped(HDC dc,COLORREF accent) {
    HRGN a=CreateRectRgn(32,246,576,270),copy=CreateRectRgn(0,0,0,0);
    RECT box;
    CHECK(a && copy && GetRgnBox(a,&box)==SIMPLEREGION && box.left==32,124);
    DWORD length=GetRegionData(a,sizeof regions,(LPRGNDATA)regions);
    CHECK(length==48,125);
    HRGN b=ExtCreateRegion(NULL,length,(RGNDATA*)regions);
    CHECK(b && OffsetRgn(b,phase*80,0)==SIMPLEREGION,126);
    int idx=SaveDC(dc);
    CHECK(idx>0 && SelectClipRgn(dc,a)==SIMPLEREGION && GetClipRgn(dc,copy)==1,127);
    CHECK(ExtSelectClipRgn(dc,b,RGN_AND)==SIMPLEREGION && GetRgnBox(copy,&box)==SIMPLEREGION,128);
    CHECK(DeleteObject(a) && DeleteObject(b),129);
    fill(dc,0,0,608,344,accent);
    CHECK(RestoreDC(dc,idx) && GetClipRgn(dc,copy)==0 && DeleteObject(copy),130);
    CHECK(GetPixel(dc,575,252)==accent && GetPixel(dc,576,252)!=accent,131);
}
static void paint(HWND window) {
    PAINTSTRUCT ps;
    HDC front=BeginPaint(window,&ps);
    RECT r;
    CHECK(front && GetClientRect(window,&r) && r.right==608 && r.bottom==344,132);
    HDC dc=CreateCompatibleDC(front);
    HBITMAP buffer=CreateCompatibleBitmap(front,r.right,r.bottom);
    CHECK(dc && buffer,133);
    HGDIOBJ old=SelectObject(dc,buffer);
    CHECK(old && old!=HGDI_ERROR && SetBkMode(dc,TRANSPARENT),134);
    const COLORREF canvas=RGB(240,242,246),ink=RGB(18,31,53);
    const COLORREF accent=phase==0?RGB(25,114,196):(phase==1?RGB(0,143,102):RGB(170,69,32));
    fill(dc,0,0,608,344,canvas);
    label(dc,32,22,24,L"Win64 raster test",ink);
    label(dc,32,61,15,L"Glyph atlas: Aa   Камень   123   €   →",ink);
    patch(dc,accent);
    label(dc,32,214,13,L"Writable DIB",ink);
    label(dc,320,214,13,L"Compatible bitmap",ink);
    clipped(dc,accent);
    label(dc,32,291,15,phase==0?L"Click to repaint":(phase==1?L"Press Space to repaint":L"Two input repaints passed"),ink);
    CHECK(BitBlt(front,0,0,608,344,dc,0,0,SRCCOPY),135);
    CHECK(SelectObject(dc,old)==(HGDIOBJ)buffer && DeleteObject(buffer) && DeleteDC(dc),136);
    CHECK(EndPaint(window,&ps),137);
    if (shown!=phase) {
        shown=phase;
        if (!phase) TRACE("SURFACE-OPEN");
        else if (phase==1) TRACE("SURFACE-CLICK");
        else TRACE("SURFACE-SPACE");
    }
}
static LRESULT CALLBACK proc(HWND window,UINT message,WPARAM wp,LPARAM lp) {
    switch (message) {
    case WM_PAINT: paint(window); return 0;
    case WM_LBUTTONDOWN:
        if (!phase) { phase=1; CHECK(InvalidateRect(window,NULL,FALSE),138); }
        return 0;
    case WM_KEYDOWN:
        if (phase==1 && wp==VK_SPACE) { phase=2; CHECK(InvalidateRect(window,NULL,FALSE),139); }
        return 0;
    case WM_CLOSE: CHECK(DestroyWindow(window),140); return 0;
    case WM_DESTROY: PostQuitMessage(shown==2 ? 42:0); return 0;
    }
    return DefWindowProcW(window,message,wp,lp);
}
void WINAPI WinMainCRTStartup(void) {
    console=GetStdHandle(STD_OUTPUT_HANDLE);
    WNDCLASSW c={0};
    c.lpfnWndProc=proc; c.hInstance=(HINSTANCE)&__ImageBase; c.lpszClassName=L"KSurface";
    CHECK(RegisterClassW(&c),141);
    HWND w=CreateWindowExW(0,c.lpszClassName,L"Surface.exe",WS_OVERLAPPEDWINDOW,
        CW_USEDEFAULT,CW_USEDEFAULT,608,344,NULL,NULL,c.hInstance,NULL);
    CHECK(w,142);
    ShowWindow(w,SW_SHOW);
    MSG msg;
    BOOL got;
    while ((got=GetMessageW(&msg,NULL,0,0))>0) DispatchMessageW(&msg);
    CHECK(!got && msg.message==WM_QUIT,143);
    TRACE("SURFACE-QUIT");
    ExitProcess((UINT)msg.wParam);
}
