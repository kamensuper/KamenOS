/* A freestanding Win64 image viewer for two embedded KamenOS wallpapers.
 * No private calls, pre-rendered window layout, hard-coded display output,
 * C runtime, KamenOS headers, or requirement for a console. */
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdint.h>

_Static_assert(sizeof(void *)==8 && sizeof(DWORD)==4 && sizeof(BITMAPINFOHEADER)==40,
               "requires Win64");
extern const BYTE viewer_canyon[], viewer_basalt[];
extern IMAGE_DOS_HEADER __ImageBase;
enum { WIDTH=512, HEIGHT=288 };
static HANDLE output;
static BOOL zoom, basalt, large, first=TRUE;
static RECT photo;
static unsigned visited, generation, shown;
static const COLORREF paper=RGB(238,244,249), muted=RGB(169,184,199);
static const COLORREF ink=RGB(15,24,36), edge=RGB(59,73,91);

static void trace(const char *text,DWORD size) {
    if (output && output!=INVALID_HANDLE_VALUE) {
        DWORD n;
        if (!WriteFile(output,text,size,&n,NULL) || n!=size) output=NULL;
    }
}
#define TRACE(s) trace(s "\n",(DWORD)sizeof(s))
#define REQUIRE(e,n) do { if (!(e)) { TRACE("VIEWER-FAIL-" #n); ExitProcess(n); } } while (0)
static void fill(HDC dc,RECT rect,COLORREF color) {
    HBRUSH b=CreateSolidBrush(color);
    REQUIRE(b && FillRect(dc,&rect,b),101);
    REQUIRE(DeleteObject(b),102);
}
static void label(HDC dc,int x,int y,const WCHAR *s,COLORREF color) {
    int n=0;
    while (s[n]) ++n;
    REQUIRE(SetTextColor(dc,color)!=CLR_INVALID && TextOutW(dc,x,y,s,n),103);
}
static void render_image(HDC dc,int x,int y,int w,int h) {
    BITMAPINFO b={0};
    b.bmiHeader.biSize=sizeof(BITMAPINFOHEADER);
    b.bmiHeader.biWidth=WIDTH;
    b.bmiHeader.biHeight=-HEIGHT;
    b.bmiHeader.biPlanes=1;
    b.bmiHeader.biBitCount=24;
    b.bmiHeader.biCompression=BI_RGB;
    REQUIRE(SetStretchBltMode(dc,COLORONCOLOR),104);
    if (!basalt && !zoom) {
        /* Direct 24-bit BGR, top-down. This ordinary Win64 call has thirteen
         * arguments: four registers, nine slots above the home area. */
        int n=StretchDIBits(dc,x,y,w,h,0,0,WIDTH,HEIGHT,
                            viewer_canyon,&b,DIB_RGB_COLORS,SRCCOPY);
        REQUIRE(n!=0 && n!=(int)GDI_ERROR,105);
        return;
    }
    /* Exercise a genuinely app-writable DIB: expand resources to BGRX in
     * the returned memory, bottom-up for Basalt and top-down for Canyon. */
    HDC image=CreateCompatibleDC(dc);
    REQUIRE(image,106);
    b.bmiHeader.biBitCount=32;
    if (basalt) b.bmiHeader.biHeight=HEIGHT;
    void *bits=NULL;
    HBITMAP bitmap=CreateDIBSection(dc,&b,DIB_RGB_COLORS,&bits,NULL,0);
    REQUIRE(bitmap && bits,107);
    HGDIOBJ old=SelectObject(image,bitmap);
    REQUIRE(old && old!=HGDI_ERROR && GdiFlush(),108);
    const BYTE *source=basalt?viewer_basalt:viewer_canyon;
    for (int row=0;row<HEIGHT;++row) {
        DWORD *line=(DWORD *)bits+(basalt?HEIGHT-1-row:row)*WIDTH;
        for (int i=0;i<WIDTH;++i) {
            line[i]=source[0] | ((DWORD)source[1]<<8) | ((DWORD)source[2]<<16);
            source+=3;
        }
    }
    int sx=zoom?WIDTH/4:0, sy=zoom?HEIGHT/4:0;
    REQUIRE(StretchBlt(dc,x,y,w,h,image,sx,sy,WIDTH-2*sx,HEIGHT-2*sy,SRCCOPY),109);
    REQUIRE(SelectObject(image,old)==(HGDIOBJ)bitmap,110);
    REQUIRE(DeleteObject(bitmap) && DeleteDC(image),111);
}
static void render(HWND window) {
    PAINTSTRUCT ps;
    HDC dc=BeginPaint(window,&ps);
    RECT client;
    REQUIRE(dc && GetClientRect(window,&client),112);
    int cw=client.right,ch=client.bottom;
    if (cw<1 || ch<1) { REQUIRE(EndPaint(window,&ps),113); return; }
    HDC back=CreateCompatibleDC(dc);
    HBITMAP frame=CreateCompatibleBitmap(dc,cw,ch);
    REQUIRE(back && frame,114);
    HGDIOBJ prev=SelectObject(back,frame);
    REQUIRE(prev && prev!=HGDI_ERROR,115);
    fill(back,client,ink);
    REQUIRE(SetBkMode(back,TRANSPARENT),116);
    BOOL compact=cw<500 || ch<300;
    int margin=compact?8:64, top=compact?8:68, room=ch-2*top;
    int iw=cw-2*margin;
    if (iw*9/16>room) iw=room*16/9;
    if (iw<2) iw=2;
    int ih=iw*9/16,left=(cw-iw)/2;
    photo=(RECT){left,top,left+iw,top+ih};
    COLORREF accent=basalt?RGB(130,192,247):RGB(255,176,112);
    if (!compact) {
        LOGFONTW spec={0};
        spec.lfHeight=-24; spec.lfWeight=FW_BOLD;
        HFONT heading=CreateFontIndirectW(&spec);
        REQUIRE(heading,117);
        HGDIOBJ normal=SelectObject(back,heading);
        REQUIRE(normal && normal!=HGDI_ERROR,118);
        label(back,margin,21,basalt?L"Basalt":L"Canyon",paper);
        REQUIRE(SelectObject(back,normal)==(HGDIOBJ)heading && DeleteObject(heading),119);
        label(back,cw-margin-105,28,zoom?L"2\x00D7  /  Crop":L"Fit  /  16:9",muted);
        fill(back,(RECT){cw-margin-32,34,cw-margin-19,38},basalt?edge:accent);
        fill(back,(RECT){cw-margin-13,34,cw-margin,38},basalt?accent:edge);
        int y=top+ih+22;
        label(back,margin,y,L"Click",accent);
        label(back,margin+42,y,zoom?L"Fit image":L"Zoom in",paper);
        label(back,margin+141,y,L"Space",accent);
        label(back,margin+192,y,L"Next image",paper);
        label(back,cw-margin-56,y,basalt?L"02 / 02":L"01 / 02",muted);
    }
    fill(back,(RECT){left-1,top-1,left+iw+1,top+ih+1},edge);
    render_image(back,left,top,iw,ih);
    REQUIRE(BitBlt(dc,0,0,cw,ch,back,0,0,SRCCOPY),120);
    REQUIRE(SelectObject(back,prev)==(HGDIOBJ)frame,121);
    REQUIRE(DeleteObject(frame) && DeleteDC(back) && EndPaint(window,&ps),122);
    BOOL now_large=cw>640;
    if (now_large!=large) {
        if (now_large) { TRACE("VIEWER-LARGE"); visited|=8; }
        else { TRACE("VIEWER-RESTORED"); visited|=16; }
    } else if (first || shown!=generation) {
        if (zoom) { TRACE("VIEWER-ZOOM"); visited|=2; }
        else if (basalt) { TRACE("VIEWER-BASALT"); visited|=4; }
        else { TRACE("VIEWER-CANYON"); visited|=1; }
    }
    first=FALSE; shown=generation; large=now_large;
}
static void refresh(HWND w) {
    ++generation;
    REQUIRE(InvalidateRect(w,NULL,FALSE),123);
}
static LRESULT CALLBACK proc(HWND w,UINT msg,WPARAM wp,LPARAM lp) {
    switch (msg) {
    case WM_PAINT: render(w); return 0;
    case WM_SIZE:
        if (wp!=SIZE_MINIMIZED) REQUIRE(InvalidateRect(w,NULL,FALSE),124);
        return 0;
    case WM_LBUTTONDOWN: {
        int x=(short)LOWORD(lp),y=(short)HIWORD(lp);
        if (x>=photo.left && x<photo.right && y>=photo.top && y<photo.bottom) {
            zoom=!zoom; refresh(w);
        }
        return 0;
    }
    case WM_KEYDOWN:
        if (!(lp & (1L<<30))) {
            if (wp==VK_SPACE || wp==VK_LEFT || wp==VK_RIGHT) {
                basalt=!basalt; zoom=FALSE; refresh(w); return 0;
            }
            if (wp==VK_RETURN) { zoom=!zoom; refresh(w); return 0; }
            if (wp==VK_ESCAPE && zoom) { zoom=FALSE; refresh(w); return 0; }
        }
        break;
    case WM_CLOSE: TRACE("VIEWER-CLOSE"); REQUIRE(DestroyWindow(w),125); return 0;
    case WM_DESTROY: TRACE("VIEWER-DESTROY"); PostQuitMessage(visited==31?42:0); return 0;
    }
    return DefWindowProcW(w,msg,wp,lp);
}
void WINAPI WinMainCRTStartup(void) {
    output=GetStdHandle(STD_OUTPUT_HANDLE);
    WNDCLASSW wc={0};
    wc.lpfnWndProc=proc;
    wc.hInstance=(HINSTANCE)&__ImageBase;
    wc.lpszClassName=L"KamenImageViewer";
    REQUIRE(RegisterClassW(&wc),126);
    HWND w=CreateWindowExW(0,wc.lpszClassName,L"Viewer.exe  /  Wallpapers",
        WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,640,440,NULL,NULL,wc.hInstance,NULL);
    REQUIRE(w,127);
    ShowWindow(w,SW_SHOW);
    TRACE("VIEWER-OPEN");
    MSG msg;
    BOOL r;
    while ((r=GetMessageW(&msg,NULL,0,0))>0) DispatchMessageW(&msg);
    REQUIRE(!r && msg.message==WM_QUIT,128);
    TRACE("VIEWER-QUIT");
    ExitProcess((UINT)msg.wParam);
}
