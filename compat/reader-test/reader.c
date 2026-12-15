/* A regular, CRT-free, Win64 GDI text reader. The executable contains no
 * document bodies or expected hashes. All document bytes come from actual
 * CreateFileW + ReadFile calls, even after switching files and reloading.
 * Supported documents: printable ASCII, LF or CRLF, 16 KiB, 10 lines/page. */
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdint.h>

_Static_assert(sizeof(void *)==8 && sizeof(WCHAR)==2,"requires Win64");
extern IMAGE_DOS_HEADER __ImageBase;
enum { CAP=16384, BLOCK=96, ROWS=10, MAX_LINES=512, LINE_WIDTH=96 };
static const WCHAR *const path[]={
    L"C:\\KamenOS\\Docs\\guide.txt",L"C:\\KamenOS\\Docs\\notes.txt"
};
static const WCHAR *const name[]={L"guide.txt",L"notes.txt"};
static const COLORREF paper=RGB(248,246,241), ink=RGB(36,50,69);
static const COLORREF night=RGB(17,30,47), muted=RGB(168,185,201), rail=RGB(51,68,91);
static const COLORREF accent[]={RGB(240,154,81),RGB(109,210,200)};
static HANDLE output;
static BYTE data[CAP+BLOCK];
static WCHAR rows[MAX_LINES][LINE_WIDTH+1];
static int file,page,pages,lines;
static unsigned shown,revision,visited;
static BOOL reloaded;
static void trace(const char *text,DWORD size) {
    if (output && output!=INVALID_HANDLE_VALUE) {
        DWORD n;
        if (!WriteFile(output,text,size,&n,NULL) || n!=size) output=NULL;
    }
}
#define TRACE(s) trace(s "\n",(DWORD)sizeof(s))
#define REQUIRE(e,n) do { if (!(e)) { TRACE("READER-FAIL-" #n); ExitProcess(n); } } while (0)
static char *append(char *p,const char *s) {
    while (*s) *p++=*s++;
    return p;
}
static char *decimal(char *p,DWORD value) {
    char reverse[10];
    int n=0;
    do { reverse[n++]=(char)('0'+value%10); value/=10; } while (value);
    while (n) *p++=reverse[--n];
    return p;
}
static void document_trace(DWORD size) {
    /* Trace only a checked-in filename, length and integrity checksum,
     * never the document's contents or a pointer. */
    DWORD hash=2166136261u;
    for (DWORD i=0;i<size;++i) hash=(hash^data[i])*16777619u;
    char line[80],*p=append(line,file?"READ notes.txt bytes=":"READ guide.txt bytes=");
    p=decimal(p,size);
    p=append(p," fnv=");
    for (int i=28;i>=0;i-=4) *p++="0123456789abcdef"[(hash>>i)&15];
    *p++='\n';
    trace(line,(DWORD)(p-line));
}
static HANDLE request(const WCHAR *p,DWORD mode) {
    return CreateFileW(p,mode,FILE_SHARE_READ,NULL,OPEN_EXISTING,FILE_ATTRIBUTE_NORMAL,NULL);
}
static void check_access(void) {
    /* No WriteFile, delete, truncate or create request is made on any path. */
    REQUIRE(request(path[0],GENERIC_WRITE)==INVALID_HANDLE_VALUE &&
            GetLastError()==ERROR_ACCESS_DENIED,101);
    REQUIRE(request(L"C:\\KamenOS\\Docs\\..\\guide.txt",GENERIC_READ)==INVALID_HANDLE_VALUE &&
            GetLastError()==ERROR_ACCESS_DENIED,102);
    REQUIRE(request(L"C:\\KamenOS\\Docs\\missing.txt",GENERIC_READ)==INVALID_HANDLE_VALUE &&
            GetLastError()==ERROR_FILE_NOT_FOUND,103);
    TRACE("READER-GUARD");
}
static void split_lines(DWORD size) {
    int col=0;
    lines=0;
    for (DWORD i=0;i<size;++i) {
        BYTE c=data[i];
        if (c=='\r' && i+1<size && data[i+1]=='\n') continue;
        REQUIRE(lines<MAX_LINES,104);
        if (c=='\n') {
            rows[lines++][col]=0; col=0;
        } else {
            REQUIRE(c>=32 && c<127,105);
            if (col==LINE_WIDTH) {
                rows[lines++][col]=0; col=0;
                REQUIRE(lines<MAX_LINES,106);
            }
            rows[lines][col++]=c;
        }
    }
    if (col || !lines) rows[lines++][col]=0;
    pages=(lines+ROWS-1)/ROWS;
    if (page>=pages) page=pages-1;
}
static void load_document(void) {
    DWORD attributes=GetFileAttributesW(path[file]);
    REQUIRE(attributes!=INVALID_FILE_ATTRIBUTES && (attributes&FILE_ATTRIBUTE_READONLY),107);
    HANDLE h=request(path[file],GENERIC_READ);
    REQUIRE(h!=INVALID_HANDLE_VALUE && GetFileType(h)==FILE_TYPE_DISK,108);
    LARGE_INTEGER size,offset,position;
    REQUIRE(GetFileSizeEx(h,&size) && size.QuadPart>=0 && size.QuadPart<=CAP,109);
    DWORD high;
    REQUIRE(GetFileSize(h,&high)==size.LowPart && !high,110);
    BYTE tail=0;
    if (size.LowPart) {
        offset.QuadPart=-1;
        REQUIRE(SetFilePointerEx(h,offset,&position,FILE_END) && position.QuadPart==size.QuadPart-1,111);
        DWORD got;
        REQUIRE(ReadFile(h,&tail,1,&got,NULL) && got==1,112);
    }
    offset.QuadPart=0;
    REQUIRE(SetFilePointerEx(h,offset,&position,FILE_BEGIN) && !position.QuadPart,113);
    DWORD count=0;
    for (;;) {
        DWORD n=~0u;
        REQUIRE(ReadFile(h,data+count,BLOCK,&n,NULL) && n<=BLOCK,114);
        if (!n) break;
        count+=n;
        REQUIRE(count<=size.LowPart,115);
    }
    REQUIRE(count==size.LowPart && (!count || data[count-1]==tail) && CloseHandle(h),116);
    split_lines(count);
    document_trace(count);
    ++revision;
}
static void fill(HDC dc,RECT r,COLORREF color) {
    HBRUSH b=CreateSolidBrush(color);
    REQUIRE(b && FillRect(dc,&r,b) && DeleteObject(b),117);
}
static void text(HDC dc,int x,int y,const WCHAR *s,COLORREF color) {
    int n=0; while (s[n]) ++n;
    if (n) REQUIRE(SetTextColor(dc,color)!=CLR_INVALID && TextOutW(dc,x,y,s,n),118);
}
static HFONT font(int size,int weight) {
    LOGFONTW spec={0};
    spec.lfHeight=-size; spec.lfWeight=weight;
    HFONT f=CreateFontIndirectW(&spec);
    REQUIRE(f,119);
    return f;
}
static void page_info(WCHAR *s) {
    WCHAR *p=s;
    int a=page+1,b=pages;
    if (a>=10) *p++=(WCHAR)('0'+a/10);
    *p++=(WCHAR)('0'+a%10);
    *p++=' '; *p++='/'; *p++=' ';
    if (b>=10) *p++=(WCHAR)('0'+b/10);
    *p++=(WCHAR)('0'+b%10);
    *p=0;
}
static void draw(HWND w) {
    PAINTSTRUCT ps;
    HDC dc=BeginPaint(w,&ps);
    RECT client;
    REQUIRE(dc && GetClientRect(w,&client),120);
    int cw=client.right,ch=client.bottom;
    if (cw<1 || ch<1) { REQUIRE(EndPaint(w,&ps),121); return; }
    HDC back=CreateCompatibleDC(dc);
    HBITMAP buffer=CreateCompatibleBitmap(dc,cw,ch);
    REQUIRE(back && buffer,122);
    HGDIOBJ prev=SelectObject(back,buffer);
    REQUIRE(prev && prev!=HGDI_ERROR && SetBkMode(back,TRANSPARENT),123);
    BOOL compact=cw<560 || ch<440;
    int m=compact?10:(cw-608)/2;
    if (m<28 && !compact) m=28;
    int y=compact?34:(ch-480)/2+102;
    int row_h=compact?max(11,(ch-66)/ROWS):24;
    int bottom=compact?ch-24:y+278;
    fill(back,client,night);
    fill(back,(RECT){0,0,cw,6},accent[file]);
    fill(back,(RECT){0,compact?30:y-24,cw,bottom-12},paper);
    HFONT title=font(compact?14:24,FW_BOLD);
    HGDIOBJ normal=SelectObject(back,title);
    REQUIRE(normal && normal!=HGDI_ERROR,124);
    text(back,m,compact?9:y-75,name[file],paper);
    REQUIRE(SelectObject(back,normal)==(HGDIOBJ)title && DeleteObject(title),125);
    WCHAR info[12];
    page_info(info);
    if (!compact) {
        text(back,cw-m-160,y-67,reloaded?L"Reopened":L"Read only",muted);
        text(back,cw-m-45,y-67,info,accent[file]);
    }
    HFONT body=font(compact?12:16,FW_NORMAL);
    REQUIRE(SelectObject(back,body)==normal,126);
    for (int i=0;i<ROWS && i+page*ROWS<lines;++i) {
        int py=y+i*row_h;
        if (py+row_h<=bottom-8) text(back,m,py,rows[i+page*ROWS],ink);
    }
    REQUIRE(SelectObject(back,normal)==(HGDIOBJ)body && DeleteObject(body),127);
    int span=cw-2*m;
    for (int i=0;i<pages;++i) {
        int gap=span/pages>20?6:0;
        int left=m+(i?gap:0)+span*i/pages;
        int right=m+span*(i+1)/pages-(i+1<pages?gap:0);
        fill(back,(RECT){left,bottom,right,bottom+4},i==page?accent[file]:rail);
    }
    if (!compact) {
        text(back,m,bottom+38,L"Click",accent[file]);
        text(back,m+43,bottom+38,L"Switch file",paper);
        text(back,m+179,bottom+38,L"Space",accent[file]);
        text(back,m+230,bottom+38,L"Next page",paper);
        text(back,m+365,bottom+38,L"Home",accent[file]);
        text(back,m+416,bottom+38,L"First",paper);
        text(back,cw-m-96,bottom+38,L"F5",accent[file]);
        text(back,cw-m-65,bottom+38,L"Reopen",paper);
    }
    REQUIRE(BitBlt(dc,0,0,cw,ch,back,0,0,SRCCOPY),128);
    REQUIRE(SelectObject(back,prev)==(HGDIOBJ)buffer && DeleteObject(buffer) &&
            DeleteDC(back) && EndPaint(w,&ps),129);
    if (revision!=shown) {
        if (reloaded) { TRACE("READER-RELOAD"); visited|=8; }
        else if (file==0 && page==0) { TRACE("READER-GUIDE-1"); visited|=1; }
        else if (file==1 && page==0) { TRACE("READER-NOTES-1"); visited|=2; }
        else if (file==1 && page==1) { TRACE("READER-NOTES-2"); visited|=4; }
        else if (file==0 && page==1) TRACE("READER-GUIDE-2");
        else TRACE("READER-PAGE");
        shown=revision;
    }
}
static void navigate(HWND w,int key) {
    reloaded=FALSE;
    if (key==VK_LEFT || key==VK_RIGHT) {
        file=!file; page=0; load_document();
    } else if (key==VK_F5) {
        reloaded=TRUE; load_document();
    } else {
        if (key==VK_HOME) page=0;
        else if (key==VK_END) page=pages-1;
        else if (key==VK_PRIOR || key==VK_UP) page=(page+pages-1)%pages;
        else if (key==VK_NEXT || key==VK_DOWN || key==VK_SPACE) page=(page+1)%pages;
        else return;
        ++revision;
    }
    REQUIRE(InvalidateRect(w,NULL,FALSE),130);
}
static LRESULT CALLBACK proc(HWND w,UINT msg,WPARAM wp,LPARAM lp) {
    switch (msg) {
    case WM_PAINT: draw(w); return 0;
    case WM_SIZE:
        if (wp!=SIZE_MINIMIZED) REQUIRE(InvalidateRect(w,NULL,FALSE),131);
        return 0;
    case WM_LBUTTONDOWN: navigate(w,VK_RIGHT); return 0;
    case WM_MOUSEWHEEL: navigate(w,(short)HIWORD(wp)>0?VK_PRIOR:VK_NEXT); return 0;
    case WM_KEYDOWN:
        if (!(lp & (1L<<30))) navigate(w,(int)wp);
        return 0;
    case WM_CLOSE: TRACE("READER-CLOSE"); REQUIRE(DestroyWindow(w),132); return 0;
    case WM_DESTROY: TRACE("READER-DESTROY"); PostQuitMessage(visited==15?42:0); return 0;
    }
    return DefWindowProcW(w,msg,wp,lp);
}
void WINAPI WinMainCRTStartup(void) {
    output=GetStdHandle(STD_OUTPUT_HANDLE);
    WNDCLASSW wc={0};
    wc.lpfnWndProc=proc;
    wc.hInstance=(HINSTANCE)&__ImageBase;
    wc.lpszClassName=L"KamenDocumentReader";
    REQUIRE(RegisterClassW(&wc),133);
    HWND w=CreateWindowExW(0,wc.lpszClassName,L"Reader.exe  /  Documents",
        WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,704,480,NULL,NULL,wc.hInstance,NULL);
    REQUIRE(w,134);
    TRACE("READER-OPEN");
    check_access();
    load_document();
    ShowWindow(w,SW_SHOW);
    MSG msg;
    BOOL r;
    while ((r=GetMessageW(&msg,NULL,0,0))>0) DispatchMessageW(&msg);
    REQUIRE(!r && msg.message==WM_QUIT,135);
    TRACE("READER-QUIT");
    ExitProcess((UINT)msg.wParam);
}
