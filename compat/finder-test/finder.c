/* A normal Win64, CRT-free, two-document search utility. Its UI reads
 * exclusively from active read-only MapViewOfFile addresses. Neither the
 * input documents, their expected hashes, nor any result rows are embedded. */
#define WIN32_LEAN_AND_MEAN
#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdint.h>

_Static_assert(sizeof(void *)==8 && sizeof(MEMORY_BASIC_INFORMATION)==48,"Win64 ABI");
extern IMAGE_DOS_HEADER __ImageBase;
enum { CAP=16384, ROWS=20, SEARCH=36, MAX_RESULTS=512, COLUMNS=80 };
static const WCHAR *const path[]={
    L"C:\\KamenOS\\Docs\\guide.txt",L"C:\\KamenOS\\Docs\\notes.txt"
};
static const WCHAR *const filename[]={L"guide.txt",L"notes.txt"};
typedef struct { const BYTE *view; DWORD size,hash; } Document;
typedef struct { int file,line,len,hit; DWORD offset; } Result;
static Document docs[2];
static Result results[MAX_RESULTS];
static WCHAR query[SEARCH+1];
static int chars,hits,selected,scroll;
static unsigned revision,shown,visited;
static HANDLE output;
/* One compact toolbar, the current document and a status line. All
 * control colours are from the system theme. File text is never duplicated
 * into a second backing store. Even the visible lines are read from views. */
enum { TOOL=39, GUTTER=41, DOC_Y=46, ROW_H=21, STATUS=23, FIELD=0, PREV=1, NEXT=2 };
static const RECT controls[]={{49,7,552,32},{561,7,650,32},{656,7,735,32}};
static int focus,pressed,caret,all,doc,active,control_width[SEARCH+1];
static int shown_lines[ROWS];
static struct {
    COLORREF face,fg,paper,ink,edge,accent,selected,subtle,light;
} palette;
static void trace(const char *text,DWORD size) {
    if (output && output!=INVALID_HANDLE_VALUE) {
        DWORD n;
        if (!WriteFile(output,text,size,&n,NULL) || n!=size) output=NULL;
    }
}
#define TRACE(s) trace(s "\n",(DWORD)sizeof(s))
#define REQUIRE(e,n) do { if (!(e)) { TRACE("FINDER-FAIL-" #n); ExitProcess(n); } } while (0)
static char *append(char *p,const char *s) {
    while (*s) *p++=*s++;
    return p;
}
static char *number(char *p,DWORD value) {
    char reverse[10];
    int n=0;
    do { reverse[n++]=(char)('0'+value%10); value/=10; } while (value);
    while (n) *p++=reverse[--n];
    return p;
}
static DWORD checksum(const BYTE *data,DWORD size) {
    DWORD v=2166136261u;
    for (DWORD i=0;i<size;++i) v=(v^data[i])*16777619u;
    return v;
}
static void report_doc(int f) {
    char line[80],*p=append(line,f?"MAP notes.txt bytes=":"MAP guide.txt bytes=");
    p=number(p,docs[f].size);
    p=append(p," fnv=");
    for (int i=28;i>=0;i-=4) *p++="0123456789abcdef"[(docs[f].hash>>i)&15];
    *p++='\n';
    trace(line,(DWORD)(p-line));
}
static void report_hits(void) {
    /* Never print user-typed text or file contents. */
    char line[80],*p=append(line,"FIND chars=");
    p=number(p,(DWORD)chars);
    p=number(append(p," hits="),(DWORD)hits);
    p=number(append(p," row="),(DWORD)(hits?selected+1:0));
    *p++='\n';
    trace(line,(DWORD)(p-line));
}
static void map_one(int f) {
    HANDLE h=CreateFileW(path[f],GENERIC_READ,FILE_SHARE_READ,NULL,OPEN_EXISTING,
                         FILE_ATTRIBUTE_NORMAL,NULL);
    LARGE_INTEGER size;
    REQUIRE(h!=INVALID_HANDLE_VALUE && GetFileSizeEx(h,&size) &&
            size.QuadPart>0 && size.QuadPart<=CAP,101);
    static BYTE check[CAP];
    DWORD read;
    REQUIRE(ReadFile(h,check,CAP,&read,NULL) && read==size.LowPart,102);
    HANDLE section=f ? CreateFileMappingA(h,NULL,PAGE_READONLY,0,0,NULL) :
                       CreateFileMappingW(h,NULL,PAGE_READONLY,0,0,NULL);
    REQUIRE(section && CloseHandle(h),103);
    /* Keep the section, not the file handle. Reject write escalation. */
    REQUIRE(!MapViewOfFile(section,FILE_MAP_WRITE,0,0,0),104);
    const BYTE *view=MapViewOfFile(section,FILE_MAP_READ,0,0,0);
    REQUIRE(view && CloseHandle(section),105);
    /* A view is independently alive after both handles have closed. */
    MEMORY_BASIC_INFORMATION q;
    REQUIRE(VirtualQuery(view,&q,sizeof q)==sizeof q && q.AllocationBase==view &&
            q.Protect==PAGE_READONLY && q.AllocationProtect==PAGE_READONLY &&
            q.State==MEM_COMMIT && q.Type==MEM_MAPPED && q.RegionSize>=read,106);
    DWORD previous;
    REQUIRE(!VirtualProtect((void *)view,read,PAGE_READWRITE,&previous),107);
    for (DWORD i=0;i<read;i++) {
        REQUIRE(check[i]==view[i],108);
        check[i]=0; /* Release the sequential copy before the first search. */
    }
    docs[f]=(Document){view,read,checksum(view,read)};
    report_doc(f);
}
static void unmap_all(void) {
    for (int f=0;f<2;f++) {
        const BYTE *view=docs[f].view;
        REQUIRE(view && checksum(view,docs[f].size)==docs[f].hash,109);
        REQUIRE(UnmapViewOfFile(view),110);
        MEMORY_BASIC_INFORMATION q;
        REQUIRE(VirtualQuery(view,&q,sizeof q)==sizeof q && q.State==MEM_FREE &&
                !q.AllocationBase && !q.Type,111);
        docs[f]=(Document){0};
    }
    TRACE("FINDER-UNMAPPED");
}
static int fold(int c) { return c>='A' && c<='Z'?c+32:c; }
static int match(const BYTE *p,int n) {
    if (!chars) return 0;
    for (int i=0;i+chars<=n;i++) {
        int j=0;
        while (j<chars && fold(p[i+j])==fold(query[j])) ++j;
        if (j==chars) return i;
    }
    return -1;
}
static int read_line(int f,DWORD *at,Result *r,int line) {
    const BYTE *p=docs[f].view;
    DWORD size=docs[f].size;
    if (*at>=size) return 0;
    DWORD begin=*at;
    while (*at<size && p[*at]!='\n') ++*at;
    int len=(int)(*at-begin);
    if (len && p[*at-1]=='\r') --len;
    if (*at<size) ++*at;
    *r=(Result){f,line,len,len?match(p+begin,len):-1,begin};
    return 1;
}
static void select_row(int i) {
    if (!hits) return;
    selected=(i+hits)%hits;
    const Result *r=results+selected;
    if (doc!=r->file) scroll=0;
    doc=r->file;
    active=r->line;
    if (active<=scroll) scroll=active-1;
    if (active>scroll+ROWS) scroll=active-ROWS;
    ++revision;
}
static void search(void) {
    hits=selected=0;
    for (int f=0;f<2;f++) {
        DWORD at=0;
        Result r;
        for (int i=1;read_line(f,&at,&r,i);i++)
            if (r.hit>=0 && hits<MAX_RESULTS) results[hits++]=r;
    }
    if (hits) select_row(0);
    else ++revision; /* Keep the last document visible when nothing matches. */
}
static void fill(HDC dc,RECT r,COLORREF color) {
    HBRUSH b=CreateSolidBrush(color);
    REQUIRE(b && FillRect(dc,&r,b) && DeleteObject(b),112);
}
static int length(const WCHAR *s) { int n=0; while (s[n]) ++n; return n; }
static void text(HDC dc,int x,int y,const WCHAR *s,COLORREF color) {
    int n=length(s);
    if (n) REQUIRE(SetTextColor(dc,color)!=CLR_INVALID && TextOutW(dc,x,y,s,n),113);
}
static int width(HDC dc,const WCHAR *s,int n) {
    if (!n) return 0;
    SIZE size;
    REQUIRE(GetTextExtentPoint32W(dc,s,n,&size),114);
    return size.cx;
}
static WCHAR *wide_number(WCHAR *s,DWORD value) {
    char digits[12];
    char *end=number(digits,value);
    for (char *p=digits;p<end;p++) *s++=(WCHAR)*p;
    *s=0;
    return s;
}
static HFONT font(int size,int mono) {
    LOGFONTW spec={0};
    spec.lfHeight=-size;
    spec.lfWeight=FW_NORMAL;
    if (mono) spec.lfPitchAndFamily=FIXED_PITCH|FF_MODERN;
    HFONT f=CreateFontIndirectW(&spec);
    REQUIRE(f,115);
    return f;
}
static COLORREF mix(COLORREF a,COLORREF b,int percent) {
    return RGB((GetRValue(a)*(100-percent)+GetRValue(b)*percent)/100,
               (GetGValue(a)*(100-percent)+GetGValue(b)*percent)/100,
               (GetBValue(a)*(100-percent)+GetBValue(b)*percent)/100);
}
static void theme(void) {
    palette.face=GetSysColor(COLOR_BTNFACE);
    palette.fg=GetSysColor(COLOR_BTNTEXT);
    palette.paper=GetSysColor(COLOR_WINDOW);
    palette.ink=GetSysColor(COLOR_WINDOWTEXT);
    palette.edge=GetSysColor(COLOR_BTNSHADOW);
    palette.accent=GetSysColor(COLOR_HIGHLIGHT);
    palette.selected=GetSysColor(COLOR_HIGHLIGHTTEXT);
    palette.subtle=mix(palette.face,palette.fg,70);
    palette.light=GetSysColor(COLOR_BTNHIGHLIGHT);
}
static void frame(HDC dc,RECT r,COLORREF color) {
    HBRUSH b=CreateSolidBrush(color);
    REQUIRE(b && FrameRect(dc,&r,b) && DeleteObject(b),129);
}
static void right(HDC dc,int x,int y,const WCHAR *s,COLORREF color) {
    text(dc,x-width(dc,s,length(s)),y,s,color);
}
static void button(HDC dc,int id,const WCHAR *label) {
    RECT r=controls[id];
    int down=pressed==id;
    int x=(r.left+r.right-width(dc,label,length(label)))/2;
    if (down) fill(dc,r,mix(palette.face,palette.edge,20));
    else {
        fill(dc,(RECT){r.left+1,r.top+1,r.right-1,r.top+2},palette.light);
        fill(dc,(RECT){r.left+1,r.top+1,r.left+2,r.bottom-1},palette.light);
    }
    frame(dc,r,focus==id && hits?palette.accent:palette.edge);
    text(dc,x+down,r.top+5+down,label,hits?palette.fg:palette.subtle);
}
static void toolbar(HDC dc,int cw) {
    text(dc,11,12,L"Find:",palette.fg);
    RECT r=controls[FIELD];
    int x=r.left+6;
    fill(dc,r,palette.paper);
    frame(dc,r,focus==FIELD?palette.accent:palette.edge);
    for (int i=0;i<=chars;i++) control_width[i]=width(dc,query,i);
    int end=x+control_width[chars];
    if (all && chars && focus==FIELD)
        fill(dc,(RECT){x,11,end,28},palette.accent);
    text(dc,x,12,query,all && focus==FIELD?palette.selected:palette.ink);
    if (!all && focus==FIELD) {
        int cx=x+control_width[caret];
        fill(dc,(RECT){cx,12,cx+1,28},palette.ink);
    }
    button(dc,PREV,L"Previous");
    button(dc,NEXT,L"Next");
    fill(dc,(RECT){0,TOOL-1,cw,TOOL},palette.edge);
}
/* Show the entire current file, not just snippets. The bounded slice follows
 * a long line's match, and the same measured advances place its highlight. */
static void line(HDC dc,const Result *r,int y,int cw) {
    int current=r->line==active && hits;
    int x=GUTTER+11;
    WCHAR num[12];
    wide_number(num,(DWORD)r->line);
    right(dc,GUTTER-9,y,num,current?palette.ink:palette.subtle);
    if (current)
        fill(dc,(RECT){GUTTER,y-2,cw,y+ROW_H-2},mix(palette.paper,palette.accent,7));
    if (!r->len) return;
    const BYTE *p=docs[r->file].view+r->offset;
    WCHAR buf[COLUMNS+1];
    int mark=r->hit;
    int start=r->len<=COLUMNS?0:max(0,mark-12);
    int n=min(COLUMNS,r->len-start);
    for (int j=0;j<n;j++) {
        BYTE c=p[start+j];
        buf[j]=(c>=32 && c<127)?c:'?';
    }
    while (n && width(dc,buf,n)>cw-x-8) --n;
    buf[n]=0;
    if (chars && mark>=start && mark+chars<=start+n) {
        int left=x+width(dc,buf,mark-start);
        int end=x+width(dc,buf,mark-start+chars);
        COLORREF bg=mix(palette.paper,palette.accent,current?29:15);
        fill(dc,(RECT){left,y-1,end,y+17},bg);
        if (current) fill(dc,(RECT){left,y+16,end,y+17},palette.accent);
    }
    text(dc,x,y,buf,palette.ink);
}
static void document(HDC dc,int cw,int ch) {
    fill(dc,(RECT){GUTTER,TOOL,cw,ch-STATUS},palette.paper);
    fill(dc,(RECT){GUTTER-1,TOOL,GUTTER,ch-STATUS},palette.edge);
    DWORD at=0;
    Result r;
    for (int j=0;j<ROWS;j++) shown_lines[j]=-1;
    for (int i=1;i<=scroll+ROWS && read_line(doc,&at,&r,i);i++) {
        if (i<=scroll) continue;
        int j=i-scroll-1;
        line(dc,&r,DOC_Y+j*ROW_H,cw);
        for (int k=0;k<hits;k++) if (results[k].file==doc && results[k].line==i) {
            shown_lines[j]=k; break;
        }
    }
}
static WCHAR *wide_append(WCHAR *dest,const WCHAR *s) {
    while (*s) *dest++=*s++;
    *dest=0;
    return dest;
}
static void status(HDC dc,int cw,int ch) {
    int t=ch-STATUS,y=t+4;
    fill(dc,(RECT){0,t,cw,t+1},palette.edge);
    text(dc,10,y,filename[doc],palette.fg);
    fill(dc,(RECT){118,t+4,119,ch-4},palette.edge);
    WCHAR at[24];
    wide_number(wide_append(at,L"Line "),active);
    text(dc,130,y,at,palette.fg);
    WCHAR desc[64],*tail=desc;
    if (!hits) wide_append(tail,L"No matches   |   2 files searched");
    else if (!chars) wide_append(tail,L"2 files");
    else if (hits==1) wide_append(tail,L"1 match   |   2 files searched");
    else {
        tail=wide_number(wide_append(tail,L"Match "),selected+1);
        tail=wide_number(wide_append(tail,L" of "),hits);
        wide_append(tail,L"   |   2 files searched");
    }
    right(dc,cw-11,y,desc,palette.fg);
}
static void draw(HWND w) {
    RECT client;
    PAINTSTRUCT ps;
    HDC dc=BeginPaint(w,&ps);
    REQUIRE(dc && GetClientRect(w,&client),116);
    int cw=client.right,ch=client.bottom;
    if (cw<1 || ch<1) { REQUIRE(EndPaint(w,&ps),117); return; }
    HDC back=CreateCompatibleDC(dc);
    HBITMAP buffer=CreateCompatibleBitmap(dc,cw,ch);
    REQUIRE(back && buffer,118);
    HGDIOBJ prev=SelectObject(back,buffer);
    REQUIRE(prev && prev!=HGDI_ERROR && SetBkMode(back,TRANSPARENT),119);
    theme();
    fill(back,client,palette.face);
    HFONT ui=font(13,0),body=font(14,1);
    HGDIOBJ stock=SelectObject(back,ui);
    REQUIRE(stock && stock!=HGDI_ERROR,120);
    toolbar(back,cw);
    status(back,cw,ch);
    REQUIRE(SelectObject(back,body)==(HGDIOBJ)ui,121);
    document(back,cw,ch);
    REQUIRE(SelectObject(back,stock)==(HGDIOBJ)body && DeleteObject(ui) && DeleteObject(body),130);
    REQUIRE(BitBlt(dc,0,0,cw,ch,back,0,0,SRCCOPY),122);
    REQUIRE(SelectObject(back,prev)==(HGDIOBJ)buffer && DeleteObject(buffer) &&
            DeleteDC(back) && EndPaint(w,&ps),123);
    if (shown!=revision) {
        report_hits();
        if (chars) visited|=1;
        if (hits==1) visited|=2;
        if ((visited&1) && !chars) visited|=4;
        shown=revision;
    }
}
/* Native tools can use real child EDIT/BUTTON controls. This fixture keeps
 * focus and selection locally because the small bridge has no such classes. */
static int control_at(int x,int y) {
    for (int i=0;i<3;i++) {
        RECT r=controls[i];
        if (x>=r.left && x<r.right && y>=r.top && y<r.bottom) return i;
    }
    return -1;
}
static void clear(void) {
    focus=FIELD;
    all=caret=chars=0;
    query[0]=0;
    search();
}
static void character(int c) {
    focus=FIELD;
    if (c==1 || c==6) { all=(chars>0); caret=chars; ++revision; return; }
    if (c<32 || c>=127) return;
    if (all) { all=chars=caret=0; }
    if (chars>=SEARCH) return;
    for (int i=chars;i>=caret;i--) query[i+1]=query[i];
    query[caret++]=(WCHAR)c;
    ++chars;
    search();
}
static void key(WPARAM vk) {
    int shift=GetKeyState(VK_SHIFT)<0;
    switch (vk) {
    case VK_ESCAPE: clear(); break;
    case VK_TAB: focus=(focus+(shift?2:1))%3; ++revision; break;
    case VK_HOME: focus=FIELD; all=caret=0; ++revision; break;
    case VK_END: focus=FIELD; all=0; caret=chars; ++revision; break;
    case VK_LEFT: case VK_RIGHT:
        focus=FIELD;
        if (all) caret=vk==VK_LEFT?0:chars;
        else caret=vk==VK_LEFT?max(0,caret-1):min(chars,caret+1);
        all=0; ++revision; break;
    case VK_BACK: case VK_DELETE:
        focus=FIELD;
        if (all) { clear(); break; }
        if (vk==VK_BACK && !caret) break;
        if (vk==VK_BACK) --caret;
        if (caret<chars) {
            for (int i=caret;i<chars;i++) query[i]=query[i+1];
            --chars;
            search();
        }
        break;
    case VK_SPACE: if (focus==FIELD) break; /* else activate the button */
        /* fall through */
    case VK_RETURN: select_row(selected+((focus==PREV)^shift?-1:1)); break;
    case VK_F3: select_row(selected+(shift?-1:1)); break;
    case VK_DOWN: select_row(selected+1); break;
    case VK_UP: select_row(selected-1); break;
    case VK_F5:
        unmap_all(); map_one(0); map_one(1); search(); visited|=8;
        break;
    }
}
static LRESULT CALLBACK proc(HWND w,UINT msg,WPARAM wp,LPARAM lp) {
    unsigned before=revision;
    int x=(short)LOWORD(lp),y=(short)HIWORD(lp);
    switch (msg) {
    case WM_PAINT: draw(w); return 0;
    case WM_CHAR:
        if ((wp>=32 && wp<127 && !(wp==' ' && focus!=FIELD)) || wp==1 || wp==6)
            character((int)wp);
        break;
    case WM_KEYDOWN: key(wp); break;
    case WM_LBUTTONDOWN: {
        int id=control_at(x,y);
        if (id==FIELD) {
            focus=FIELD; all=0; caret=0;
            while (caret<chars && x>=controls[FIELD].left+6+
                    (control_width[caret]+control_width[caret+1])/2) ++caret;
            ++revision;
        } else if (id>0 && hits) {
            focus=pressed=id; ++revision;
        } else if (x>=0 && x<744 && y>=DOC_Y-2 && y<DOC_Y-2+ROWS*ROW_H) {
            int hit=shown_lines[(y-DOC_Y+2)/ROW_H];
            if (hit>=0) select_row(hit);
        }
        break;
    }
    case WM_LBUTTONUP:
        if (pressed) {
            if (pressed==control_at(x,y)) select_row(selected+(pressed==PREV?-1:1));
            pressed=0; ++revision;
        }
        break;
    case WM_KILLFOCUS: case WM_MOUSEMOVE:
        if (pressed && (msg==WM_KILLFOCUS || !(wp&MK_LBUTTON))) { pressed=0; ++revision; }
        break;
    case WM_MOUSEWHEEL: select_row(selected+((short)HIWORD(wp)>0?-1:1)); break;
    case WM_CLOSE: TRACE("FINDER-CLOSE"); REQUIRE(DestroyWindow(w),124); return 0;
    case WM_DESTROY:
        unmap_all(); TRACE("FINDER-DESTROY"); PostQuitMessage(visited==15?42:0);
        return 0;
    default: return DefWindowProcW(w,msg,wp,lp);
    }
    if (before!=revision) REQUIRE(InvalidateRect(w,NULL,FALSE),125);
    return 0;
}
void WINAPI WinMainCRTStartup(void) {
    output=GetStdHandle(STD_OUTPUT_HANDLE);
    WNDCLASSW wc={0};
    wc.lpfnWndProc=proc;
    wc.hInstance=(HINSTANCE)&__ImageBase;
    wc.lpszClassName=L"KamenFileFinder";
    REQUIRE(RegisterClassW(&wc),126);
    HWND w=CreateWindowExW(0,wc.lpszClassName,L"Find in Files",
        WS_OVERLAPPED|WS_CAPTION|WS_SYSMENU|WS_MINIMIZEBOX,
        CW_USEDEFAULT,CW_USEDEFAULT,744,496,NULL,NULL,wc.hInstance,NULL);
    REQUIRE(w,127);
    TRACE("FINDER-OPEN");
    map_one(0); map_one(1); search();
    ShowWindow(w,SW_SHOW);
    MSG msg;
    BOOL r;
    while ((r=GetMessageW(&msg,NULL,0,0))>0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    REQUIRE(!r && msg.message==WM_QUIT,128);
    TRACE("FINDER-QUIT");
    ExitProcess((UINT)msg.wParam);
}
